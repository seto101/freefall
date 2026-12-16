//! Wayland backends over xdg-desktop-portal (Linux only): ScreenCast capture
//! (frames from PipeWire), RemoteDesktop input for drive mode, and the
//! GlobalShortcuts stop shortcut.
//!
//! Never run on real Linux by its author: cross-checked from macOS. Needs a
//! portal backend (GNOME, KDE, wlroots, Hyprland) and, for frames, the
//! `pipewire` feature.

use std::collections::HashMap;
use std::rc::Rc;
use std::sync::mpsc::Sender;
use std::time::Duration;

use freefall_client_core::backend::{Capture, Frame, Input};
use freefall_client_core::plan::PlannedEvent;
use freefall_client_core::privacy::{CapturePlan, TargetBinding, WindowInfo};
use freefall_client_core::protocol::{DisplayInfo, Mode};
use zbus::blocking::Connection;
use zbus::proxy::CacheProperties;
use zbus::zvariant::{ObjectPath, OwnedFd, OwnedObjectPath, OwnedValue, Value};

use crate::input::{self, Op};
use crate::keysyms;
use crate::monitor;
use crate::pixels::{self, Canvas, PixelFormat};
use crate::portal::{self, DESTINATION, OBJECT, Stream};

fn e<E: std::fmt::Display>(err: E) -> String {
    format!("portal: {err}")
}

type Options<'a> = HashMap<&'a str, Value<'a>>;

/// One portal session on the session bus (closed when dropped).
pub struct Portal {
    conn: Connection,
    tokens: u32,
}

/// A portal method call itself (not the user's answer) must not hang.
const CALL_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a Response may take: the user may be looking at a picker.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(120);

/// The app id Freefall gives the portal. GNOME refuses GlobalShortcuts to a
/// host (non-Flatpak) app without one ("An app id is required"), which left
/// Wayland with no stop shortcut and so no acting mode. It names the desktop
/// file `run.freefall.Freefall.desktop`, which the compositor may look up.
/// `FREEFALL_APP_ID` overrides it.
pub const APP_ID: &str = "run.freefall.Freefall";

/// `org.freedesktop.host.portal.Registry.Register` must be the first portal
/// call on a connection. It fails on portals older than 1.19 and for sandboxed
/// apps, which already have an id: both keep working as before, so the error
/// is only reported in the PipeWire debug output.
fn register_app_id(conn: &zbus::blocking::Connection) {
    let id = std::env::var("FREEFALL_APP_ID").unwrap_or_else(|_| APP_ID.to_string());
    if id.is_empty() {
        return;
    }
    let r = conn.call_method(
        Some(DESTINATION),
        OBJECT,
        Some("org.freedesktop.host.portal.Registry"),
        "Register",
        &(id.as_str(), HashMap::<&str, Value>::new()),
    );
    if let Err(err) = r
        && std::env::var_os("FREEFALL_DEBUG_PW").is_some()
    {
        eprintln!("portal: app id {id} not registered: {err}");
    }
}

impl Portal {
    pub fn connect() -> Result<Portal, String> {
        let conn = zbus::blocking::connection::Builder::session()
            .map_err(e)?
            .method_timeout(CALL_TIMEOUT)
            .build()
            .map_err(e)?;
        register_app_id(&conn);
        Ok(Portal { conn, tokens: 0 })
    }

    fn token(&mut self) -> String {
        self.tokens += 1;
        format!("freefall_{}_{}", std::process::id(), self.tokens)
    }

    /// Call a portal method that answers through a Request object, and wait
    /// for its Response (the user may be looking at a dialog).
    fn request<B>(
        &self,
        iface: &str,
        method: &str,
        token: &str,
        body: &B,
    ) -> Result<HashMap<String, OwnedValue>, String>
    where
        B: serde::Serialize + zbus::zvariant::DynamicType,
    {
        let unique = self
            .conn
            .unique_name()
            .ok_or("no unique name on the session bus")?
            .to_string();
        let path = portal::request_path(&unique, token);
        let proxy = zbus::blocking::proxy::Builder::<zbus::blocking::Proxy>::new(&self.conn)
            .destination(DESTINATION)
            .map_err(e)?
            .path(path)
            .map_err(e)?
            .interface("org.freedesktop.portal.Request")
            .map_err(e)?
            .cache_properties(CacheProperties::No)
            .build()
            .map_err(e)?;
        // Subscribe before the call so the Response can not be missed; wait
        // for it on a helper thread so a portal that never answers times out.
        let mut responses = proxy.receive_signal("Response").map_err(e)?;
        let (answer, answered) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("freefall-portal-response".into())
            .spawn(move || {
                let _ = answer.send(responses.next());
            })
            .map_err(|err| format!("portal thread: {err}"))?;
        self.conn
            .call_method(Some(DESTINATION), OBJECT, Some(iface), method, body)
            .map_err(e)?;
        let msg = match answered.recv_timeout(RESPONSE_TIMEOUT) {
            Ok(Some(msg)) => msg,
            Ok(None) => return Err("the portal went away".into()),
            Err(_) => {
                return Err(format!(
                    "the portal did not answer {method} within {} s",
                    RESPONSE_TIMEOUT.as_secs()
                ));
            }
        };
        let (code, results): (u32, HashMap<String, OwnedValue>) = msg.body().deserialize().map_err(e)?;
        portal::response(code)?;
        Ok(results)
    }

    fn session_handle(results: &HashMap<String, OwnedValue>) -> Result<OwnedObjectPath, String> {
        let v = results.get("session_handle").ok_or("no session handle")?;
        let s: String = match &**v {
            Value::Str(s) => s.to_string(),
            Value::ObjectPath(p) => p.to_string(),
            _ => return Err("bad session handle".into()),
        };
        OwnedObjectPath::try_from(s).map_err(e)
    }

    fn create_session(&mut self, iface: &str) -> Result<OwnedObjectPath, String> {
        let token = self.token();
        let session_token = self.token();
        let mut o = Options::new();
        o.insert("handle_token", Value::from(token.as_str()));
        o.insert("session_handle_token", Value::from(session_token.as_str()));
        let r = self.request(iface, "CreateSession", &token, &(o,))?;
        Self::session_handle(&r)
    }

    /// Start a screencast (and, for drive mode, remote input in the same
    /// session). Shows the compositor's picker.
    pub fn start(mut self, private: bool, remote: bool) -> Result<PortalSession, String> {
        const SC: &str = "org.freedesktop.portal.ScreenCast";
        const RD: &str = "org.freedesktop.portal.RemoteDesktop";
        let session = self.create_session(if remote { RD } else { SC })?;
        let handle = ObjectPath::from(&session);
        if remote {
            let token = self.token();
            let mut o = Options::new();
            o.insert("handle_token", Value::from(token.as_str()));
            o.insert("types", Value::from(portal::DEVICE_KEYBOARD | portal::DEVICE_POINTER));
            self.request(RD, "SelectDevices", &token, &(&handle, o))?;
        }
        let token = self.token();
        let mut o = Options::new();
        o.insert("handle_token", Value::from(token.as_str()));
        o.insert("types", Value::from(portal::source_type(private)));
        o.insert("multiple", Value::from(false));
        o.insert("cursor_mode", Value::from(portal::CURSOR_EMBEDDED));
        if self.request(SC, "SelectSources", &token, &(&handle, o)).is_err() {
            // Some backends do not offer an embedded cursor: ask without it.
            let token = self.token();
            let mut o = Options::new();
            o.insert("handle_token", Value::from(token.as_str()));
            o.insert("types", Value::from(portal::source_type(private)));
            o.insert("multiple", Value::from(false));
            self.request(SC, "SelectSources", &token, &(&handle, o))?;
        }
        let token = self.token();
        let mut o = Options::new();
        o.insert("handle_token", Value::from(token.as_str()));
        let results = self.request(if remote { RD } else { SC }, "Start", &token, &(&handle, "", o))?;
        if remote {
            // The dialog can share the screen and still refuse input (GNOME has
            // a separate "allow remote interaction" switch). Without this the
            // first click fails with "Session is not allowed to call
            // NotifyPointer methods", long after the user left the dialog.
            let granted = match results.get("devices").map(|v| &**v) {
                Some(Value::U32(d)) => *d,
                _ => 0,
            };
            portal::require_input_devices(granted)?;
        }
        let streams = results.get("streams").map(|v| parse_streams(v)).unwrap_or_default();
        let stream = streams.into_iter().next().ok_or("the portal started no stream")?;
        if std::env::var_os("FREEFALL_DEBUG_PW").is_some() {
            eprintln!(
                "portal: stream node {} type {:?} position {:?} size {:?}",
                stream.node, stream.source_type, stream.position, stream.size
            );
        }
        if private && stream.source_type.is_some_and(|t| t != portal::SOURCE_WINDOW) {
            return Err("Private mode needs a window, and a whole screen was picked".into());
        }
        let fd: OwnedFd = self
            .conn
            .call_method(
                Some(DESTINATION),
                OBJECT,
                Some(SC),
                "OpenPipeWireRemote",
                &(&handle, Options::new()),
            )
            .map_err(e)?
            .body()
            .deserialize()
            .map_err(e)?;
        Ok(PortalSession {
            conn: self.conn,
            handle: session,
            stream,
            fd: Some(fd),
        })
    }
}

fn parse_streams(v: &Value) -> Vec<Stream> {
    let v = if let Value::Value(inner) = v { &**inner } else { v };
    let Value::Array(items) = v else { return Vec::new() };
    let mut out = Vec::new();
    for item in items.iter() {
        let item = if let Value::Value(inner) = item { &**inner } else { item };
        let Value::Structure(s) = item else { continue };
        let (Some(Value::U32(node)), Some(Value::Dict(props))) = (s.fields().first(), s.fields().get(1)) else {
            continue;
        };
        let mut stream = Stream {
            node: *node,
            ..Default::default()
        };
        for (k, val) in props.iter() {
            let val = if let Value::Value(inner) = val { &**inner } else { val };
            let pair = |v: &Value| match v {
                Value::Structure(p) => match p.fields() {
                    [Value::I32(a), Value::I32(b)] => Some([*a, *b]),
                    _ => None,
                },
                _ => None,
            };
            match (k, val) {
                (Value::Str(k), v) if k.as_str() == "position" => stream.position = pair(v),
                (Value::Str(k), v) if k.as_str() == "size" => stream.size = pair(v),
                (Value::Str(k), Value::U32(t)) if k.as_str() == "source_type" => stream.source_type = Some(*t),
                _ => {}
            }
        }
        out.push(stream);
    }
    out
}

/// BindShortcuts results: `shortcuts` is `a(sa{sv})`; each id with its
/// `trigger_description` (empty when the compositor gives none).
fn parse_shortcuts(v: &Value) -> Vec<(String, String)> {
    let v = if let Value::Value(inner) = v { &**inner } else { v };
    let Value::Array(items) = v else { return Vec::new() };
    let mut out = Vec::new();
    for item in items.iter() {
        let item = if let Value::Value(inner) = item { &**inner } else { item };
        let Value::Structure(s) = item else { continue };
        let (Some(Value::Str(id)), Some(Value::Dict(props))) = (s.fields().first(), s.fields().get(1)) else {
            continue;
        };
        let mut trigger = String::new();
        for (k, val) in props.iter() {
            let val = if let Value::Value(inner) = val { &**inner } else { val };
            if let (Value::Str(k), Value::Str(t)) = (k, val)
                && k.as_str() == "trigger_description"
            {
                trigger = t.to_string();
            }
        }
        out.push((id.to_string(), trigger));
    }
    out
}

/// A started screencast (and remote desktop) session.
pub struct PortalSession {
    conn: Connection,
    handle: OwnedObjectPath,
    pub stream: Stream,
    /// The PipeWire remote; taken by the frame source.
    pub fd: Option<OwnedFd>,
}

impl PortalSession {
    fn notify<B>(&self, method: &str, body: &B) -> Result<(), String>
    where
        B: serde::Serialize + zbus::zvariant::DynamicType,
    {
        self.conn
            .call_method(
                Some(DESTINATION),
                OBJECT,
                Some("org.freedesktop.portal.RemoteDesktop"),
                method,
                body,
            )
            .map(|_| ())
            .map_err(e)
    }
}

impl Drop for PortalSession {
    fn drop(&mut self) {
        let _ = self.conn.call_method(
            Some(DESTINATION),
            &self.handle,
            Some("org.freedesktop.portal.Session"),
            "Close",
            &(),
        );
    }
}

// ------------------------------------------------------------------ frames

/// The newest frame PipeWire delivered.
#[derive(Debug, Clone)]
pub struct RawFrame {
    pub width: u32,
    pub height: u32,
    pub stride: usize,
    pub format: PixelFormat,
    pub data: Vec<u8>,
}

pub trait FrameSource {
    fn latest(&self) -> Option<RawFrame>;
}

/// How long a grab waits for the compositor's first frame. The stream is
/// connected just before the session's first capture, and GNOME (mutter)
/// takes a few hundred milliseconds to negotiate and send it: failing at once
/// ended every Wayland session before it began.
pub const FIRST_FRAME_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// The newest frame, waiting up to `wait` for the first one. Once a frame
/// has arrived the source always has one, so later grabs never wait.
pub fn first_frame(frames: &dyn FrameSource, wait: std::time::Duration) -> Result<RawFrame, String> {
    let deadline = std::time::Instant::now() + wait;
    loop {
        if let Some(f) = frames.latest() {
            return Ok(f);
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!(
                "no frame from the compositor after {}s (rerun with FREEFALL_DEBUG_PW=1 to see the PipeWire stream)",
                wait.as_secs()
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// Capture over a portal stream.
pub struct PortalCapture {
    session: Rc<PortalSession>,
    frames: Box<dyn FrameSource>,
    /// Private mode: the app instance the user picked the window for.
    target: Option<TargetBinding>,
}

impl PortalCapture {
    pub fn new(session: Rc<PortalSession>, frames: Box<dyn FrameSource>, target: Option<TargetBinding>) -> Self {
        PortalCapture {
            session,
            frames,
            target,
        }
    }

    fn frame_size(&self) -> Option<[u32; 2]> {
        self.frames.latest().map(|f| [f.width, f.height])
    }

    fn bounds(&self) -> Option<[f64; 4]> {
        let b = self.session.stream.bounds(self.frame_size())?;
        // A window stream is its own display: origin at 0,0.
        Some(if self.target.is_some() {
            [0.0, 0.0, b[2], b[3]]
        } else {
            b
        })
    }
}

impl Capture for PortalCapture {
    fn displays(&self) -> Vec<DisplayInfo> {
        let Some(b) = self.bounds() else { return Vec::new() };
        let scale = self.frame_size().map(|f| f[0] as f64 / b[2]).unwrap_or(1.0);
        vec![DisplayInfo {
            id: 1,
            width_pt: b[2],
            height_pt: b[3],
            scale,
            origin: [b[0], b[1]],
        }]
    }

    fn display_bounds(&self, display: u32) -> Option<[f64; 4]> {
        (display == 1).then(|| self.bounds()).flatten()
    }

    fn windows(&self) -> Vec<WindowInfo> {
        match self.target {
            Some(t) => portal::private_window(&self.session.stream, t, self.frame_size()),
            None => Vec::new(),
        }
    }

    fn grab(&mut self, _display: u32, plan: &CapturePlan) -> Result<Frame, String> {
        let f = first_frame(self.frames.as_ref(), FIRST_FRAME_WAIT)?;
        let bounds = self.bounds().ok_or("unknown stream size")?;
        let rgb = pixels::to_rgb(&f.data, f.width, f.height, f.stride, f.format)?;
        let full = Canvas {
            width: f.width,
            height: f.height,
            rgb,
        };
        // The plan's region in buffer pixels (HiDPI buffers are larger than points).
        let region = [
            plan.region[0] - bounds[0],
            plan.region[1] - bounds[1],
            plan.region[2],
            plan.region[3],
        ];
        let r = pixels::to_canvas(region, [0.0, 0.0, bounds[2], bounds[3]], [f.width, f.height]);
        let mut canvas = Canvas::black(r[2].max(1) as u32, r[3].max(1) as u32);
        canvas.paste(&full.rgb, full.width, full.height, -r[0], -r[1], [0, 0, r[2], r[3]]);
        let owner = match (plan.keep.is_some(), self.target) {
            (false, _) => None,
            // The compositor streams only the picked window.
            (true, Some(t)) if self.session.stream.source_type == Some(portal::SOURCE_WINDOW) => Some(t),
            (true, _) => return Err("Private mode without a window stream".into()),
        };
        let canvas = canvas.fit_width(pixels::MAX_FRAME_WIDTH);
        Ok(Frame {
            jpeg: canvas.jpeg(pixels::JPEG_QUALITY)?,
            width: canvas.width,
            height: canvas.height,
            owner,
        })
    }
}

// ------------------------------------------------------------------ drive-mode input

/// RemoteDesktop portal input for drive mode (the user allowed it in the
/// compositor's dialog).
/// Is the bound target's window the active one (AT-SPI)? Keys are sent to
/// whatever window is active, so Private-mode keys wait for this.
pub type FocusCheck = Box<dyn FnMut() -> Result<bool, String>>;

pub struct RemoteInput {
    session: Rc<PortalSession>,
    focus: Option<FocusCheck>,
}

impl RemoteInput {
    pub fn new(session: Rc<PortalSession>) -> Self {
        RemoteInput { session, focus: None }
    }

    pub fn with_focus_check(mut self, check: FocusCheck) -> Self {
        self.focus = Some(check);
        self
    }
}

/// How long the first key of a batch waits for the target to become active
/// (a click just before it takes a moment to move focus).
const FOCUS_WAIT: std::time::Duration = std::time::Duration::from_millis(500);

/// Private mode: keys only while the target's window is active, and none
/// when that can not be checked. Full screen (no target): the user allowed
/// any app.
pub fn keys_allowed(target: Option<TargetBinding>, focus: Option<&mut FocusCheck>) -> Result<(), String> {
    if target.is_none() {
        return Ok(());
    }
    let Some(check) = focus else {
        return Err("bad_command: keys refused: can not tell whether the target app is focused".into());
    };
    let deadline = std::time::Instant::now() + FOCUS_WAIT;
    loop {
        if check()? {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(
                "bad_command: keys refused: the target app is not the focused window (click into it first)".into(),
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

impl Input for RemoteInput {
    fn name(&self) -> &'static str {
        "portal-remote-desktop"
    }

    fn post(
        &mut self,
        events: &[PlannedEvent],
        mode: Mode,
        target: Option<TargetBinding>,
    ) -> Result<&'static str, String> {
        if mode != Mode::Drive {
            return input::ElementsOnly.post(events, mode, target);
        }
        let s = &self.session;
        let handle = ObjectPath::from(&s.handle);
        let origin = s.stream.position.unwrap_or([0, 0]);
        let mut keys_checked = false;
        for op in input::ops(events)? {
            if matches!(op, Op::Key { .. }) && !keys_checked {
                keys_allowed(target, self.focus.as_mut())?;
                keys_checked = true;
            }
            match op {
                Op::Motion { x, y } => {
                    if std::env::var_os("FREEFALL_DEBUG_PW").is_some() {
                        eprintln!(
                            "portal: pointer to {x:.1},{y:.1} (stream {:.1},{:.1})",
                            x - origin[0] as f64,
                            y - origin[1] as f64
                        );
                    }
                    s.notify(
                        "NotifyPointerMotionAbsolute",
                        &(
                            &handle,
                            Options::new(),
                            s.stream.node,
                            x - origin[0] as f64,
                            y - origin[1] as f64,
                        ),
                    )?
                }
                Op::Button { button, press } => s.notify(
                    "NotifyPointerButton",
                    &(&handle, Options::new(), keysyms::evdev_button(button), press as u32),
                )?,
                Op::Scroll { x_button, count } => {
                    let axis: u32 = if x_button >= 6 { 1 } else { 0 };
                    let steps = if x_button == 4 || x_button == 6 {
                        -(count as i32)
                    } else {
                        count as i32
                    };
                    s.notify("NotifyPointerAxisDiscrete", &(&handle, Options::new(), axis, steps))?
                }
                Op::Key { keysym, press } => s.notify(
                    "NotifyKeyboardKeysym",
                    &(&handle, Options::new(), keysym as i32, press as u32),
                )?,
                Op::Sleep { ms } => std::thread::sleep(std::time::Duration::from_millis(ms)),
            }
        }
        Ok("hid-events")
    }
}

// ------------------------------------------------------------------ stop shortcut

/// Bind the stop shortcut through the GlobalShortcuts portal and report its
/// activations from a thread. Fails when the portal backend lacks it.
pub fn start_shortcut_monitor(tx: Sender<monitor::Signal>) -> Result<(), String> {
    const GS: &str = "org.freedesktop.portal.GlobalShortcuts";
    let mut p = Portal::connect()?;
    let session = p.create_session(GS)?;
    let token = p.token();
    let mut o = Options::new();
    o.insert("handle_token", Value::from(token.as_str()));
    let mut props: HashMap<&str, Value> = HashMap::new();
    props.insert("description", Value::from("Stop Freefall (everything it is doing)"));
    props.insert("preferred_trigger", Value::from(monitor::STOP_SHORTCUT_TRIGGER));
    let shortcuts = vec![(monitor::STOP_SHORTCUT_ID, props)];
    let results = p.request(
        GS,
        "BindShortcuts",
        &token,
        &(ObjectPath::from(&session), shortcuts, "", o),
    )?;
    // Only a shortcut the compositor bound to real keys can stop the agent.
    let bound = results.get("shortcuts").map(|v| parse_shortcuts(v)).unwrap_or_default();
    monitor::bound_trigger(&bound)?;
    let proxy = zbus::blocking::proxy::Builder::<zbus::blocking::Proxy>::new(&p.conn)
        .destination(DESTINATION)
        .map_err(e)?
        .path(OBJECT)
        .map_err(e)?
        .interface(GS)
        .map_err(e)?
        .cache_properties(CacheProperties::No)
        .build()
        .map_err(e)?;
    let activated = proxy.receive_signal("Activated").map_err(e)?;
    std::thread::Builder::new()
        .name("freefall-stop-shortcut".into())
        .spawn(move || {
            let _keep = (p, session.clone());
            for msg in activated {
                let Ok((handle, id, _ts, _o)) = msg
                    .body()
                    .deserialize::<(OwnedObjectPath, String, u64, HashMap<String, OwnedValue>)>()
                else {
                    continue;
                };
                if handle != session {
                    continue;
                }
                if let Some(ev) = monitor::shortcut_activated(&id)
                    && tx.send(ev).is_err()
                {
                    return;
                }
            }
        })
        .map_err(|err| format!("shortcut thread: {err}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    /// A compositor whose first frame arrives `after` the stream connects.
    struct Late {
        ready: Instant,
        frame: RawFrame,
        polls: Mutex<u32>,
    }

    impl FrameSource for Late {
        fn latest(&self) -> Option<RawFrame> {
            *self.polls.lock().unwrap() += 1;
            (Instant::now() >= self.ready).then(|| self.frame.clone())
        }
    }

    fn late(after: Duration) -> Late {
        Late {
            ready: Instant::now() + after,
            frame: RawFrame {
                width: 2,
                height: 1,
                stride: 8,
                format: PixelFormat::BGRX,
                data: vec![0; 8],
            },
            polls: Mutex::new(0),
        }
    }

    #[test]
    fn private_keys_wait_for_the_target_and_fail_closed() {
        let app = Some(TargetBinding { pid: 1, start_time: 2 });
        assert!(keys_allowed(None, None).is_ok(), "full screen: any app");
        assert!(keys_allowed(app, None).is_err(), "no check: no keys");
        let mut no: FocusCheck = Box::new(|| Ok(false));
        let t = Instant::now();
        assert!(
            keys_allowed(app, Some(&mut no))
                .unwrap_err()
                .contains("not the focused window")
        );
        assert!(t.elapsed() >= FOCUS_WAIT);
        let mut n = 0;
        let mut later: FocusCheck = Box::new(move || {
            n += 1;
            Ok(n > 3)
        });
        assert!(
            keys_allowed(app, Some(&mut later)).is_ok(),
            "focus that arrives in time"
        );
        let mut broken: FocusCheck = Box::new(|| Err("bus gone".into()));
        assert!(keys_allowed(app, Some(&mut broken)).is_err());
    }

    #[test]
    fn first_frame_waits_for_a_slow_compositor() {
        // GNOME: the session starts while the stream is still Paused.
        let src = late(Duration::from_millis(150));
        let f = first_frame(&src, Duration::from_secs(2)).unwrap();
        assert_eq!([f.width, f.height], [2, 1]);
        assert!(*src.polls.lock().unwrap() > 1, "it polled until the frame came");
    }

    #[test]
    fn first_frame_returns_at_once_when_a_frame_is_there() {
        let src = late(Duration::ZERO);
        let t = Instant::now();
        first_frame(&src, Duration::from_secs(2)).unwrap();
        assert!(t.elapsed() < Duration::from_millis(100));
        assert_eq!(*src.polls.lock().unwrap(), 1);
    }

    #[test]
    fn first_frame_gives_up_and_says_how_to_debug() {
        let src = late(Duration::from_secs(60));
        let e = first_frame(&src, Duration::from_millis(100)).unwrap_err();
        assert!(e.contains("no frame from the compositor") && e.contains("FREEFALL_DEBUG_PW=1"));
    }
}
