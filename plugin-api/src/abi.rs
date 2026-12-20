//! How Iris and a plugin in a file of its own talk. The two may be built by different compilers, so nothing of Rust's own
//! layout passes between them: only the C types here, and bytes that stay with the side that made them.
//!
//! The file exports one function, [`ENTRY`], which returns a [`Table`]. Its first field is the version of this interface and
//! stays the first in all of them, so Iris can refuse a plugin made for another version before it reads the rest.
//!
//! No panic passes between the two: the plugin's side catches it and returns [`PANICKED`].

use std::{
    ffi::c_void,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    panic::{catch_unwind, AssertUnwindSafe},
};

use serde::de::DeserializeOwned;

use crate::{Actions, CallResponse, Direction, Message, Plugin, ResponseActions};

/// Raised with every change of what is in this file.
pub const VERSION: u32 = 1;
/// The name of the function a plugin file exports.
pub const ENTRY: &[u8] = b"iris_plugin";
/// The type of that function.
pub type Entry = extern "C" fn() -> *const Table;

pub const NO: u8 = 0;
pub const YES: u8 = 1;
pub const PANICKED: u8 = 2;

const TO_SERVER: u8 = 0;
const TO_CLIENT: u8 = 1;

/// What a call of [`Emit`] gives.
pub const EMIT_ERROR: u8 = 0;
const EMIT_NOTE: u8 = 1;
const EMIT_DROP: u8 = 2;
const EMIT_REPLACE: u8 = 3;
const EMIT_BEFORE: u8 = 4;
const EMIT_AFTER: u8 = 5;
const EMIT_REPLY: u8 = 6;

/// Bytes of the caller, valid during the call.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Bytes {
    start: *const u8,
    length: usize,
}

impl Bytes {
    pub fn new(bytes: &[u8]) -> Self {
        Self {
            start: bytes.as_ptr(),
            length: bytes.len(),
        }
    }

    /// # Safety
    /// It was made by [`Bytes::new`] from bytes that outlive `'a`.
    pub unsafe fn get<'a>(self) -> &'a [u8] {
        std::slice::from_raw_parts(self.start, self.length)
    }
}

/// A client's address.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Client {
    /// An IPv4 address is mapped to IPv6.
    ip: [u8; 16],
    port: u16,
}

impl From<SocketAddr> for Client {
    fn from(address: SocketAddr) -> Self {
        let ip = match address.ip() {
            IpAddr::V4(ip) => ip.to_ipv6_mapped(),
            IpAddr::V6(ip) => ip,
        };
        Self {
            ip: ip.octets(),
            port: address.port(),
        }
    }
}

impl From<Client> for SocketAddr {
    fn from(client: Client) -> Self {
        (Ipv6Addr::from(client.ip).to_canonical(), client.port).into()
    }
}

pub fn direction_code(direction: Direction) -> u8 {
    match direction {
        Direction::ToServer => TO_SERVER,
        Direction::ToClient => TO_CLIENT,
    }
}

fn direction_of(code: u8) -> Direction {
    if code == TO_SERVER {
        Direction::ToServer
    } else {
        Direction::ToClient
    }
}

/// Gives Iris one thing the plugin wants: its `context`, which thing (`EMIT_*`), a message id where there is one, and bytes.
pub type Emit = extern "C" fn(*mut c_void, u8, u32, Bytes);

/// What a plugin file offers. `*mut c_void` is the plugin that `create` made.
#[repr(C)]
pub struct Table {
    pub version: u32,
    /// Makes the plugin from its settings (JSON), or returns null after it emitted the reason.
    pub create: extern "C" fn(Bytes, Emit, *mut c_void) -> *mut c_void,
    pub destroy: unsafe extern "C" fn(*mut c_void),
    pub wants: unsafe extern "C" fn(*mut c_void, u8, u32) -> u8,
    pub on_message:
        unsafe extern "C" fn(*mut c_void, Client, u8, u32, Bytes, Emit, *mut c_void) -> u8,
    pub wants_call: unsafe extern "C" fn(*mut c_void, Bytes) -> u8,
    pub on_response:
        unsafe extern "C" fn(*mut c_void, Client, Bytes, Bytes, Emit, *mut c_void) -> u8,
    pub on_session_end: unsafe extern "C" fn(*mut c_void, Client) -> u8,
}

impl Table {
    pub const fn new(create: extern "C" fn(Bytes, Emit, *mut c_void) -> *mut c_void) -> Self {
        Self {
            version: VERSION,
            create,
            destroy,
            wants,
            on_message,
            wants_call,
            on_response,
            on_session_end,
        }
    }
}

/// What `create` returns points to this: a pointer to a trait object is two, too many for C.
type Made = Box<dyn Plugin>;

/// The plugin's side of `create`, for `export!`.
pub fn create<C, P>(
    config: Bytes,
    emit: Emit,
    context: *mut c_void,
    build: fn(C) -> Result<P, String>,
) -> *mut c_void
where
    C: DeserializeOwned,
    P: Plugin + 'static,
{
    let make = || {
        // Iris's bytes, which it keeps during this call.
        let config = unsafe { config.get() };
        let config = serde_json::from_slice(config).map_err(|e| format!("config: {e}"))?;
        build(config)
    };
    let made = catch_unwind(AssertUnwindSafe(make))
        .unwrap_or_else(|_| Err("panicked while it was made".into()));
    match made {
        Ok(plugin) => Box::into_raw(Box::new(Box::new(plugin) as Made)).cast(),
        Err(error) => {
            emit(context, EMIT_ERROR, 0, Bytes::new(error.as_bytes()));
            std::ptr::null_mut()
        }
    }
}

/// # Safety
/// `plugin` came from `create`, and nothing else uses it during the call. The same goes for the functions below.
unsafe fn with<'a>(plugin: *mut c_void) -> &'a mut Made {
    &mut *plugin.cast::<Made>()
}

fn guarded(call: impl FnOnce() -> bool) -> u8 {
    match catch_unwind(AssertUnwindSafe(call)) {
        Ok(false) => NO,
        Ok(true) => YES,
        Err(_) => PANICKED,
    }
}

unsafe extern "C" fn destroy(plugin: *mut c_void) {
    let plugin = Box::from_raw(plugin.cast::<Made>());
    let _ = catch_unwind(AssertUnwindSafe(|| drop(plugin)));
}

unsafe extern "C" fn wants(plugin: *mut c_void, direction: u8, id: u32) -> u8 {
    guarded(|| with(plugin).wants(direction_of(direction), id))
}

unsafe extern "C" fn on_message(
    plugin: *mut c_void,
    client: Client,
    direction: u8,
    id: u32,
    payload: Bytes,
    emit: Emit,
    context: *mut c_void,
) -> u8 {
    guarded(|| {
        let message = Message {
            client: client.into(),
            direction: direction_of(direction),
            id,
            payload: payload.get(),
        };
        let mut actions = Actions::default();
        with(plugin).on_message(&message, &mut actions);
        let give = |what, id, bytes: &[u8]| emit(context, what, id, Bytes::new(bytes));
        for note in &actions.notes {
            give(EMIT_NOTE, 0, note.as_bytes());
        }
        for (what, messages) in [
            (EMIT_BEFORE, &actions.before),
            (EMIT_AFTER, &actions.after),
            (EMIT_REPLY, &actions.replies),
        ] {
            for (id, payload) in messages {
                give(what, *id, payload);
            }
        }
        if let Some(payload) = &actions.payload {
            give(EMIT_REPLACE, 0, payload);
        }
        if actions.dropped {
            give(EMIT_DROP, 0, &[]);
        }
        false
    })
}

unsafe extern "C" fn wants_call(plugin: *mut c_void, path: Bytes) -> u8 {
    guarded(|| with(plugin).wants_call(&String::from_utf8_lossy(path.get())))
}

unsafe extern "C" fn on_response(
    plugin: *mut c_void,
    client: Client,
    path: Bytes,
    message: Bytes,
    emit: Emit,
    context: *mut c_void,
) -> u8 {
    guarded(|| {
        let response = CallResponse {
            client: client.into(),
            path: &String::from_utf8_lossy(path.get()),
            message: message.get(),
        };
        let mut actions = ResponseActions::default();
        with(plugin).on_response(&response, &mut actions);
        for note in &actions.notes {
            emit(context, EMIT_NOTE, 0, Bytes::new(note.as_bytes()));
        }
        if let Some(message) = &actions.message {
            emit(context, EMIT_REPLACE, 0, Bytes::new(message));
        }
        false
    })
}

unsafe extern "C" fn on_session_end(plugin: *mut c_void, client: Client) -> u8 {
    guarded(|| {
        with(plugin).on_session_end(client.into());
        false
    })
}

/// Iris's side of [`Emit`]: what was given, in order.
#[derive(Default)]
pub struct Given(Vec<(u8, u32, Vec<u8>)>);

impl Given {
    /// The two last arguments of the functions that emit. They are for that one call.
    pub fn receiver(&mut self) -> (Emit, *mut c_void) {
        extern "C" fn receive(context: *mut c_void, what: u8, id: u32, bytes: Bytes) {
            // The `Given` that `receiver` was called on, and bytes the plugin keeps during this call.
            let (given, bytes) = unsafe { (&mut *context.cast::<Given>(), bytes.get()) };
            given.0.push((what, id, bytes.to_vec()));
        }
        (receive, (self as *mut Self).cast())
    }

    /// The reason `create` gave.
    pub fn error(self) -> String {
        let reason = self.0.into_iter().find(|given| given.0 == EMIT_ERROR);
        reason.map_or("gave no reason".into(), |given| text(given.2))
    }

    pub fn actions(self, actions: &mut Actions) {
        for (what, id, bytes) in self.0 {
            match what {
                EMIT_NOTE => actions.note(text(bytes)),
                EMIT_DROP => actions.drop_message(),
                EMIT_REPLACE => actions.replace(bytes),
                EMIT_BEFORE => actions.insert_before(id, bytes),
                EMIT_AFTER => actions.insert_after(id, bytes),
                EMIT_REPLY => actions.reply(id, bytes),
                _ => {}
            }
        }
    }

    pub fn response_actions(self, actions: &mut ResponseActions) {
        for (what, _, bytes) in self.0 {
            match what {
                EMIT_NOTE => actions.note(text(bytes)),
                EMIT_REPLACE => actions.replace(bytes),
                _ => {}
            }
        }
    }
}

fn text(bytes: Vec<u8>) -> String {
    String::from_utf8_lossy(&bytes).into_owned()
}
