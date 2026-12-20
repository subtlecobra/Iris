//! What a plugin for Iris is written with. A plugin is Rust code that sees each message of the shard channel's reliable layer,
//! and the responses to the gRPC calls it asks for, and may change them.
//!
//! It implements [`Plugin`] and is a library of its own (`crate-type = ["cdylib"]`) that says with [`export!`] how it is made from
//! its settings. Iris loads it from its `plugins` folder. `examples/announce.rs` in Iris's repository is a whole one.

pub mod abi;

use std::net::SocketAddr;

use serde::Deserialize;

/// Makes this library a plugin file. The function it is given makes the plugin from its settings (`config` in the settings
/// file, `{}` when absent): `fn(Config) -> Result<impl Plugin, String>`, where `Config` is any type serde can read.
#[macro_export]
macro_rules! export {
    ($build:expr) => {
        #[no_mangle]
        pub extern "C" fn iris_plugin() -> *const $crate::abi::Table {
            extern "C" fn create(
                config: $crate::abi::Bytes,
                emit: $crate::abi::Emit,
                context: *mut ::std::ffi::c_void,
            ) -> *mut ::std::ffi::c_void {
                $crate::abi::create(config, emit, context, $build)
            }
            static TABLE: $crate::abi::Table = $crate::abi::Table::new(create);
            &TABLE
        }
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// From the game client to the shard.
    ToServer,
    /// From the shard to the game client.
    ToClient,
}

impl Direction {
    pub fn label(self) -> &'static str {
        match self {
            Direction::ToServer => "C>S",
            Direction::ToClient => "S>C",
        }
    }
}

/// One message on its way through the proxy.
#[derive(Clone, Copy, Debug)]
pub struct Message<'a> {
    /// The game client whose session this is.
    pub client: SocketAddr,
    pub direction: Direction,
    pub id: u32,
    /// The payload, as the plugins before this one left it.
    pub payload: &'a [u8],
}

/// What a plugin wants done about the message it was shown. Nothing asked for, the message passes as it is.
#[derive(Debug, Default)]
pub struct Actions {
    #[doc(hidden)]
    pub dropped: bool,
    #[doc(hidden)]
    pub payload: Option<Vec<u8>>,
    #[doc(hidden)]
    pub before: Vec<(u32, Vec<u8>)>,
    #[doc(hidden)]
    pub after: Vec<(u32, Vec<u8>)>,
    #[doc(hidden)]
    pub replies: Vec<(u32, Vec<u8>)>,
    #[doc(hidden)]
    pub notes: Vec<String>,
}

impl Actions {
    /// The message is not forwarded, and the plugins after this one do not see it.
    pub fn drop_message(&mut self) {
        self.dropped = true;
    }

    /// The message goes on with this payload.
    pub fn replace(&mut self, payload: Vec<u8>) {
        self.payload = Some(payload);
    }

    /// A new message goes before this one, in the same packet. Other plugins do not see it.
    pub fn insert_before(&mut self, id: u32, payload: Vec<u8>) {
        self.before.push((id, payload));
    }

    /// A new message goes after this one, in the same packet. Other plugins do not see it.
    pub fn insert_after(&mut self, id: u32, payload: Vec<u8>) {
        self.after.push((id, payload));
    }

    /// A new message goes back to the side this one came from. It waits for the next data packet to that side, since a
    /// packet of its own would break the sequence numbers. Other plugins do not see it.
    pub fn reply(&mut self, id: u32, payload: Vec<u8>) {
        self.replies.push((id, payload));
    }

    /// A line for the console and the log.
    pub fn note(&mut self, line: impl Into<String>) {
        self.notes.push(line.into());
    }
}

/// One message of the response to a gRPC call the game made to the endpoint.
#[derive(Clone, Copy, Debug)]
pub struct CallResponse<'a> {
    /// The game's connection.
    pub client: SocketAddr,
    /// The call: `/package.Service/Method`.
    pub path: &'a str,
    /// The protobuf message, decompressed, as the plugins before this one left it.
    pub message: &'a [u8],
}

/// What a plugin wants done about the response message it was shown. Nothing asked for, it passes as it is.
#[derive(Debug, Default)]
pub struct ResponseActions {
    #[doc(hidden)]
    pub message: Option<Vec<u8>>,
    #[doc(hidden)]
    pub notes: Vec<String>,
}

impl ResponseActions {
    /// The response goes on with this message.
    pub fn replace(&mut self, message: Vec<u8>) {
        self.message = Some(message);
    }

    /// A line for the console and the log.
    pub fn note(&mut self, line: impl Into<String>) {
        self.notes.push(line.into());
    }

    /// The message given to `replace`, for a plugin's own tests.
    pub fn replaced(&self) -> Option<&[u8]> {
        self.message.as_deref()
    }
}

/// A plugin. Its calls come one at a time, for all sessions, and hold the traffic up until they return: they must be quick.
/// One that panics is turned off until the plugins file is read again, and the message passes as if it had not been there.
pub trait Plugin: Send {
    /// Whether `on_message` is called for messages with this id going this way.
    fn wants(&self, _direction: Direction, _id: u32) -> bool {
        true
    }

    /// One message. Those split over several packets are not shown, and a resent packet's messages are shown again.
    fn on_message(&mut self, _message: &Message, _actions: &mut Actions) {}

    /// Whether `on_response` is called for the responses to calls of this path (`/package.Service/Method`).
    fn wants_call(&self, _path: &str) -> bool {
        false
    }

    /// One message of a response. A call that streams its response has several, each shown as it comes.
    fn on_response(&mut self, _response: &CallResponse, _actions: &mut ResponseActions) {}

    /// The session of `client` ended: a place to forget what was kept for it.
    fn on_session_end(&mut self, _client: SocketAddr) {}
}
