//! A plugin in a file of its own: it notes each message with one id, and puts a message of its own after it.
//!
//! `cargo build --release --example announce` makes `target/release/examples/libannounce.so` (`announce.dll` on Windows). Copy
//! that to the `plugins` folder beside `iris`, and name it in the settings:
//!
//! ```toml
//! [[plugins]]
//! name = "announce"
//! config = { id = 45 }
//! ```
//!
//! A plugin in its own repository is a library crate with `crate-type = ["cdylib"]` that depends on `iris-plugin`
//! (`plugin-api` here).

use iris_plugin::{Actions, CallResponse, Message, Plugin, ResponseActions};
use serde::Deserialize;

const DONE: &[u8] = b"done";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    id: u32,
    /// The message put after it has this id.
    after: Option<u32>,
    /// Calls whose path ends so have their responses noted.
    call: Option<String>,
}

struct Announce(Config);

impl Announce {
    fn new(config: Config) -> Result<Self, String> {
        if config.after == Some(config.id) {
            return Err("after is the same as id".into());
        }
        Ok(Self(config))
    }
}

impl Plugin for Announce {
    fn wants(&self, _: iris_plugin::Direction, id: u32) -> bool {
        id == self.0.id
    }

    fn on_message(&mut self, message: &Message, actions: &mut Actions) {
        actions.note(format!(
            "{} bytes from {}",
            message.payload.len(),
            message.client
        ));
        if let Some(after) = self.0.after {
            actions.insert_after(after, DONE.to_vec());
        }
        // So that the tests see what Iris makes of a plugin that breaks.
        assert!(!message.payload.is_empty(), "an empty message");
    }

    fn wants_call(&self, path: &str) -> bool {
        self.0
            .call
            .as_deref()
            .is_some_and(|end| path.ends_with(end))
    }

    fn on_response(&mut self, response: &CallResponse, actions: &mut ResponseActions) {
        actions.note(format!("{} bytes", response.message.len()));
        actions.replace([response.message, DONE].concat());
    }
}

iris_plugin::export!(Announce::new);
