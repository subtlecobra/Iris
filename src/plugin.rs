//! The plugins: Rust code that sees each message of the shard channel's reliable layer, and the responses to the gRPC calls it
//! asks for, and may change them.
//!
//! A plugin implements [`Plugin`] and is offered to [`crate::run`] as a [`PluginKind`]. The plugins file (`--plugins`)
//! names the ones to use, in order, with their settings:
//!
//! ```json
//! { "plugins": [ { "name": "limiter", "enabled": true, "config": { "id": 45, "limit": 3 } } ] }
//! ```
//!
//! The configuration file (`config.rs`) can hold the same as `[[plugins]]` instead.
//!
//! The file is read again when it changes, which makes every plugin anew: what they remembered is gone.

use std::{
    borrow::Cow,
    net::SocketAddr,
    panic::{catch_unwind, AssertUnwindSafe},
    path::{Path, PathBuf},
};

use serde::{de::DeserializeOwned, Deserialize};
use serde_json::Value;

use crate::{config, wire::frame_message};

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
    dropped: bool,
    payload: Option<Vec<u8>>,
    before: Vec<(u32, Vec<u8>)>,
    after: Vec<(u32, Vec<u8>)>,
    replies: Vec<(u32, Vec<u8>)>,
    notes: Vec<String>,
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
    message: Option<Vec<u8>>,
    notes: Vec<String>,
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

type Build = Box<dyn Fn(Value) -> Result<Box<dyn Plugin>, String> + Send + Sync>;

/// A plugin the plugins file can name.
pub struct PluginKind {
    name: &'static str,
    build: Build,
}

impl PluginKind {
    /// `build` makes the plugin from its settings (`config` in the plugins file, `{}` when absent).
    pub fn new<C, P, F>(name: &'static str, build: F) -> Self
    where
        C: DeserializeOwned,
        P: Plugin + 'static,
        F: Fn(C) -> Result<P, String> + Send + Sync + 'static,
    {
        Self {
            name,
            build: Box::new(move |config| {
                let config = serde_json::from_value(config).map_err(|e| format!("config: {e}"))?;
                Ok(Box::new(build(config)?))
            }),
        }
    }
}

/// Where the plugins to use are named.
#[derive(Clone, Debug)]
pub(crate) enum PluginsFile {
    /// The plugins file (JSON).
    Own(PathBuf),
    /// The configuration file (TOML), among the other settings.
    Config(PathBuf),
}

impl PluginsFile {
    pub fn path(&self) -> &Path {
        match self {
            PluginsFile::Own(path) | PluginsFile::Config(path) => path,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    plugins: Vec<Entry>,
}

/// The part of the configuration file that is read here.
#[derive(Deserialize)]
struct ConfigSettings {
    #[serde(default)]
    plugins: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    #[serde(default = "enabled_by_default")]
    enabled: bool,
    #[serde(default = "no_config")]
    config: Value,
}

fn enabled_by_default() -> bool {
    true
}

fn no_config() -> Value {
    Value::Object(Default::default())
}

struct Loaded {
    name: &'static str,
    plugin: Box<dyn Plugin>,
    /// It panicked, so it is not called any more.
    failed: bool,
}

impl Loaded {
    /// Runs `call` on the plugin unless it has failed. Whether it ran to its end.
    fn guarded(&mut self, notes: &mut Vec<String>, call: impl FnOnce(&mut dyn Plugin)) -> bool {
        if self.failed {
            return false;
        }
        self.failed = catch_unwind(AssertUnwindSafe(|| call(self.plugin.as_mut()))).is_err();
        if self.failed {
            notes.push(format!(
                "{}: panicked, off until the plugins file changes",
                self.name
            ));
        }
        !self.failed
    }
}

/// The plugins in use, in the order of the plugins file.
#[derive(Default)]
pub(crate) struct Plugins {
    loaded: Vec<Loaded>,
}

/// What the plugins made of one packet's messages.
#[derive(Default)]
pub(crate) struct Outcome {
    /// The new message area, when it changed.
    pub area: Option<Vec<u8>>,
    pub notes: Vec<String>,
    /// Framed messages for the side the packet came from, to go out with its next packet.
    pub replies: Vec<Vec<u8>>,
}

impl Plugins {
    pub fn load(file: &PluginsFile, kinds: &[PluginKind]) -> Result<Self, String> {
        std::fs::read_to_string(file.path())
            .map_err(|e| e.to_string())
            .and_then(|text| match file {
                PluginsFile::Own(_) => Self::parse(&text, kinds),
                PluginsFile::Config(_) => {
                    let settings: ConfigSettings = config::parse(&text)?;
                    Self::build(settings.plugins, kinds)
                }
            })
            .map_err(|e| format!("{}: {e}", file.path().display()))
    }

    pub fn parse(text: &str, kinds: &[PluginKind]) -> Result<Self, String> {
        let settings: Settings = serde_json::from_str(text).map_err(|e| e.to_string())?;
        Self::build(settings.plugins, kinds)
    }

    fn build(entries: Vec<Entry>, kinds: &[PluginKind]) -> Result<Self, String> {
        let mut loaded = Vec::new();
        for entry in entries {
            let Some(kind) = kinds.iter().find(|kind| kind.name == entry.name) else {
                let known: Vec<_> = kinds.iter().map(|kind| kind.name).collect();
                return Err(format!(
                    "no plugin is named {:?}, only: {}",
                    entry.name,
                    known.join(", ")
                ));
            };
            if !entry.enabled {
                continue;
            }
            let plugin = catch_unwind(AssertUnwindSafe(|| (kind.build)(entry.config)))
                .unwrap_or_else(|_| Err("panicked while it was made".into()))
                .map_err(|e| format!("plugin {}: {e}", kind.name))?;
            loaded.push(Loaded {
                name: kind.name,
                plugin,
                failed: false,
            });
        }
        Ok(Self { loaded })
    }

    /// The plugins in use, for the startup and reload notes.
    pub fn describe(&self) -> String {
        if self.loaded.is_empty() {
            return "no plugins".into();
        }
        let names: Vec<_> = self.loaded.iter().map(|loaded| loaded.name).collect();
        format!("plugins: {}", names.join(", "))
    }

    /// Shows the messages of one packet to the plugins and does what they ask.
    pub fn apply(
        &mut self,
        client: SocketAddr,
        direction: Direction,
        messages: &[(u32, &[u8])],
    ) -> Outcome {
        let mut outcome = Outcome::default();
        let mut area = Vec::new();
        let mut changed = false;
        for &(id, payload) in messages {
            let mut payload = Cow::Borrowed(payload);
            let mut dropped = false;
            let (mut before, mut after) = (Vec::new(), Vec::new());
            for loaded in &mut self.loaded {
                let message = Message {
                    client,
                    direction,
                    id,
                    payload: &payload,
                };
                let mut actions = Actions::default();
                let finished = loaded.guarded(&mut outcome.notes, |plugin| {
                    if plugin.wants(direction, id) {
                        plugin.on_message(&message, &mut actions);
                    }
                });
                if !finished {
                    continue;
                }
                let mut note = |what: String| {
                    outcome.notes.push(format!(
                        "{}: {} message {id}: {what}",
                        loaded.name,
                        direction.label()
                    ))
                };
                actions.notes.into_iter().for_each(&mut note);
                for (new, payload) in actions.before {
                    note(format!("message {new} inserted before"));
                    before.extend(frame_message(new, &payload));
                    changed = true;
                }
                for (new, payload) in actions.after {
                    note(format!("message {new} inserted after"));
                    after.extend(frame_message(new, &payload));
                    changed = true;
                }
                for (new, payload) in actions.replies {
                    note(format!("answered with message {new}"));
                    outcome.replies.push(frame_message(new, &payload));
                }
                if actions.dropped {
                    note("dropped".into());
                    dropped = true;
                    changed = true;
                    break;
                }
                if let Some(new) = actions.payload {
                    note("replaced".into());
                    payload = Cow::Owned(new);
                    changed = true;
                }
            }
            area.extend(before);
            if !dropped {
                area.extend(frame_message(id, &payload));
            }
            area.extend(after);
        }
        outcome.area = changed.then_some(area);
        outcome
    }

    /// Whether a plugin in use wants the responses to calls of `path`.
    pub fn wants_call(&mut self, path: &str) -> bool {
        let mut wanted = false;
        for loaded in &mut self.loaded {
            // A panic here turns the plugin off too; only the panic's own message says so.
            loaded.guarded(&mut Vec::new(), |plugin| wanted |= plugin.wants_call(path));
        }
        wanted
    }

    /// Shows one response message to the plugins. Returns the new one when it changed, and lines for the log.
    pub fn response(
        &mut self,
        client: SocketAddr,
        path: &str,
        message: &[u8],
    ) -> (Option<Vec<u8>>, Vec<String>) {
        let mut changed: Option<Vec<u8>> = None;
        let mut notes = Vec::new();
        for loaded in &mut self.loaded {
            let response = CallResponse {
                client,
                path,
                message: changed.as_deref().unwrap_or(message),
            };
            let mut actions = ResponseActions::default();
            let finished = loaded.guarded(&mut notes, |plugin| {
                if plugin.wants_call(path) {
                    plugin.on_response(&response, &mut actions);
                }
            });
            if !finished {
                continue;
            }
            for what in actions.notes {
                notes.push(format!("{}: {path}: {what}", loaded.name));
            }
            if let Some(new) = actions.message {
                notes.push(format!("{}: {path}: response replaced", loaded.name));
                changed = Some(new);
            }
        }
        (changed, notes)
    }

    /// Tells the plugins that the session of `client` ended. Returns lines for the log.
    pub fn session_ended(&mut self, client: SocketAddr) -> Vec<String> {
        let mut notes = Vec::new();
        for loaded in &mut self.loaded {
            loaded.guarded(&mut notes, |plugin| plugin.on_session_end(client));
        }
        notes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: u32 = 27;
    const OTHER_ID: u32 = 5;
    const NEW_ID: u32 = 9;

    #[derive(Deserialize)]
    struct NoConfig {}

    /// A plugin made of one function, called for `ID` only.
    struct Test(fn(&Message, &mut Actions));

    impl Plugin for Test {
        fn wants(&self, _: Direction, id: u32) -> bool {
            id == ID
        }

        fn on_message(&mut self, message: &Message, actions: &mut Actions) {
            (self.0)(message, actions)
        }
    }

    fn kind(name: &'static str, call: fn(&Message, &mut Actions)) -> PluginKind {
        PluginKind::new(name, move |_: NoConfig| Ok(Test(call)))
    }

    /// All of `kinds`, in order.
    fn plugins(kinds: &[PluginKind]) -> Plugins {
        let entries: Vec<_> = kinds
            .iter()
            .map(|kind| format!(r#"{{"name":"{}"}}"#, kind.name))
            .collect();
        Plugins::parse(&format!(r#"{{"plugins":[{}]}}"#, entries.join(",")), kinds).unwrap()
    }

    fn apply(plugins: &mut Plugins) -> Outcome {
        plugins.apply(
            "127.0.0.1:1".parse().unwrap(),
            Direction::ToClient,
            &[(OTHER_ID, &[1, 2]), (ID, &[0xaa, 0xbb])],
        )
    }

    #[test]
    fn nothing_changes_when_no_plugin_asks() {
        let outcome = apply(&mut plugins(&[kind("idle", |_, _| {})]));
        assert!(outcome.area.is_none() && outcome.notes.is_empty() && outcome.replies.is_empty());
    }

    #[test]
    fn a_note_alone_is_not_a_change() {
        let outcome = apply(&mut plugins(&[kind("note", |_, actions| {
            actions.note("seen")
        })]));
        assert!(outcome.area.is_none());
        assert_eq!(outcome.notes, ["note: S>C message 27: seen"]);
    }

    #[test]
    fn plugins_see_what_the_ones_before_them_made() {
        let append = |message: &Message, actions: &mut Actions| {
            actions.replace([message.payload, &[message.payload.len() as u8]].concat())
        };
        let outcome = apply(&mut plugins(&[kind("a", append), kind("b", append)]));
        assert_eq!(
            outcome.area.unwrap(),
            [
                frame_message(OTHER_ID, &[1, 2]),
                frame_message(ID, &[0xaa, 0xbb, 2, 3])
            ]
            .concat()
        );
    }

    #[test]
    fn a_dropped_message_is_replaced_by_the_inserted_ones() {
        let outcome = apply(&mut plugins(&[
            kind("drop", |_, actions| {
                actions.insert_before(NEW_ID, vec![1]);
                actions.insert_after(NEW_ID, vec![2]);
                actions.drop_message();
            }),
            kind("later", |_, actions| actions.note("must not see it")),
        ]));
        assert_eq!(
            outcome.area.unwrap(),
            [
                frame_message(OTHER_ID, &[1, 2]),
                frame_message(NEW_ID, &[1]),
                frame_message(NEW_ID, &[2])
            ]
            .concat()
        );
        assert!(!outcome.notes.iter().any(|note| note.contains("must not")));
    }

    #[test]
    fn a_reply_leaves_the_packet_alone() {
        let outcome = apply(&mut plugins(&[kind("reply", |_, actions| {
            actions.reply(NEW_ID, vec![1])
        })]));
        assert!(outcome.area.is_none());
        assert_eq!(outcome.replies, [frame_message(NEW_ID, &[1])]);
    }

    #[test]
    fn a_plugin_that_panics_is_turned_off_and_the_others_go_on() {
        let mut plugins = plugins(&[
            kind("broken", |_, actions| {
                actions.drop_message();
                panic!("a test panic");
            }),
            kind("works", |_, actions| actions.replace(vec![1])),
        ]);
        let expected = [frame_message(OTHER_ID, &[1, 2]), frame_message(ID, &[1])].concat();
        let first = apply(&mut plugins);
        assert_eq!(first.area.unwrap(), expected);
        assert!(first.notes[0].starts_with("broken: panicked"));
        let second = apply(&mut plugins);
        assert_eq!(second.area.unwrap(), expected);
        assert_eq!(second.notes.len(), 1);
    }

    #[test]
    fn the_plugins_file_is_checked() {
        let kinds = [kind("a", |_, _| {})];
        let parse = |text| Plugins::parse(text, &kinds).map(|plugins| plugins.describe());
        assert_eq!(
            parse(r#"{"plugins":[{"name":"a","enabled":false}]}"#).unwrap(),
            "no plugins"
        );
        assert_eq!(
            parse(r#"{"plugins":[{"name":"a"}]}"#).unwrap(),
            "plugins: a"
        );
        assert!(parse(r#"{"plugins":[{"name":"b"}]}"#).is_err());
        assert!(parse(r#"{"plugins":[{"name":"a","config":3}]}"#).is_err());
        assert!(parse(r#"{"rules":[]}"#).is_err());
    }

    #[test]
    fn the_example_files_load() {
        let example = |name| Path::new(env!("CARGO_MANIFEST_DIR")).join(name);
        let load = |file| Plugins::load(&file, &crate::plugins::bundled()).unwrap();
        let own = load(PluginsFile::Own(example("plugins.example.json")));
        assert_eq!(own.describe(), "plugins: limiter");
        // There it is turned off.
        let config = load(PluginsFile::Config(example("iris.example.toml")));
        assert_eq!(config.describe(), "no plugins");
    }

    #[test]
    fn the_configuration_file_can_hold_the_plugins() {
        let path = std::env::temp_dir().join(format!("iris-plugins-{}.toml", std::process::id()));
        let file = PluginsFile::Config(path.clone());
        let load = |text: &str| {
            std::fs::write(&path, text).unwrap();
            Plugins::load(&file, &crate::plugins::bundled()).map(|plugins| plugins.describe())
        };
        let with = load(
            "debug = true\n[[plugins]]\nname = \"limiter\"\nconfig = { id = 45, limit = 3, direction = \"to_client\" }",
        );
        let without = load("debug = true");
        let wrong = load("[[plugins]]\nname = \"limiter\"\nconfig = { id = \"x\" }");
        std::fs::remove_file(&path).unwrap();
        assert_eq!(with.unwrap(), "plugins: limiter");
        assert_eq!(without.unwrap(), "no plugins");
        assert!(wrong.unwrap_err().contains("plugin limiter: config:"));
    }
}
