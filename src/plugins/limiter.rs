//! An example plugin: lets the first `limit` messages of one id through in each session and drops the rest.
//!
//! ```json
//! { "name": "limiter", "config": { "id": 45, "limit": 3, "direction": "to_client" } }
//! ```

use std::{collections::HashMap, net::SocketAddr};

use serde::Deserialize;

use crate::plugin::{Actions, Direction, Message, Plugin, PluginKind};

const NAME: &str = "limiter";

/// The plugin's `config` in the plugins file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The message id to limit.
    pub id: u32,
    /// How many of them pass in each session.
    pub limit: u32,
    /// Only messages going this way; both ways when absent.
    pub direction: Option<Direction>,
}

pub struct Limiter {
    config: Config,
    /// How many messages passed, for each client with a session.
    passed: HashMap<SocketAddr, u32>,
}

impl Limiter {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            passed: HashMap::new(),
        }
    }
}

impl Plugin for Limiter {
    fn wants(&self, direction: Direction, id: u32) -> bool {
        id == self.config.id && self.config.direction.is_none_or(|only| only == direction)
    }

    fn on_message(&mut self, message: &Message, actions: &mut Actions) {
        let passed = self.passed.entry(message.client).or_default();
        if *passed < self.config.limit {
            *passed += 1;
        } else {
            actions.drop_message();
        }
    }

    fn on_session_end(&mut self, client: SocketAddr) {
        self.passed.remove(&client);
    }
}

pub fn kind() -> PluginKind {
    PluginKind::new(NAME, |config: Config| Ok(Limiter::new(config)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugin::Plugins;

    const ID: u32 = 45;
    const OTHER_ID: u32 = 5;

    fn limiter() -> Plugins {
        Plugins::parse(
            r#"{"plugins":[{"name":"limiter","config":{"id":45,"limit":1,"direction":"to_client"}}]}"#,
            &[kind()],
            "".as_ref(),
        )
        .unwrap()
    }

    fn client(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    fn passes(plugins: &mut Plugins, client: SocketAddr, direction: Direction, id: u32) -> bool {
        plugins
            .apply(client, direction, &[(id, &[1])])
            .area
            .is_none()
    }

    #[test]
    fn drops_what_is_over_the_limit() {
        let mut plugins = limiter();
        assert!(passes(&mut plugins, client(1), Direction::ToClient, ID));
        assert!(!passes(&mut plugins, client(1), Direction::ToClient, ID));
        assert!(passes(&mut plugins, client(1), Direction::ToServer, ID));
        assert!(passes(
            &mut plugins,
            client(1),
            Direction::ToClient,
            OTHER_ID
        ));
    }

    #[test]
    fn each_session_has_its_own_count() {
        let mut plugins = limiter();
        assert!(passes(&mut plugins, client(1), Direction::ToClient, ID));
        assert!(passes(&mut plugins, client(2), Direction::ToClient, ID));
        plugins.session_ended(client(1));
        assert!(passes(&mut plugins, client(1), Direction::ToClient, ID));
        assert!(!passes(&mut plugins, client(2), Direction::ToClient, ID));
    }
}
