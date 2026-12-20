//! The configuration file (`--config`): TOML that gives any command line option by its long name, and the plugins.
//!
//! ```toml
//! hub = "hub.example.net:8000"
//! hub-listen = ["127.0.0.1:8000", "[::1]:8000"]
//! debug = true
//!
//! [[plugins]]
//! name = "limiter"
//! config = { id = 45, limit = 3 }
//! ```
//!
//! What the file says is added to the command line as options, so `clap` checks it and a new option needs nothing here.
//! An option given on the command line or in the environment is used instead of the file's.

use std::{ffi::OsString, path::PathBuf};

use clap::{parser::ValueSource, ArgMatches, Command};
use serde::de::DeserializeOwned;
use toml::Value;

use crate::StartError;

/// The option that names the file, which the file itself cannot hold.
const CONFIG_OPTION: &str = "config";
/// The key of the plugins, when it holds them and not the name of their file.
const PLUGINS_KEY: &str = "plugins";
const CLAP_ERROR_PREFIX: &str = "error: ";

/// Parses `argv` (the program's name first) with the options of the configuration file it names, if any, added.
pub fn matches(command: &Command, mut argv: Vec<OsString>) -> Result<ArgMatches, StartError> {
    let given = command
        .clone()
        .try_get_matches_from(&argv)
        .map_err(StartError::Usage)?;
    let Some(path) = given.get_one::<PathBuf>(CONFIG_OPTION) else {
        return Ok(given);
    };
    let in_file = |error: String| StartError::Settings(format!("{}: {error}", path.display()));
    let text = std::fs::read_to_string(path).map_err(|e| in_file(e.to_string()))?;
    let table: toml::Table = parse(&text).map_err(in_file)?;
    for (key, value) in &table {
        if key == PLUGINS_KEY && value.is_array() {
            continue;
        }
        let option = command
            .get_arguments()
            .find(|arg| arg.get_long() == Some(key) && key != CONFIG_OPTION)
            .ok_or_else(|| in_file(format!("there is no setting {key:?}")))?;
        let source = given.value_source(option.get_id().as_str());
        if matches!(
            source,
            Some(ValueSource::CommandLine | ValueSource::EnvVariable)
        ) {
            continue;
        }
        let is_flag = !option.get_action().takes_values();
        match value {
            Value::Boolean(on) if is_flag => {
                if *on {
                    argv.push(format!("--{key}").into());
                }
            }
            Value::Array(values) => {
                for value in values {
                    argv.push(as_option(key, value).map_err(in_file)?);
                }
            }
            value => argv.push(as_option(key, value).map_err(in_file)?),
        }
    }
    command.clone().try_get_matches_from(argv).map_err(|error| {
        let message = error.to_string();
        let line = message.lines().next().unwrap_or_default();
        in_file(
            line.strip_prefix(CLAP_ERROR_PREFIX)
                .unwrap_or(line)
                .to_string(),
        )
    })
}

/// `--key=value`.
fn as_option(key: &str, value: &Value) -> Result<OsString, String> {
    let value = match value {
        Value::String(text) => text.clone(),
        Value::Integer(number) => number.to_string(),
        Value::Boolean(on) => on.to_string(),
        other => {
            return Err(format!(
                "{key}: expected a string, a number, true or false, not {}",
                other.type_str()
            ))
        }
    };
    Ok(format!("--{key}={value}").into())
}

/// Reads TOML, with the error as one line that says where it is.
pub fn parse<T: DeserializeOwned>(text: &str) -> Result<T, String> {
    toml::from_str(text).map_err(|error| {
        let before = error.span().and_then(|span| text.get(..span.start));
        match before {
            Some(before) => format!("line {}: {}", before.split('\n').count(), error.message()),
            None => error.message().to_string(),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Args;
    use clap::{CommandFactory, FromArgMatches};

    /// The options with `text` as the configuration file, and `options` on the command line. `name` is the test's own.
    fn args(name: &str, text: &str, options: &[&str]) -> Result<Args, String> {
        let path =
            std::env::temp_dir().join(format!("iris-config-{name}-{}.toml", std::process::id()));
        std::fs::write(&path, text).unwrap();
        let mut argv: Vec<OsString> = vec!["iris".into(), "--config".into(), path.clone().into()];
        argv.extend(options.iter().map(OsString::from));
        let result = matches(&Args::command(), argv);
        std::fs::remove_file(&path).unwrap();
        result
            .map(|matches| Args::from_arg_matches(&matches).unwrap())
            .map_err(|error| error.to_string())
    }

    #[test]
    fn the_file_gives_every_kind_of_option() {
        let args = args(
            "kinds",
            r#"
                hub = "hub.example.net:8000"
                hub-listen = ["127.0.0.1:8001", "[::1]:8001"]
                pcap-min-pages = 0
                full = true
                no-pcap = false
                [[plugins]]
                name = "limiter"
            "#,
            &[],
        )
        .unwrap();
        assert_eq!(args.hub.as_deref(), Some("hub.example.net:8000"));
        assert_eq!(
            args.hub_listen,
            [
                "127.0.0.1:8001".parse().unwrap(),
                "[::1]:8001".parse().unwrap()
            ]
        );
        assert_eq!(args.pcap_min_pages, 0);
        assert!(args.full && !args.no_pcap);
        assert!(args.plugins.is_none());
        // What the file does not name keeps its default.
        assert_eq!(args.listen, "127.0.0.1:40091".parse().unwrap());
    }

    #[test]
    fn the_command_line_comes_before_the_file() {
        let text = r#"
            shard = "192.0.2.1:1"
            hub-listen = ["127.0.0.1:8001", "127.0.0.1:8002"]
        "#;
        let options = ["--shard", "192.0.2.1:2", "--hub-listen", "127.0.0.1:9000"];
        let args = args("order", text, &options).unwrap();
        assert_eq!(args.shard.as_deref(), Some("192.0.2.1:2"));
        assert_eq!(args.hub_listen, ["127.0.0.1:9000".parse().unwrap()]);
    }

    #[test]
    fn mistakes_in_the_file_are_named() {
        for (text, expected) in [
            ("hubb = \"a:1\"", "no setting \"hubb\""),
            ("config = \"other.toml\"", "no setting \"config\""),
            ("listen = \"nowhere\"", "--listen"),
            ("full = 3", "--full"),
            ("[hub]\na = 1", "hub: expected a string"),
            ("[other]\na = 1", "no setting \"other\""),
            ("full = true\nhub = ", "line 2: "),
        ] {
            let error = args("mistakes", text, &[]).err().unwrap();
            assert!(error.contains(expected), "{text}: {error}");
            assert!(!error.contains('\n'), "{error}");
        }
    }
}
