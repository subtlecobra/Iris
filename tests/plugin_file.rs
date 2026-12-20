//! Iris with a plugin in a file of its own: `examples/announce.rs`, which Cargo builds before the tests.

use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

/// Where Cargo puts the examples: beside the program.
fn built() -> PathBuf {
    Path::new(env!("CARGO_BIN_EXE_iris")).with_file_name("examples")
}

/// Iris with one plugin. It ends at once, since it is asked to listen where it cannot.
fn iris(test: &str, plugin: &str, folder: &Path) -> Output {
    let config = std::env::temp_dir().join(format!("iris-{test}-{}.toml", std::process::id()));
    std::fs::write(&config, format!("[[plugins]]\n{plugin}\n")).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_iris"))
        .args(["--no-pcap", "--hub=localhost:1", "--hub-listen=192.0.2.1:1"])
        .arg(format!("--cert={FIXTURES}/server.crt"))
        .arg(format!("--key={FIXTURES}/server.key"))
        .arg("--config")
        .arg(&config)
        .arg("--plugin-dir")
        .arg(folder)
        .output()
        .unwrap();
    std::fs::remove_file(&config).unwrap();
    output
}

fn error(test: &str, plugin: &str, folder: &Path) -> String {
    let output = iris(test, plugin, folder);
    assert!(!output.status.success());
    String::from_utf8(output.stderr).unwrap()
}

#[test]
fn a_plugin_is_loaded_from_its_file_with_its_settings() {
    let good = error(
        "good",
        "name = \"announce\"\nconfig = { id = 45 }",
        &built(),
    );
    assert!(good.contains("cannot listen on"), "{good}");
    for (plugin, reason) in [
        (
            "name = \"announce\"",
            "plugin announce: config: missing field `id`",
        ),
        (
            "name = \"announce\"\nconfig = { id = 1, after = 1 }",
            "after is the same as id",
        ),
        ("name = \"other\"", "there is no plugin \"other\""),
        ("name = \"../announce\"", "there is no plugin"),
    ] {
        let said = error("settings", plugin, &built());
        assert!(said.contains(reason), "{said}");
    }
}

#[test]
fn a_file_that_is_no_plugin_is_refused() {
    let folder = std::env::temp_dir().join(format!("iris-no-plugin-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let name = format!(
        "{}broken{}",
        std::env::consts::DLL_PREFIX,
        std::env::consts::DLL_SUFFIX
    );
    std::fs::write(folder.join(name), "not a library").unwrap();
    let said = error("broken", "name = \"broken\"", &folder);
    std::fs::remove_dir_all(&folder).unwrap();
    assert!(said.contains("plugin broken: "), "{said}");
}
