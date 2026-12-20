//! `iris --supervised`, as a program that starts Iris sees it.

use std::{
    io::{BufRead, BufReader, Lines},
    net::TcpStream,
    process::{Child, ChildStdout, Command, Stdio},
};

use serde_json::{json, Value};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

struct Iris(Child, Lines<BufReader<ChildStdout>>);

impl Drop for Iris {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Iris {
    fn start(hub_listen: &str) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_iris"))
            .args([
                "--supervised",
                "--no-pcap",
                "--hub",
                "localhost:1",
                "--listen",
                "127.0.0.1:0",
            ])
            .args(["--hub-listen", hub_listen])
            .arg(format!("--cert={FIXTURES}/server.crt"))
            .arg(format!("--key={FIXTURES}/server.key"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let lines = BufReader::new(child.stdout.take().unwrap()).lines();
        Self(child, lines)
    }

    fn event(&mut self) -> Value {
        serde_json::from_str(&self.1.next().unwrap().unwrap()).unwrap()
    }
}

#[test]
fn it_tells_where_it_listens_and_stops_with_its_input() {
    let mut iris = Iris::start("127.0.0.1:0");
    let ready = iris.event();
    assert_eq!(
        (&ready["event"], &ready["endpoint"]),
        (&json!("ready"), &json!([]))
    );
    let hub = ready["hub"][0].as_str().unwrap().to_string();
    let game = TcpStream::connect(&hub).unwrap();
    assert_eq!(iris.event(), json!({ "event": "connections", "count": 1 }));
    drop(game);
    assert_eq!(iris.event(), json!({ "event": "connections", "count": 0 }));

    let mut second = Iris::start(&hub);
    let error = second.event();
    assert_eq!(
        (&error["event"], &error["kind"]),
        (&json!("error"), &json!("in_use"))
    );
    assert!(error["message"].as_str().unwrap().contains(&hub));
    assert!(!second.0.wait().unwrap().success());

    drop(iris.0.stdin.take());
    assert!(iris.0.wait().unwrap().success());
    assert!(iris.1.next().is_none());
}
