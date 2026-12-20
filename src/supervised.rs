//! `--supervised`: Iris for a program that starts it and has to know how it goes.
//!
//! The standard output has one JSON object a line, and the lines for the console go to the standard error. Iris stops when its
//! standard input ends, which it does however the other program ends.

use std::{ffi::OsString, future::Future, io::Write, net::SocketAddr, time::Duration};

use serde_json::{json, Value};

use crate::{start, Program, StartError};

pub const OPTION: &str = "--supervised";
const CONNECTIONS_CHECK: Duration = Duration::from_secs(1);

/// The other program may be gone, which is no error here: the standard input ends then.
fn send(event: Value) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{event}").and_then(|()| out.flush());
}

fn error_event(error: &StartError) -> Value {
    let kind = match error {
        StartError::Bind(_, error) if error.kind() == std::io::ErrorKind::AddrInUse => "in_use",
        StartError::Bind(..) => "bind",
        StartError::Usage(_) | StartError::Settings(_) => "settings",
    };
    json!({ "event": "error", "kind": kind, "message": error.to_string() })
}

/// Ends with the standard input. A thread of its own reads it, since such a read cannot be given up.
async fn input_ended() {
    let (ended, wait) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut std::io::stdin(), &mut std::io::sink());
        let _ = ended.send(());
    });
    let _ = wait.await;
}

pub async fn run(
    program: Program,
    argv: Vec<OsString>,
    stopped: impl Future<Output = ()>,
) -> Result<(), String> {
    let program = Program {
        console: Box::new(|line| {
            let _ = writeln!(std::io::stderr(), "{line}");
        }),
        ..program
    };
    let mut running = start(program, argv).await.map_err(|error| {
        send(error_event(&error));
        error.to_string()
    })?;
    let texts = |addresses: &[SocketAddr]| -> Vec<String> {
        addresses.iter().map(SocketAddr::to_string).collect()
    };
    send(json!({
        "event": "ready",
        "hub": texts(running.hub_addresses()),
        "endpoint": texts(running.endpoint_addresses()),
    }));
    let input = input_ended();
    tokio::pin!(stopped, input);
    let mut told = 0;
    loop {
        tokio::select! {
            error = running.failed() => {
                running.stop().await;
                return Err(error);
            }
            () = &mut stopped => break,
            () = &mut input => break,
            () = tokio::time::sleep(CONNECTIONS_CHECK) => {
                let count = running.connections();
                if count != told {
                    told = count;
                    send(json!({ "event": "connections", "count": count }));
                }
            }
        }
    }
    running.stop().await;
    std::process::exit(0)
}
