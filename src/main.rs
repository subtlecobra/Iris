//! The `iris` program: the proxy with the plugins that come with it, and those in its `plugins` folder.

use std::process::ExitCode;

fn main() -> ExitCode {
    match iris::run(iris::plugins::bundled()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("iris: {error}");
            ExitCode::FAILURE
        }
    }
}
