//! A program in which Iris is one command of several: `command --proxy <Iris's options>`.

use std::process::ExitCode;

use iris::Program;

const PROXY: &str = "--proxy";

fn main() -> ExitCode {
    let mut argv: Vec<_> = std::env::args_os().collect();
    if argv.get(1).is_none_or(|first| first != PROXY) {
        eprintln!("the only command here is {PROXY}");
        return ExitCode::FAILURE;
    }
    // Iris gets the program's name and what comes after the command.
    argv.remove(1);
    match iris::run_program_with(Program::new(iris::plugins::bundled()), argv) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
