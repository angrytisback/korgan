//! Shared by the test programs that start the compiled `korgan` program.

use std::process::Command;

/// A command that starts the compiled program.
///
/// Under emulation (`make test-arm64`) the machine cannot start the program by itself. Cargo
/// then has a runner for the target, which this uses as well.
pub fn program() -> Command {
    let binary = env!("CARGO_BIN_EXE_korgan");
    let target = format!("CARGO_TARGET_{}_", std::env::consts::ARCH.to_uppercase());
    let runner = std::env::vars()
        .find(|(name, _)| name.starts_with(&target) && name.ends_with("_RUNNER"))
        .map(|(_, runner)| runner)
        .unwrap_or_default();
    let mut words = runner.split_whitespace();
    match words.next() {
        Some(first) => {
            let mut command = Command::new(first);
            command.args(words).arg(binary);
            command
        }
        None => Command::new(binary),
    }
}
