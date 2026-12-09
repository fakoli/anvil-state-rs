//! Thin, sub-10ms single-binary CLI (`anvil-rs`) for Anvil State-RS (`R015`, `R016`, `R017`).

mod commands;
mod describe;
mod doctor;
mod hooks;
mod install;
mod mcp;
mod serve;
mod workspace;

use std::process::ExitCode;

use anvil_core::redact_text;
use clap::{CommandFactory, Parser};

use crate::commands::{Commands, command_label, dispatch};
use crate::workspace::{GlobalOpts, JsonErrEnvelope, JsonOkEnvelope};

#[derive(Debug, Parser)]
#[command(
    name = "anvil-rs",
    version,
    about = "Clean-slate Rust event-sourced project-state engine"
)]
struct Cli {
    #[command(flatten)]
    global: GlobalOpts,

    #[command(subcommand)]
    command: Commands,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let cmd_label = command_label(&cli.command);
    let json_mode = cli.global.json;
    let root_cmd = Cli::command();

    match dispatch(cli.command, &cli.global, &root_cmd) {
        Ok(out) => {
            if let Some(ref err_msg) = out.raw_stderr {
                eprintln!("{err_msg}");
            }
            if !out.silent {
                if out.raw_stdout {
                    println!("{}", out.text);
                } else if json_mode {
                    let env = JsonOkEnvelope {
                        ok: true,
                        command: cmd_label,
                        data: out.data,
                    };
                    match serde_json::to_string(&env) {
                        Ok(s) => println!("{s}"),
                        Err(e) => {
                            eprintln!("JSON serialization error: {e}");
                            return ExitCode::FAILURE;
                        }
                    }
                } else {
                    println!("{}", out.text);
                }
            }
            ExitCode::from(out.exit_code)
        }
        Err(err) => {
            if json_mode {
                let env = JsonErrEnvelope {
                    ok: false,
                    command: cmd_label,
                    error: err.to_error_json(),
                };
                if let Ok(s) = serde_json::to_string(&env) {
                    println!("{s}");
                } else {
                    eprintln!("error: {}", redact_text(&err.to_string()));
                }
            } else {
                eprintln!("error: {}", redact_text(&err.to_string()));
            }
            ExitCode::FAILURE
        }
    }
}
