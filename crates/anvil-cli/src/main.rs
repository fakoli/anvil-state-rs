//! Thin, sub-10ms single-binary CLI (`anvil-rs`) for Anvil State-RS (`R015`, `R016`, `R017`).

mod commands;

mod doctor;
mod hooks;
mod install;
mod mcp;
mod serve;
mod workspace;

use std::process::ExitCode;

use anvil_core::redact_text;
use clap::Parser;

use crate::commands::{Commands, command_label, dispatch};
use crate::workspace::{GlobalOpts, JsonErrEnvelope, JsonOkEnvelope};

#[derive(Debug, Parser)]
#[command(
    name = "anvil-rs",
    version,
    disable_help_subcommand = true,
    help_template = "{name} {version}
{about}

Usage: {usage}

Everyday commands
  init              Initialize a workspace
  status            Inspect project and state location
  prd parse         Sync a requirements file
  prd show          Read requirements, readiness and open decisions
  prd list          List PRDs and holders
  prd approve       Approve the current revision
  plan              Create ready tasks
  add               Add a small task with a check
  next              Find available work
  list              List tasks and holders
  show              Inspect dependencies and overlaps
  claim             Take a named task or the next available one
  packet            Get instructions and checks
  submit            Run checks and submit evidence
  apply             Record a review decision
  release           Release a claim

Other commands
  doctor            Diagnose workspace health
  prd template      Write a PRD template
  snapshot create   Back up state
  snapshot restore  Restore a verified backup
  install           Preview or apply harness setup
  mcp               Start the stdio server
  hook              Process one harness event
  web               Serve the Workbench or manage the catalog (alias: serve)
  verify            Verify submitted evidence
  evidence-preflight  Preview evidence requirements
  keygen            Create signing keys
  proof             Inspect and export proofs
  replay            Replay verified events

Options:
{options}
",
    about = "Clean-slate Rust event-sourced project-state engine"
)]
struct Cli {
    #[command(flatten)]
    global: GlobalOpts,

    #[command(subcommand)]
    command: Commands,
}

// Retired spellings are never registered as commands. Only diagnose an
// unsuccessful parse, and skip global option values before matching names.
fn replacement(args: impl Iterator<Item = std::ffi::OsString>) -> Option<&'static str> {
    let mut args = args;
    let mut group: Option<String> = None;
    while let Some(arg) = args.next() {
        let word = arg.to_str()?;
        match word.split('=').next()? {
            "--cwd" | "--root" | "--state-dir" | "--actor" | "--session-tag" | "--prd" => {
                if !word.contains('=') {
                    args.next()?;
                }
                continue;
            }
            "--json" | "--full" => continue,
            _ => {}
        }
        return Some(match (group, word) {
            (None, "task" | "prd" | "review" | "snapshot") => {
                group = Some(word.to_owned());
                continue;
            }
            (None, "graph" | "conflicts" | "score") => "show",
            (None, "progress" | "renew") => "claim",
            (None, "reap") => "status",
            (None, "describe") => "--help",
            (None, "drift" | "merge-check" | "gate-check") => "doctor",
            (None, "mcp-config") => "install",
            (Some(g), action) => match (g.as_str(), action) {
                ("task", "create") => "add",
                ("task", "list") => "list",
                ("task", "show" | "review") | ("review", "task") => "show",
                ("task", "ready") | ("review", "tasks") => "plan",
                ("task", "next") => "next",
                ("task", "claim") => "claim",
                ("task", "submit") => "submit",
                ("task", "release") => "release",
                ("task", "packet") => "packet",
                ("task", "apply") => "apply",
                ("prd", "review" | "approve-bulk") => "prd approve",
                ("prd", "create" | "resolve-decision") => "prd parse",
                ("prd", "assess" | "find-decisions") => "prd show",
                ("snapshot", "state") => "status --full",
                _ => return None,
            },
            _ => return None,
        });
    }
    None
}

fn main() -> ExitCode {
    let cli = Cli::try_parse().unwrap_or_else(|error| {
        if error.use_stderr()
            && let Some(command) = replacement(std::env::args_os().skip(1))
        {
            eprintln!("This command was removed. Use `anvil-rs {command}`.");
            std::process::exit(2);
        }
        error.exit()
    });
    let cmd_label = command_label(&cli.command);
    let json_mode = cli.global.json;

    match dispatch(cli.command, &cli.global) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn registered_commands_match_the_help_groups() {
        let root = Cli::command();
        root.clone().debug_assert();
        let mut registered: Vec<_> = root
            .get_subcommands()
            .map(|command| command.get_name())
            .collect();
        registered.sort_unstable();
        assert_eq!(
            registered,
            [
                "add",
                "apply",
                "claim",
                "doctor",
                "evidence-preflight",
                "hook",
                "init",
                "install",
                "keygen",
                "list",
                "mcp",
                "next",
                "packet",
                "plan",
                "prd",
                "proof",
                "release",
                "replay",
                "show",
                "snapshot",
                "status",
                "submit",
                "verify",
                "web"
            ]
        );
        for command in root.get_subcommands() {
            if !matches!(command.get_name(), "prd" | "snapshot" | "proof" | "web") {
                assert!(!command.has_subcommands(), "{}", command.get_name());
            }
        }
    }

    #[test]
    fn migration_diagnostics_ignore_option_values_and_retained_arguments() {
        let replacement_for =
            |words: &[&str]| replacement(words.iter().map(std::ffi::OsString::from));
        assert_eq!(
            replacement_for(&["--actor", "task", "--cwd=review", "prd", "--json", "assess"]),
            Some("prd show")
        );
        assert_eq!(replacement_for(&["--actor", "score", "plan"]), None);
        assert_eq!(replacement_for(&["claim", "review"]), None);
        assert_eq!(replacement_for(&["--prd", "task", "prd", "approve"]), None);
    }
}
