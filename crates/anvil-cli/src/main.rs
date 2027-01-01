//! Thin, sub-10ms single-binary CLI (`anvil-rs`) for Anvil State-RS (`R015`, `R016`, `R017`).

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
compile_error!(
    "Native anvil-rs installations support only Linux and macOS. \
     On Windows, use a Linux container. See docs/container-deployment.md."
);

mod commands;

mod doctor;
mod hooks;
mod hub_cli;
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
  ask               Ask a question about a held task
  answer            Answer an open question

Other commands
  doctor            Diagnose workspace health
  stats             Report daily-use metrics from the event log
  prd template      Write a PRD template
  snapshot create   Back up state
  snapshot restore  Restore a verified backup
  install           Preview or apply harness setup
  mcp               Start the stdio server
  hook              Process one harness event
  web               Serve the Workbench or manage the catalog (alias: serve)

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
            "--cwd" | "--root" | "--state-dir" | "--actor" | "--session-tag" | "--prd"
            | "--server" | "--api-key-file" | "--host-id" => {
                if !word.contains('=') {
                    args.next()?;
                }
                continue;
            }
            "--json" | "--full" => continue,
            _ => {}
        }
        if group.is_none() && matches!(word, "task" | "prd" | "review") {
            group = Some(word.to_owned());
            continue;
        }
        return Some(match (group.as_deref(), word) {
            (None, "graph" | "conflicts" | "score") => {
                "Inspect dependencies and overlaps with `anvil-rs show <task>`."
            }
            (None, "progress") => {
                "Submit checks directly with `anvil-rs submit <task> --cmd <check>`. Edit hooks record progress."
            }
            (None, "renew") => {
                "Use `anvil-rs hook heartbeat` through the harness after fresh progress, or renew through MCP get_packet."
            }
            (None, "reap") => {
                "Inspect tasks with `anvil-rs status --full --json`. A successful claim automatically reaps eligible expired leases."
            }
            (None, "describe") => "Use `anvil-rs --help`.",
            (None, "replay") => {
                "Use `anvil-rs doctor` to verify replay equivalence or `anvil-rs doctor --repair` to rebuild state.db from verified events.jsonl."
            }
            (Some("task"), "create") => "Use `anvil-rs add <title> --check <command>`.",
            (Some("task"), "list") => "Use `anvil-rs list`.",
            (Some("task"), "show") | (Some("review"), "task") => "Use `anvil-rs show <task>`.",
            (Some("review"), "tasks") => {
                "Use `anvil-rs plan` for new tasks. For existing drafts use Make ready in a writable Workbench (`anvil-rs web --allow-writes --actor <name>`)."
            }
            (Some("prd"), "review") => {
                "Use `anvil-rs prd approve` to approve the current revision."
            }
            (Some("prd"), "assess" | "find-decisions") => {
                "Use `anvil-rs prd show` for the managed revision."
            }
            _ => return None,
        });
    }
    None
}

/// Pre-clap internal dispatch for the detached background check worker (`CI`, `F07`, `F12`).
/// Runs outside clap so `registered_commands_match_the_help_groups` stays exact and outside
/// `dispatch()` so notices are never consumed into `/dev/null`.
fn try_run_internal_worker() -> Option<ExitCode> {
    let mut args = std::env::args_os();
    let _bin = args.next()?;
    let first = args.next()?;
    let closing = match first.to_str()? {
        "__run-check-worker" => false,
        "__run-closing-worker" => true,
        _ => return None,
    };
    if anvil_actions::is_closing_process() {
        return Some(ExitCode::FAILURE);
    }

    let mut state_dir: Option<std::path::PathBuf> = None;
    let mut cwd: Option<std::path::PathBuf> = None;
    let mut actor: Option<String> = None;
    let mut check_id: Option<String> = None;
    let mut timeout_secs: Option<u64> = None;
    let mut host_id: Option<String> = None;

    while let Some(flag) = args.next() {
        let Some(flag_str) = flag.to_str() else {
            return Some(ExitCode::FAILURE);
        };
        let Some(val) = args.next() else {
            return Some(ExitCode::FAILURE);
        };
        match flag_str {
            "--state-dir" => state_dir = Some(std::path::PathBuf::from(val)),
            "--cwd" => cwd = Some(std::path::PathBuf::from(val)),
            _ if closing => return Some(ExitCode::FAILURE),
            "--actor" => actor = val.into_string().ok(),
            "--check-id" => check_id = val.into_string().ok(),
            "--timeout-secs" => {
                timeout_secs = val.into_string().ok().and_then(|s| s.parse::<u64>().ok());
            }
            "--host-id" => host_id = val.into_string().ok(),
            _ => return Some(ExitCode::FAILURE),
        }
    }

    let global = GlobalOpts {
        cwd,
        state_dir,
        prd: None,
        actor,
        session_tag: None,
        server: None,
        api_key_file: None,
        host_id: None,
        json: false,
        full: false,
    };
    let Ok(mut ws) = crate::workspace::resolve_workspace(&global, None) else {
        return Some(ExitCode::FAILURE);
    };
    if closing {
        return Some(
            match anvil_actions::closing::run_selected_worker(&ws.state_dir, &ws.repo_root) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            },
        );
    }
    if let Some(raw_host_id) = host_id {
        let Ok(parsed_host_id) = anvil_core::HostId::new(raw_host_id) else {
            return Some(ExitCode::FAILURE);
        };
        ws.config.host_id = Some(parsed_host_id);
    }
    let session_id = std::env::var("ANVIL_SESSION_ID")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let worker_args = crate::commands::tasks::RunCheckWorkerArgs {
        check_id,
        session_id,
        timeout_secs,
    };
    match crate::commands::tasks::handle_run_check_worker(
        worker_args,
        &global,
        &ws,
        anvil_core::Timestamp::now(),
    ) {
        Ok(_) => Some(ExitCode::SUCCESS),
        Err(_) => Some(ExitCode::FAILURE),
    }
}

fn main() -> ExitCode {
    if let Some(code) = try_run_internal_worker() {
        return code;
    }
    let cli = Cli::try_parse().unwrap_or_else(|error| {
        if error.use_stderr()
            && let Some(guidance) = replacement(std::env::args_os().skip(1))
        {
            eprintln!("This command was removed. {guidance}");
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
                if let crate::workspace::CliError::Remote(ref remote) = err {
                    eprintln!("hint: {}", redact_text(remote.recovery_hint()));
                }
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
                "add", "answer", "apply", "ask", "claim", "doctor", "hook", "init", "install",
                "list", "mcp", "next", "packet", "plan", "prd", "release", "show", "snapshot",
                "stats", "status", "submit", "web"
            ]
        );
        for command in root.get_subcommands() {
            if !matches!(command.get_name(), "prd" | "snapshot" | "web") {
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
            Some("Use `anvil-rs prd show` for the managed revision.")
        );
        assert_eq!(replacement_for(&["--actor", "score", "plan"]), None);
        assert_eq!(replacement_for(&["claim", "review"]), None);
        for args in [
            &["task", "ready"][..],
            &["merge-check"],
            &["gate-check"],
            &["mcp-config"],
        ] {
            assert_eq!(replacement_for(args), None);
        }
        assert!(
            Cli::try_parse_from(["anvil-rs", "claim", "--acknowledge-release", "CLM-OLD"]).is_err()
        );
        assert_eq!(replacement_for(&["--prd", "task", "prd", "approve"]), None);
    }
}
