//! `clap::CommandFactory`-driven self-describing CLI manifest (`anvil-rs describe`, `R017`, `T013`).
//!
//! Introspects the live `clap::Command` tree at runtime so the published command surface,
//! global flags, and verification-command matchers can never silently drift from the binary.

use anvil_core::{TEST_RUNNERS, VERIFICATION_LINT_RUNNERS};
use anvil_store::SCHEMA_VERSION;
use clap::{Args, Command};
use serde::Serialize;
use serde_json::{Value, json};

use crate::commands::CommandOutput;
use crate::workspace::{CliError, JsonOkEnvelope};

/// Stable externally observable CLI/envelope contract version.
pub const API_VERSION: &str = "2.0";

#[derive(Debug, Args)]
pub struct DescribeArgs {
    /// Print a concise human-readable summary instead of the machine-readable JSON envelope.
    #[arg(long)]
    pub human: bool,
}

#[derive(Debug, Serialize)]
struct FlagSpec {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    long: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    short: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    aliases: Vec<String>,
    global: bool,
    required: bool,
    positional: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    possible_values: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    help: Option<String>,
}

#[derive(Debug, Serialize)]
struct CommandSpec {
    path: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    aliases: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    about: Option<String>,
    positionals: Vec<FlagSpec>,
    flags: Vec<FlagSpec>,
}

/// Build the deterministic live CLI manifest from `Cli::command()` (`clap::CommandFactory`).
pub fn handle_describe(args: DescribeArgs, root: &Command) -> Result<CommandOutput, CliError> {
    let mut global_flags = extract_flags(root, true);
    global_flags.sort_by(|a, b| a.id.cmp(&b.id));

    let mut commands = Vec::new();
    collect_leaf_commands(root, &mut Vec::new(), &mut commands);
    commands.sort_by(|a, b| a.path.cmp(&b.path));

    let verification_runners: Vec<&str> = TEST_RUNNERS
        .iter()
        .chain(VERIFICATION_LINT_RUNNERS.iter())
        .copied()
        .collect();

    let manifest = json!({
        "engine": root.get_name(),
        "engine_version": env!("CARGO_PKG_VERSION"),
        "api_version": API_VERSION,
        "schema_version": SCHEMA_VERSION,
        "global_flags": global_flags,
        "command_count": commands.len(),
        "commands": commands,
        "hooks": {
            "coalesced_events": [
                "session-start",
                "pre-edit",
                "post-edit",
                "post-bash",
                "heartbeat",
                "stop-gate",
            ],
            "envelopes": ["claude_codex", "antigravity"],
            "default_non_blocking": true,
            "silent_when_uninitialized": true,
            "opt_in_stop_gate": true,
        },
        "verification_command_runners": verification_runners,
    });

    if args.human {
        let text = format!(
            "{} v{} (api v{}, schema v{}): {} commands, {} global flags",
            root.get_name(),
            env!("CARGO_PKG_VERSION"),
            API_VERSION,
            SCHEMA_VERSION,
            manifest["command_count"].as_u64().unwrap_or(0),
            manifest["global_flags"].as_array().map_or(0, Vec::len),
        );
        return Ok(CommandOutput::ok(text, manifest));
    }

    // Machine-readable by default (and identical when `--json` is passed).
    let envelope = JsonOkEnvelope {
        ok: true,
        command: "describe",
        data: manifest.clone(),
    };
    let line = serde_json::to_string(&envelope)?;
    Ok(CommandOutput {
        text: line,
        data: manifest,
        exit_code: 0,
        silent: false,
        raw_stdout: true,
        raw_stderr: None,
    })
}

fn collect_leaf_commands(cmd: &Command, prefix: &mut Vec<String>, out: &mut Vec<CommandSpec>) {
    let subcommands: Vec<&Command> = cmd
        .get_subcommands()
        .filter(|sub| sub.get_name() != "help" && !sub.is_hide_set())
        .collect();

    if subcommands.is_empty() || (!prefix.is_empty() && !cmd.is_subcommand_required_set()) {
        if !prefix.is_empty() {
            let mut positionals = Vec::new();
            let mut flags = Vec::new();
            for spec in extract_flags(cmd, false) {
                if spec.positional {
                    positionals.push(spec);
                } else {
                    flags.push(spec);
                }
            }
            flags.sort_by(|a, b| a.id.cmp(&b.id));
            let aliases: Vec<String> = cmd.get_visible_aliases().map(ToOwned::to_owned).collect();
            out.push(CommandSpec {
                path: prefix.join(" "),
                aliases,
                about: cmd.get_about().map(ToString::to_string),
                positionals,
                flags,
            });
        }
        if subcommands.is_empty() {
            return;
        }
    }

    for sub in subcommands {
        prefix.push(sub.get_name().to_owned());
        collect_leaf_commands(sub, prefix, out);
        prefix.pop();
    }
}

fn extract_flags(cmd: &Command, only_global: bool) -> Vec<FlagSpec> {
    let mut specs = Vec::new();
    for arg in cmd.get_arguments() {
        let id = arg.get_id().as_str();
        if matches!(id, "help" | "version") || arg.is_hide_set() {
            continue;
        }
        if only_global && !arg.is_global_set() {
            continue;
        }
        if !only_global && arg.is_global_set() {
            continue;
        }
        let aliases: Vec<String> = arg
            .get_visible_aliases()
            .unwrap_or_default()
            .into_iter()
            .map(ToOwned::to_owned)
            .collect();
        specs.push(FlagSpec {
            id: id.to_owned(),
            long: arg.get_long().map(ToOwned::to_owned),
            short: arg.get_short().map(|c| c.to_string()),
            aliases,
            global: arg.is_global_set(),
            required: arg.is_required_set(),
            positional: arg.is_positional(),
            possible_values: if arg.get_action().takes_values() {
                arg.get_possible_values()
                    .iter()
                    .filter(|value| !value.is_hide_set())
                    .map(|value| value.get_name().to_owned())
                    .collect()
            } else {
                Vec::new()
            },
            help: arg.get_help().map(ToString::to_string),
        });
    }
    specs
}

/// Helper returning the manifest `Value` directly for programmatic assertions if needed.
#[allow(dead_code)]
pub fn describe_manifest_value(root: &Command) -> Result<Value, CliError> {
    Ok(handle_describe(DescribeArgs { human: false }, root)?.data)
}
