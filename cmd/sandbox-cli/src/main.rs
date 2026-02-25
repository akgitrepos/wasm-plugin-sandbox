use std::{fs, path::PathBuf};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use sandbox_runtime::{
    AuditDecision, AuditEvent, Policy, PolicyLintIssue, PolicyLintLevel, PolicyLoadFormat,
    PolicyPreset, SandboxRuntime, SandboxRuntimeConfig, TerminationReason,
};

#[derive(Debug, Parser)]
#[command(name = "sandbox")]
#[command(about = "WASM plugin sandbox runner with policy and syscall budgets")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    Run {
        #[arg(long)]
        policy: PathBuf,

        #[arg(long)]
        plugin: PathBuf,

        #[arg(long)]
        entrypoint: Option<String>,

        #[arg(long, value_enum, default_value_t = PolicyFormatArg::Auto)]
        policy_format: PolicyFormatArg,

        #[arg(long, default_value_t = false)]
        pretty: bool,
    },
    Explain {
        #[arg(long)]
        event_json: Option<String>,

        #[arg(long)]
        report_file: Option<PathBuf>,

        #[arg(long, default_value_t = 0)]
        event_index: usize,

        #[arg(long, default_value_t = false)]
        pretty: bool,
    },
    Policy {
        #[command(subcommand)]
        command: PolicyCommands,
    },
}

#[derive(Debug, Subcommand)]
enum PolicyCommands {
    Lint {
        #[arg(long)]
        policy: PathBuf,

        #[arg(long, value_enum, default_value_t = PolicyFormatArg::Auto)]
        policy_format: PolicyFormatArg,

        #[arg(long, default_value_t = false)]
        pretty: bool,
    },
    Template {
        #[arg(long, value_enum, default_value_t = PolicyPresetArg::Balanced)]
        preset: PolicyPresetArg,

        #[arg(long)]
        output: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum PolicyFormatArg {
    Auto,
    Yaml,
    Json,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum PolicyPresetArg {
    Strict,
    Balanced,
    Dev,
}

#[derive(Debug, serde::Serialize)]
struct ExplainOutput {
    event: String,
    plugin_path: String,
    decision: String,
    rule_id: Option<String>,
    reason_code: Option<String>,
    message: String,
    operation: Option<String>,
    path: Option<String>,
    host: Option<String>,
    port: Option<u16>,
    bytes_requested: Option<u64>,
    bytes_used: Option<u64>,
    bytes_limit: Option<u64>,
    remediation: String,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Run {
            policy,
            plugin,
            entrypoint,
            policy_format,
            pretty,
        } => run_command(policy, plugin, entrypoint, policy_format, pretty),
        Commands::Explain {
            event_json,
            report_file,
            event_index,
            pretty,
        } => explain_command(event_json, report_file, event_index, pretty),
        Commands::Policy { command } => match command {
            PolicyCommands::Lint {
                policy,
                policy_format,
                pretty,
            } => lint_command(policy, policy_format, pretty),
            PolicyCommands::Template { preset, output } => template_command(preset, output),
        },
    }
}

fn run_command(
    policy_path: PathBuf,
    plugin_path: PathBuf,
    entrypoint: Option<String>,
    policy_format: PolicyFormatArg,
    pretty: bool,
) -> Result<()> {
    let mut policy = Policy::load_from_path(
        &policy_path,
        match policy_format {
            PolicyFormatArg::Auto => PolicyLoadFormat::Auto,
            PolicyFormatArg::Yaml => PolicyLoadFormat::Yaml,
            PolicyFormatArg::Json => PolicyLoadFormat::Json,
        },
    )
    .with_context(|| format!("failed to load policy {}", policy_path.display()))?;

    if let Some(entrypoint) = entrypoint {
        policy.runtime.entrypoint = entrypoint;
    }

    let runtime = SandboxRuntime::new(SandboxRuntimeConfig::default())?;
    let report = if plugin_path
        .extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.eq_ignore_ascii_case("wat"))
        .unwrap_or(false)
    {
        let wasm = wat::parse_file(&plugin_path)
            .with_context(|| format!("failed to compile wat {}", plugin_path.display()))?;
        runtime
            .execute_wasm_bytes(&plugin_path.display().to_string(), &wasm, &policy)
            .with_context(|| format!("failed to execute plugin {}", plugin_path.display()))?
    } else {
        runtime
            .execute_file(&plugin_path, &policy)
            .with_context(|| format!("failed to execute plugin {}", plugin_path.display()))?
    };

    if pretty {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("{}", serde_json::to_string(&report)?);
    }

    match report.termination {
        TerminationReason::Completed => Ok(()),
        _ => std::process::exit(2),
    }
}

fn explain_command(
    event_json: Option<String>,
    report_file: Option<PathBuf>,
    event_index: usize,
    pretty: bool,
) -> Result<()> {
    let event = if let Some(raw_event) = event_json {
        serde_json::from_str::<AuditEvent>(&raw_event).context("failed to parse --event-json")?
    } else if let Some(path) = report_file {
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("failed to read report file {}", path.display()))?;
        let report: serde_json::Value =
            serde_json::from_str(&raw).context("failed to parse report JSON")?;
        let Some(events) = report.get("events").and_then(|value| value.as_array()) else {
            anyhow::bail!("report file does not contain an events array");
        };
        let Some(event_value) = events.get(event_index) else {
            anyhow::bail!(
                "event_index {} out of range (events={})",
                event_index,
                events.len()
            );
        };
        serde_json::from_value::<AuditEvent>(event_value.clone())
            .context("failed to parse event from report")?
    } else {
        anyhow::bail!("provide --event-json or --report-file")
    };

    let decision = match event.decision {
        Some(AuditDecision::Allow) => "allow",
        Some(AuditDecision::Deny) => "deny",
        None => "n/a",
    };

    let remediation = event
        .context
        .as_ref()
        .and_then(|ctx| ctx.remediation.clone())
        .unwrap_or_else(|| remediation_for_reason(event.reason_code.as_deref()));

    let output = ExplainOutput {
        event: event.event,
        plugin_path: event.plugin_path,
        decision: decision.to_string(),
        rule_id: event.rule_id,
        reason_code: event.reason_code,
        message: event.message,
        operation: event.context.as_ref().and_then(|ctx| ctx.operation.clone()),
        path: event.context.as_ref().and_then(|ctx| ctx.path.clone()),
        host: event.context.as_ref().and_then(|ctx| ctx.host.clone()),
        port: event.context.as_ref().and_then(|ctx| ctx.port),
        bytes_requested: event.context.as_ref().and_then(|ctx| ctx.bytes_requested),
        bytes_used: event.context.as_ref().and_then(|ctx| ctx.bytes_used),
        bytes_limit: event.context.as_ref().and_then(|ctx| ctx.bytes_limit),
        remediation,
    };

    if pretty {
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        println!("{}", serde_json::to_string(&output)?);
    }

    Ok(())
}

fn lint_command(policy_path: PathBuf, policy_format: PolicyFormatArg, pretty: bool) -> Result<()> {
    let policy = Policy::load_from_path(
        &policy_path,
        match policy_format {
            PolicyFormatArg::Auto => PolicyLoadFormat::Auto,
            PolicyFormatArg::Yaml => PolicyLoadFormat::Yaml,
            PolicyFormatArg::Json => PolicyLoadFormat::Json,
        },
    )
    .with_context(|| format!("failed to load policy {}", policy_path.display()))?;

    let issues = policy.lint();
    if issues.is_empty() {
        println!("policy lint passed: no warnings");
        return Ok(());
    }

    if pretty {
        println!("{}", serde_json::to_string_pretty(&issues)?);
    } else {
        println!("{}", serde_json::to_string(&issues)?);
    }

    Ok(())
}

fn template_command(preset: PolicyPresetArg, output: Option<PathBuf>) -> Result<()> {
    let preset = match preset {
        PolicyPresetArg::Strict => PolicyPreset::Strict,
        PolicyPresetArg::Balanced => PolicyPreset::Balanced,
        PolicyPresetArg::Dev => PolicyPreset::Dev,
    };

    let yaml = Policy::preset_yaml(preset)?;
    if let Some(path) = output {
        fs::write(&path, yaml)
            .with_context(|| format!("failed to write template file {}", path.display()))?;
        println!("wrote policy template to {}", path.display());
    } else {
        print!("{yaml}");
    }

    Ok(())
}

fn remediation_for_reason(reason_code: Option<&str>) -> String {
    match reason_code {
        Some("fs.read.denied.path_allowlist") => {
            "Add the file path prefix to fs.allowed_read_paths or change plugin path.".to_string()
        }
        Some("fs.write.denied.path_allowlist") => {
            "Add the path to fs.allowed_write_paths or route writes to an allowed prefix."
                .to_string()
        }
        Some("fs.read.denied.byte_budget") => {
            "Increase fs.max_bytes_read or reduce requested read size.".to_string()
        }
        Some("fs.write.denied.byte_budget") => {
            "Increase fs.max_bytes_written or reduce write volume.".to_string()
        }
        Some("net.connect.denied.host_allowlist") | Some("net.egress.denied.host_allowlist") => {
            "Add target host to network.allowed_hosts or change destination host.".to_string()
        }
        Some("net.connect.denied.port_allowlist") | Some("net.egress.denied.port_allowlist") => {
            "Add target port to network.allowed_ports or use an allowed port.".to_string()
        }
        Some("net.connect.denied.connection_budget") => {
            "Increase network.max_connections or reuse existing connections.".to_string()
        }
        Some("net.egress.denied.byte_budget") => {
            "Increase network.max_bytes_egress or reduce outbound payload size.".to_string()
        }
        _ => "Check policy allowlists and quota budgets for this operation.".to_string(),
    }
}

#[allow(dead_code)]
fn _format_lint_issue(issue: &PolicyLintIssue) -> String {
    match issue.level {
        PolicyLintLevel::Warning => format!(
            "[warning] {}: {} (fix: {})",
            issue.code, issue.message, issue.remediation
        ),
    }
}
