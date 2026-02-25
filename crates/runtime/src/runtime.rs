use std::{
    fs,
    path::Path,
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use serde::Serialize;
use wasmtime::{
    Caller, Config, Engine, Extern, Linker, Module, Store, StoreLimits, StoreLimitsBuilder,
};

use crate::{
    audit::{AuditContext, AuditDecision, AuditEvent, AuditLevel},
    policy::Policy,
};

const DEFAULT_EPOCH_TICK_MS: u64 = 10;
const DECISION_ALLOW: i32 = 0;
const DECISION_DENY: i32 = -1;

#[derive(Debug, Clone)]
pub struct SandboxRuntimeConfig {
    pub epoch_tick_ms: u64,
}

impl Default for SandboxRuntimeConfig {
    fn default() -> Self {
        Self {
            epoch_tick_ms: DEFAULT_EPOCH_TICK_MS,
        }
    }
}

#[derive(Debug)]
pub struct SandboxRuntime {
    engine: Engine,
    config: SandboxRuntimeConfig,
}

#[derive(Debug)]
struct HostState {
    limits: StoreLimits,
    policy: Policy,
    usage: ResourceUsage,
    plugin_path: String,
    audit_events: Vec<AuditEvent>,
}

#[derive(Debug, Default)]
struct ResourceUsage {
    fs_bytes_read: u64,
    fs_bytes_written: u64,
    net_connections: u32,
    net_bytes_egress: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminationReason {
    Completed,
    UnsupportedImports,
    EntrypointNotFound,
    FuelExhausted,
    WallClockTimeout,
    MemoryLimitExceeded,
    Trap,
    RuntimeError,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExecutionReport {
    pub plugin_path: String,
    pub entrypoint: String,
    pub elapsed_ms: u128,
    pub fuel_consumed: Option<u64>,
    pub termination: TerminationReason,
    pub error: Option<String>,
    pub events: Vec<AuditEvent>,
}

impl SandboxRuntime {
    pub fn new(config: SandboxRuntimeConfig) -> Result<Self> {
        let mut wasmtime_config = Config::new();
        wasmtime_config.consume_fuel(true);
        wasmtime_config.epoch_interruption(true);
        let engine = Engine::new(&wasmtime_config).context("failed to create wasmtime engine")?;

        Self::spawn_epoch_clock(engine.clone(), config.epoch_tick_ms);
        Ok(Self { engine, config })
    }

    pub fn execute_file(&self, plugin_path: &Path, policy: &Policy) -> Result<ExecutionReport> {
        let wasm_bytes = fs::read(plugin_path)
            .with_context(|| format!("failed to read plugin file: {}", plugin_path.display()))?;
        self.execute_wasm_bytes(&plugin_path.display().to_string(), &wasm_bytes, policy)
    }

    pub fn execute_wasm_bytes(
        &self,
        plugin_name: &str,
        wasm_bytes: &[u8],
        policy: &Policy,
    ) -> Result<ExecutionReport> {
        policy.validate()?;

        let plugin_path_display = plugin_name.to_string();
        let mut events = vec![AuditEvent::new(
            AuditLevel::Info,
            "plugin_execution_started",
            &plugin_path_display,
            "loading wasm module",
        )];

        let module = match Module::from_binary(&self.engine, wasm_bytes)
            .context("failed to compile module")
        {
            Ok(module) => module,
            Err(err) => {
                events.push(AuditEvent::new(
                    AuditLevel::Error,
                    "plugin_execution_failed",
                    &plugin_path_display,
                    err.to_string(),
                ));

                return Ok(ExecutionReport {
                    plugin_path: plugin_path_display,
                    entrypoint: policy.runtime.entrypoint.clone(),
                    elapsed_ms: 0,
                    fuel_consumed: None,
                    termination: TerminationReason::RuntimeError,
                    error: Some(err.to_string()),
                    events,
                });
            }
        };

        if let Some(message) = validate_imports(&module) {
            events.push(AuditEvent::new(
                AuditLevel::Warn,
                "plugin_execution_denied",
                &plugin_path_display,
                &message,
            ));

            return Ok(ExecutionReport {
                plugin_path: plugin_path_display,
                entrypoint: policy.runtime.entrypoint.clone(),
                elapsed_ms: 0,
                fuel_consumed: None,
                termination: TerminationReason::UnsupportedImports,
                error: Some(message),
                events,
            });
        }

        let store_limits = StoreLimitsBuilder::new()
            .memory_size(policy.memory.max_bytes)
            .build();
        let host_state = HostState {
            limits: store_limits,
            policy: policy.clone(),
            usage: ResourceUsage::default(),
            plugin_path: plugin_path_display.clone(),
            audit_events: Vec::new(),
        };
        let mut store = Store::new(&self.engine, host_state);
        store.limiter(|state| &mut state.limits);
        store
            .set_fuel(policy.cpu.max_instructions)
            .context("failed to set execution fuel")?;

        let ticks = wall_timeout_to_ticks(policy.cpu.max_wall_ms, self.config.epoch_tick_ms);
        store.set_epoch_deadline(ticks);

        let mut linker = Linker::new(&self.engine);
        register_sandbox_host_functions(&mut linker)?;
        let instance = linker
            .instantiate(&mut store, &module)
            .context("failed to instantiate module")?;

        let entrypoint = policy.runtime.entrypoint.clone();
        let Some(entry) = instance.get_func(&mut store, &entrypoint) else {
            let message = format!("entrypoint '{}' not found", entrypoint);
            events.push(AuditEvent::new(
                AuditLevel::Warn,
                "plugin_execution_denied",
                &plugin_path_display,
                &message,
            ));

            return Ok(ExecutionReport {
                plugin_path: plugin_path_display,
                entrypoint,
                elapsed_ms: 0,
                fuel_consumed: None,
                termination: TerminationReason::EntrypointNotFound,
                error: Some(message),
                events,
            });
        };

        let started_at = Instant::now();
        let result = entry.call(&mut store, &[], &mut []);
        let elapsed_ms = started_at.elapsed().as_millis();

        let fuel_consumed = match store.get_fuel() {
            Ok(remaining) => Some(policy.cpu.max_instructions.saturating_sub(remaining)),
            Err(_) => None,
        };

        let (termination, error) = match result {
            Ok(_) => (TerminationReason::Completed, None),
            Err(err) => {
                let reason = classify_failure(&err.to_string());
                (reason, Some(err.to_string()))
            }
        };

        events.extend(store.data().audit_events.clone());
        let (level, event_name) = match termination {
            TerminationReason::Completed => (AuditLevel::Info, "plugin_execution_completed"),
            _ => (AuditLevel::Warn, "plugin_execution_terminated"),
        };

        events.push(AuditEvent::new(
            level,
            event_name,
            &plugin_path_display,
            match &error {
                Some(err) => format!("termination={:?}; error={err}", termination),
                None => format!("termination={:?}; elapsed_ms={elapsed_ms}", termination),
            },
        ));

        Ok(ExecutionReport {
            plugin_path: plugin_path_display,
            entrypoint,
            elapsed_ms,
            fuel_consumed,
            termination,
            error,
            events,
        })
    }

    fn spawn_epoch_clock(engine: Engine, epoch_tick_ms: u64) {
        let tick = Duration::from_millis(epoch_tick_ms.max(1));
        thread::spawn(move || {
            loop {
                thread::sleep(tick);
                engine.increment_epoch();
            }
        });
    }
}

fn register_sandbox_host_functions(linker: &mut Linker<HostState>) -> Result<()> {
    linker.func_wrap(
        "sandbox",
        "fs_read",
        |mut caller: Caller<'_, HostState>, path_ptr: i32, path_len: i32, bytes: i64| -> i32 {
            if bytes < 0 {
                return log_deny(
                    &mut caller,
                    "fs.read.negative_bytes",
                    "fs.read.invalid_request",
                    "requested bytes cannot be negative",
                );
            }
            let bytes = bytes as u64;
            let path = match read_guest_string(&mut caller, path_ptr, path_len) {
                Ok(path) => path,
                Err(msg) => {
                    return log_deny(&mut caller, "fs.read.memory", "fs.read.invalid_path", &msg);
                }
            };

            if path.contains("..") {
                return log_deny(
                    &mut caller,
                    "fs.read.path_traversal",
                    "fs.read.denied.path_traversal",
                    &format!("path '{path}' contains '..'"),
                );
            }

            let policy = caller.data().policy.fs.clone();
            if !is_path_allowed(&path, &policy.allowed_read_paths) {
                return log_deny(
                    &mut caller,
                    "fs.read.path_allowlist",
                    "fs.read.denied.path_allowlist",
                    &format!("path '{path}' not in allowed_read_paths"),
                );
            }

            let used = caller.data().usage.fs_bytes_read;
            if used.saturating_add(bytes) > policy.max_bytes_read {
                return log_deny(
                    &mut caller,
                    "fs.read.byte_budget",
                    "fs.read.denied.byte_budget",
                    &format!(
                        "read budget exceeded: used={used}, requested={bytes}, limit={}",
                        policy.max_bytes_read
                    ),
                );
            }

            caller.data_mut().usage.fs_bytes_read = used.saturating_add(bytes);
            log_allow(
                &mut caller,
                "fs.read.allowed",
                &format!("path='{path}', bytes={bytes}"),
            )
        },
    )?;

    linker.func_wrap(
        "sandbox",
        "fs_write",
        |mut caller: Caller<'_, HostState>, path_ptr: i32, path_len: i32, bytes: i64| -> i32 {
            if bytes < 0 {
                return log_deny(
                    &mut caller,
                    "fs.write.negative_bytes",
                    "fs.write.invalid_request",
                    "requested bytes cannot be negative",
                );
            }
            let bytes = bytes as u64;
            let path = match read_guest_string(&mut caller, path_ptr, path_len) {
                Ok(path) => path,
                Err(msg) => {
                    return log_deny(
                        &mut caller,
                        "fs.write.memory",
                        "fs.write.invalid_path",
                        &msg,
                    );
                }
            };

            if path.contains("..") {
                return log_deny(
                    &mut caller,
                    "fs.write.path_traversal",
                    "fs.write.denied.path_traversal",
                    &format!("path '{path}' contains '..'"),
                );
            }

            let policy = caller.data().policy.fs.clone();
            if !is_path_allowed(&path, &policy.allowed_write_paths) {
                return log_deny(
                    &mut caller,
                    "fs.write.path_allowlist",
                    "fs.write.denied.path_allowlist",
                    &format!("path '{path}' not in allowed_write_paths"),
                );
            }

            let used = caller.data().usage.fs_bytes_written;
            if used.saturating_add(bytes) > policy.max_bytes_written {
                return log_deny(
                    &mut caller,
                    "fs.write.byte_budget",
                    "fs.write.denied.byte_budget",
                    &format!(
                        "write budget exceeded: used={used}, requested={bytes}, limit={}",
                        policy.max_bytes_written
                    ),
                );
            }

            caller.data_mut().usage.fs_bytes_written = used.saturating_add(bytes);
            log_allow(
                &mut caller,
                "fs.write.allowed",
                &format!("path='{path}', bytes={bytes}"),
            )
        },
    )?;

    linker.func_wrap(
        "sandbox",
        "net_connect",
        |mut caller: Caller<'_, HostState>, host_ptr: i32, host_len: i32, port: i32| -> i32 {
            if !(0..=u16::MAX as i32).contains(&port) {
                return log_deny(
                    &mut caller,
                    "net.connect.invalid_port",
                    "net.connect.denied.invalid_port",
                    &format!("port {port} is invalid"),
                );
            }
            let host = match read_guest_string(&mut caller, host_ptr, host_len) {
                Ok(host) => host,
                Err(msg) => {
                    return log_deny(
                        &mut caller,
                        "net.connect.memory",
                        "net.connect.invalid_host",
                        &msg,
                    );
                }
            };

            let policy = caller.data().policy.network.clone();
            let port = port as u16;
            if !is_host_allowed(&host, &policy.allowed_hosts) {
                return log_deny(
                    &mut caller,
                    "net.connect.host_allowlist",
                    "net.connect.denied.host_allowlist",
                    &format!("host '{host}' not in allowed_hosts"),
                );
            }
            if !policy.allowed_ports.contains(&port) {
                return log_deny(
                    &mut caller,
                    "net.connect.port_allowlist",
                    "net.connect.denied.port_allowlist",
                    &format!("port {port} not in allowed_ports"),
                );
            }
            let used = caller.data().usage.net_connections;
            if used.saturating_add(1) > policy.max_connections {
                return log_deny(
                    &mut caller,
                    "net.connect.connection_budget",
                    "net.connect.denied.connection_budget",
                    &format!(
                        "connection budget exceeded: used={used}, requested=1, limit={}",
                        policy.max_connections
                    ),
                );
            }

            caller.data_mut().usage.net_connections = used.saturating_add(1);
            log_allow(
                &mut caller,
                "net.connect.allowed",
                &format!("host='{host}', port={port}"),
            )
        },
    )?;

    linker.func_wrap(
        "sandbox",
        "net_egress",
        |mut caller: Caller<'_, HostState>,
         host_ptr: i32,
         host_len: i32,
         port: i32,
         bytes: i64|
         -> i32 {
            if bytes < 0 {
                return log_deny(
                    &mut caller,
                    "net.egress.negative_bytes",
                    "net.egress.invalid_request",
                    "requested bytes cannot be negative",
                );
            }
            if !(0..=u16::MAX as i32).contains(&port) {
                return log_deny(
                    &mut caller,
                    "net.egress.invalid_port",
                    "net.egress.denied.invalid_port",
                    &format!("port {port} is invalid"),
                );
            }
            let host = match read_guest_string(&mut caller, host_ptr, host_len) {
                Ok(host) => host,
                Err(msg) => {
                    return log_deny(
                        &mut caller,
                        "net.egress.memory",
                        "net.egress.invalid_host",
                        &msg,
                    );
                }
            };

            let bytes = bytes as u64;
            let port = port as u16;
            let policy = caller.data().policy.network.clone();
            if !is_host_allowed(&host, &policy.allowed_hosts) {
                return log_deny(
                    &mut caller,
                    "net.egress.host_allowlist",
                    "net.egress.denied.host_allowlist",
                    &format!("host '{host}' not in allowed_hosts"),
                );
            }
            if !policy.allowed_ports.contains(&port) {
                return log_deny(
                    &mut caller,
                    "net.egress.port_allowlist",
                    "net.egress.denied.port_allowlist",
                    &format!("port {port} not in allowed_ports"),
                );
            }
            let used = caller.data().usage.net_bytes_egress;
            if used.saturating_add(bytes) > policy.max_bytes_egress {
                return log_deny(
                    &mut caller,
                    "net.egress.byte_budget",
                    "net.egress.denied.byte_budget",
                    &format!(
                        "egress budget exceeded: used={used}, requested={bytes}, limit={}",
                        policy.max_bytes_egress
                    ),
                );
            }

            caller.data_mut().usage.net_bytes_egress = used.saturating_add(bytes);
            log_allow(
                &mut caller,
                "net.egress.allowed",
                &format!("host='{host}', port={port}, bytes={bytes}"),
            )
        },
    )?;

    Ok(())
}

fn validate_imports(module: &Module) -> Option<String> {
    for import in module.imports() {
        if import.module() != "sandbox" {
            return Some(format!(
                "unsupported import: {}.{} (only sandbox.* imports are supported)",
                import.module(),
                import.name()
            ));
        }

        let name = import.name();
        let allowed = matches!(name, "fs_read" | "fs_write" | "net_connect" | "net_egress");
        if !allowed {
            return Some(format!(
                "unsupported import: sandbox.{name} (allowed: fs_read, fs_write, net_connect, net_egress)"
            ));
        }
    }

    None
}

fn log_allow(caller: &mut Caller<'_, HostState>, rule_id: &str, message: &str) -> i32 {
    let plugin_path = caller.data().plugin_path.clone();
    caller
        .data_mut()
        .audit_events
        .push(AuditEvent::policy_decision(
            AuditLevel::Info,
            plugin_path,
            message.to_string(),
            rule_id,
            "allow",
            AuditDecision::Allow,
            context_from_rule(rule_id),
        ));
    DECISION_ALLOW
}

fn log_deny(
    caller: &mut Caller<'_, HostState>,
    rule_id: &str,
    reason_code: &str,
    message: &str,
) -> i32 {
    let plugin_path = caller.data().plugin_path.clone();
    caller
        .data_mut()
        .audit_events
        .push(AuditEvent::policy_decision(
            AuditLevel::Warn,
            plugin_path,
            message.to_string(),
            rule_id,
            reason_code,
            AuditDecision::Deny,
            context_from_rule(rule_id),
        ));
    DECISION_DENY
}

fn context_from_rule(rule_id: &str) -> AuditContext {
    let mut parts = rule_id.split('.');
    let operation = match (parts.next(), parts.next()) {
        (Some(a), Some(b)) => Some(format!("{a}.{b}")),
        _ => None,
    };

    AuditContext {
        operation,
        ..AuditContext::default()
    }
}

fn read_guest_string(
    caller: &mut Caller<'_, HostState>,
    ptr: i32,
    len: i32,
) -> std::result::Result<String, String> {
    if ptr < 0 || len < 0 {
        return Err("negative pointer or length".to_string());
    }

    let Some(Extern::Memory(memory)) = caller.get_export("memory") else {
        return Err("plugin does not export memory".to_string());
    };

    let start = ptr as usize;
    let end = start
        .checked_add(len as usize)
        .ok_or_else(|| "pointer overflow".to_string())?;

    let data = memory.data(&*caller);
    if end > data.len() {
        return Err(format!(
            "pointer range out of bounds: start={start}, end={end}, memory_len={}",
            data.len()
        ));
    }

    let bytes = &data[start..end];
    let value = std::str::from_utf8(bytes).map_err(|_| "string is not valid utf-8".to_string())?;
    Ok(value.to_string())
}

fn is_path_allowed(path: &str, allowed_prefixes: &[String]) -> bool {
    allowed_prefixes.iter().any(|prefix| {
        if path == prefix {
            return true;
        }

        let boundary_prefix = if prefix.ends_with('/') {
            prefix.clone()
        } else {
            format!("{prefix}/")
        };

        path.starts_with(&boundary_prefix)
    })
}

fn is_host_allowed(host: &str, allowlist: &[String]) -> bool {
    allowlist.iter().any(|pattern| {
        if pattern == host {
            return true;
        }

        if let Some(suffix) = pattern.strip_prefix("*.") {
            let suffix_with_dot = format!(".{suffix}");
            host.ends_with(&suffix_with_dot) && host.len() > suffix_with_dot.len()
        } else {
            false
        }
    })
}

fn wall_timeout_to_ticks(max_wall_ms: u64, epoch_tick_ms: u64) -> u64 {
    let tick_ms = epoch_tick_ms.max(1);
    let ticks = max_wall_ms / tick_ms;
    ticks.max(1)
}

fn classify_failure(error_text: &str) -> TerminationReason {
    let msg = error_text.to_ascii_lowercase();

    if msg.contains("fuel") || msg.contains("all fuel consumed") {
        return TerminationReason::FuelExhausted;
    }

    if msg.contains("interrupt") || msg.contains("epoch") || msg.contains("deadline") {
        return TerminationReason::WallClockTimeout;
    }

    if msg.contains("memory") && (msg.contains("limit") || msg.contains("out of bounds")) {
        return TerminationReason::MemoryLimitExceeded;
    }

    if msg.contains("trap") {
        return TerminationReason::Trap;
    }

    TerminationReason::RuntimeError
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runtime() -> SandboxRuntime {
        SandboxRuntime::new(SandboxRuntimeConfig::default()).expect("runtime")
    }

    fn run_wat(wat_source: &str, policy: &Policy) -> ExecutionReport {
        let wasm = wat::parse_str(wat_source).expect("compile wat");
        runtime()
            .execute_wasm_bytes("inline-test", &wasm, policy)
            .expect("execute")
    }

    #[test]
    fn executes_trivial_start_function() {
        let report = run_wat("(module (func (export \"_start\")))", &Policy::default());
        assert!(matches!(report.termination, TerminationReason::Completed));
    }

    #[test]
    fn rejects_unknown_imports() {
        let report = run_wat(
            "(module (import \"env\" \"host_fn\" (func)) (func (export \"_start\") call 0))",
            &Policy::default(),
        );
        assert!(matches!(
            report.termination,
            TerminationReason::UnsupportedImports
        ));
    }

    #[test]
    fn allows_fs_read_when_rule_and_budget_match() {
        let mut policy = Policy::default();
        policy.fs.allowed_read_paths = vec!["/safe".to_string()];
        policy.fs.max_bytes_read = 64;

        let report = run_wat(
            "(module
              (import \"sandbox\" \"fs_read\" (func $fs_read (param i32 i32 i64) (result i32)))
              (memory (export \"memory\") 1)
              (data (i32.const 0) \"/safe/data.txt\")
              (func (export \"_start\")
                i32.const 0
                i32.const 14
                i64.const 32
                call $fs_read
                i32.const 0
                i32.ne
                if unreachable end
              ))",
            &policy,
        );

        assert!(matches!(report.termination, TerminationReason::Completed));
        assert!(
            report
                .events
                .iter()
                .any(|event| event.event == "capability_allow")
        );
    }

    #[test]
    fn denies_fs_read_outside_allowlist() {
        let mut policy = Policy::default();
        policy.fs.allowed_read_paths = vec!["/safe".to_string()];
        policy.fs.max_bytes_read = 64;

        let report = run_wat(
            "(module
              (import \"sandbox\" \"fs_read\" (func $fs_read (param i32 i32 i64) (result i32)))
              (memory (export \"memory\") 1)
              (data (i32.const 0) \"/etc/passwd\")
              (func (export \"_start\")
                i32.const 0
                i32.const 11
                i64.const 8
                call $fs_read
                i32.const 0
                i32.eq
                if unreachable end
              ))",
            &policy,
        );

        assert!(matches!(report.termination, TerminationReason::Completed));
        assert!(report.events.iter().any(|event| {
            event.reason_code.as_deref() == Some("fs.read.denied.path_allowlist")
        }));
    }

    #[test]
    fn denies_network_egress_over_budget() {
        let mut policy = Policy::default();
        policy.network.allowed_hosts = vec!["api.example.com".to_string()];
        policy.network.allowed_ports = vec![443];
        policy.network.max_connections = 4;
        policy.network.max_bytes_egress = 10;

        let report = run_wat(
            "(module
              (import \"sandbox\" \"net_egress\" (func $net_egress (param i32 i32 i32 i64) (result i32)))
              (memory (export \"memory\") 1)
              (data (i32.const 0) \"api.example.com\")
              (func (export \"_start\")
                i32.const 0 i32.const 15 i32.const 443 i64.const 8 call $net_egress drop
                i32.const 0 i32.const 15 i32.const 443 i64.const 8 call $net_egress
                i32.const 0
                i32.eq
                if unreachable end
              ))",
            &policy,
        );

        assert!(matches!(report.termination, TerminationReason::Completed));
        assert!(report.events.iter().any(|event| {
            event.reason_code.as_deref() == Some("net.egress.denied.byte_budget")
        }));
    }

    #[test]
    fn denies_path_traversal_even_with_allowed_prefix() {
        let mut policy = Policy::default();
        policy.fs.allowed_read_paths = vec!["/safe".to_string()];
        policy.fs.max_bytes_read = 1024;

        let report = run_wat(
            "(module
              (import \"sandbox\" \"fs_read\" (func $fs_read (param i32 i32 i64) (result i32)))
              (memory (export \"memory\") 1)
              (data (i32.const 0) \"/safe/../secrets.txt\")
              (func (export \"_start\")
                i32.const 0
                i32.const 19
                i64.const 16
                call $fs_read
                i32.const 0
                i32.eq
                if unreachable end
              ))",
            &policy,
        );

        assert!(report.events.iter().any(|event| {
            event.reason_code.as_deref() == Some("fs.read.denied.path_traversal")
        }));
    }

    #[test]
    fn denies_invalid_guest_memory_pointer() {
        let mut policy = Policy::default();
        policy.fs.allowed_read_paths = vec!["/safe".to_string()];
        policy.fs.max_bytes_read = 1024;

        let report = run_wat(
            "(module
              (import \"sandbox\" \"fs_read\" (func $fs_read (param i32 i32 i64) (result i32)))
              (memory (export \"memory\") 1)
              (func (export \"_start\")
                i32.const -1
                i32.const 4
                i64.const 8
                call $fs_read
                i32.const 0
                i32.eq
                if unreachable end
              ))",
            &policy,
        );

        assert!(
            report
                .events
                .iter()
                .any(|event| event.reason_code.as_deref() == Some("fs.read.invalid_path"))
        );
    }

    #[test]
    fn wildcard_host_does_not_match_root_domain() {
        let mut policy = Policy::default();
        policy.network.allowed_hosts = vec!["*.trusted.example".to_string()];
        policy.network.allowed_ports = vec![443];
        policy.network.max_connections = 1;

        let report = run_wat(
            "(module
              (import \"sandbox\" \"net_connect\" (func $net_connect (param i32 i32 i32) (result i32)))
              (memory (export \"memory\") 1)
              (data (i32.const 0) \"trusted.example\")
              (func (export \"_start\")
                i32.const 0
                i32.const 15
                i32.const 443
                call $net_connect
                i32.const 0
                i32.eq
                if unreachable end
              ))",
            &policy,
        );

        assert!(report.events.iter().any(|event| {
            event.reason_code.as_deref() == Some("net.connect.denied.host_allowlist")
        }));
    }
}
