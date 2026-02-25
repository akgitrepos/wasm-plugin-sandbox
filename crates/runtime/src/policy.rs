use std::{fs, path::Path};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    #[serde(default)]
    pub plugin_id: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub cpu: CpuPolicy,
    #[serde(default)]
    pub memory: MemoryPolicy,
    #[serde(default)]
    pub runtime: RuntimePolicy,
    #[serde(default)]
    pub fs: FsPolicy,
    #[serde(default)]
    pub network: NetworkPolicy,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            plugin_id: None,
            version: None,
            cpu: CpuPolicy::default(),
            memory: MemoryPolicy::default(),
            runtime: RuntimePolicy::default(),
            fs: FsPolicy::default(),
            network: NetworkPolicy::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpuPolicy {
    #[serde(default = "default_max_instructions")]
    pub max_instructions: u64,
    #[serde(default = "default_max_wall_ms")]
    pub max_wall_ms: u64,
}

impl Default for CpuPolicy {
    fn default() -> Self {
        Self {
            max_instructions: default_max_instructions(),
            max_wall_ms: default_max_wall_ms(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryPolicy {
    #[serde(default = "default_max_memory_bytes")]
    pub max_bytes: usize,
}

impl Default for MemoryPolicy {
    fn default() -> Self {
        Self {
            max_bytes: default_max_memory_bytes(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimePolicy {
    #[serde(default = "default_entrypoint")]
    pub entrypoint: String,
}

impl Default for RuntimePolicy {
    fn default() -> Self {
        Self {
            entrypoint: default_entrypoint(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsPolicy {
    #[serde(default)]
    pub allowed_read_paths: Vec<String>,
    #[serde(default)]
    pub allowed_write_paths: Vec<String>,
    #[serde(default = "default_max_bytes_read")]
    pub max_bytes_read: u64,
    #[serde(default = "default_max_bytes_written")]
    pub max_bytes_written: u64,
}

impl Default for FsPolicy {
    fn default() -> Self {
        Self {
            allowed_read_paths: Vec::new(),
            allowed_write_paths: Vec::new(),
            max_bytes_read: default_max_bytes_read(),
            max_bytes_written: default_max_bytes_written(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkPolicy {
    #[serde(default)]
    pub allow_dns: bool,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub allowed_ports: Vec<u16>,
    #[serde(default = "default_max_connections")]
    pub max_connections: u32,
    #[serde(default = "default_max_bytes_egress")]
    pub max_bytes_egress: u64,
    #[serde(default = "default_max_bytes_ingress")]
    pub max_bytes_ingress: u64,
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            allow_dns: false,
            allowed_hosts: Vec::new(),
            allowed_ports: Vec::new(),
            max_connections: default_max_connections(),
            max_bytes_egress: default_max_bytes_egress(),
            max_bytes_ingress: default_max_bytes_ingress(),
        }
    }
}

fn default_max_instructions() -> u64 {
    20_000_000
}

fn default_max_wall_ms() -> u64 {
    200
}

fn default_max_memory_bytes() -> usize {
    16 * 1024 * 1024
}

fn default_entrypoint() -> String {
    "_start".to_string()
}

fn default_max_bytes_read() -> u64 {
    0
}

fn default_max_bytes_written() -> u64 {
    0
}

fn default_max_connections() -> u32 {
    0
}

fn default_max_bytes_egress() -> u64 {
    0
}

fn default_max_bytes_ingress() -> u64 {
    0
}

#[derive(Debug, Clone, Copy)]
pub enum PolicyLoadFormat {
    Yaml,
    Json,
    Auto,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyLintLevel {
    Warning,
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicyLintIssue {
    pub level: PolicyLintLevel,
    pub code: String,
    pub message: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Copy)]
pub enum PolicyPreset {
    Strict,
    Balanced,
    Dev,
}

impl Policy {
    pub fn load_from_path(path: &Path, format: PolicyLoadFormat) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read policy file: {}", path.display()))?;

        let mode = match format {
            PolicyLoadFormat::Auto => match path.extension().and_then(|ext| ext.to_str()) {
                Some("json") => PolicyLoadFormat::Json,
                _ => PolicyLoadFormat::Yaml,
            },
            explicit => explicit,
        };

        let policy = match mode {
            PolicyLoadFormat::Yaml => serde_yaml::from_str::<Policy>(&raw)
                .with_context(|| format!("failed to parse yaml policy: {}", path.display()))?,
            PolicyLoadFormat::Json => serde_json::from_str::<Policy>(&raw)
                .with_context(|| format!("failed to parse json policy: {}", path.display()))?,
            PolicyLoadFormat::Auto => unreachable!(),
        };

        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> Result<()> {
        if self.cpu.max_instructions == 0 {
            anyhow::bail!("cpu.max_instructions must be greater than 0");
        }
        if self.cpu.max_wall_ms == 0 {
            anyhow::bail!("cpu.max_wall_ms must be greater than 0");
        }
        if self.memory.max_bytes < 64 * 1024 {
            anyhow::bail!("memory.max_bytes must be at least 64KiB");
        }
        if self.runtime.entrypoint.trim().is_empty() {
            anyhow::bail!("runtime.entrypoint cannot be empty");
        }
        for path in &self.fs.allowed_read_paths {
            validate_path_rule(path, "fs.allowed_read_paths")?;
        }
        for path in &self.fs.allowed_write_paths {
            validate_path_rule(path, "fs.allowed_write_paths")?;
        }
        for host in &self.network.allowed_hosts {
            if host.trim().is_empty() {
                anyhow::bail!("network.allowed_hosts entries cannot be empty");
            }
        }
        if self.network.max_connections == 0 && !self.network.allowed_hosts.is_empty() {
            anyhow::bail!("network.max_connections must be greater than 0 when hosts are allowed");
        }
        Ok(())
    }

    pub fn lint(&self) -> Vec<PolicyLintIssue> {
        let mut issues = Vec::new();

        if self.fs.allowed_read_paths.is_empty() && self.fs.max_bytes_read > 0 {
            issues.push(PolicyLintIssue {
                level: PolicyLintLevel::Warning,
                code: "fs.read.unreachable_budget".to_string(),
                message: "fs.max_bytes_read is set but no allowed read paths are configured"
                    .to_string(),
                remediation: "Add fs.allowed_read_paths entries or set fs.max_bytes_read=0"
                    .to_string(),
            });
        }

        if self.fs.allowed_write_paths.is_empty() && self.fs.max_bytes_written > 0 {
            issues.push(PolicyLintIssue {
                level: PolicyLintLevel::Warning,
                code: "fs.write.unreachable_budget".to_string(),
                message: "fs.max_bytes_written is set but no allowed write paths are configured"
                    .to_string(),
                remediation: "Add fs.allowed_write_paths entries or set fs.max_bytes_written=0"
                    .to_string(),
            });
        }

        if !self.network.allowed_hosts.is_empty() && self.network.allowed_ports.is_empty() {
            issues.push(PolicyLintIssue {
                level: PolicyLintLevel::Warning,
                code: "network.missing_ports".to_string(),
                message: "network.allowed_hosts is set but network.allowed_ports is empty"
                    .to_string(),
                remediation: "Add explicit network.allowed_ports values".to_string(),
            });
        }

        if !self.network.allowed_hosts.is_empty() && self.network.max_bytes_egress == 0 {
            issues.push(PolicyLintIssue {
                level: PolicyLintLevel::Warning,
                code: "network.zero_egress_budget".to_string(),
                message: "network hosts are allowed but max_bytes_egress is zero".to_string(),
                remediation: "Set network.max_bytes_egress to a minimal explicit budget"
                    .to_string(),
            });
        }

        if self.cpu.max_wall_ms > 10_000 {
            issues.push(PolicyLintIssue {
                level: PolicyLintLevel::Warning,
                code: "cpu.high_wall_timeout".to_string(),
                message: "cpu.max_wall_ms is high and may increase abuse window".to_string(),
                remediation: "Use a tighter wall clock budget, for example <= 2000ms".to_string(),
            });
        }

        if self.memory.max_bytes > 256 * 1024 * 1024 {
            issues.push(PolicyLintIssue {
                level: PolicyLintLevel::Warning,
                code: "memory.high_limit".to_string(),
                message: "memory.max_bytes is high for untrusted plugin execution".to_string(),
                remediation: "Lower memory.max_bytes unless workload requires it".to_string(),
            });
        }

        issues
    }

    pub fn preset_yaml(preset: PolicyPreset) -> Result<String> {
        let policy = match preset {
            PolicyPreset::Strict => Policy {
                plugin_id: Some("strict-template".to_string()),
                version: Some("v1".to_string()),
                cpu: CpuPolicy {
                    max_instructions: 1_000_000,
                    max_wall_ms: 100,
                },
                memory: MemoryPolicy {
                    max_bytes: 8 * 1024 * 1024,
                },
                runtime: RuntimePolicy {
                    entrypoint: "_start".to_string(),
                },
                fs: FsPolicy {
                    allowed_read_paths: vec![],
                    allowed_write_paths: vec![],
                    max_bytes_read: 0,
                    max_bytes_written: 0,
                },
                network: NetworkPolicy {
                    allow_dns: false,
                    allowed_hosts: vec![],
                    allowed_ports: vec![],
                    max_connections: 0,
                    max_bytes_egress: 0,
                    max_bytes_ingress: 0,
                },
            },
            PolicyPreset::Balanced => Policy {
                plugin_id: Some("balanced-template".to_string()),
                version: Some("v1".to_string()),
                cpu: CpuPolicy {
                    max_instructions: 5_000_000,
                    max_wall_ms: 500,
                },
                memory: MemoryPolicy {
                    max_bytes: 16 * 1024 * 1024,
                },
                runtime: RuntimePolicy {
                    entrypoint: "_start".to_string(),
                },
                fs: FsPolicy {
                    allowed_read_paths: vec!["/safe".to_string()],
                    allowed_write_paths: vec!["/tmp/plugin".to_string()],
                    max_bytes_read: 64 * 1024,
                    max_bytes_written: 64 * 1024,
                },
                network: NetworkPolicy {
                    allow_dns: false,
                    allowed_hosts: vec!["api.example.com".to_string()],
                    allowed_ports: vec![443],
                    max_connections: 2,
                    max_bytes_egress: 128 * 1024,
                    max_bytes_ingress: 128 * 1024,
                },
            },
            PolicyPreset::Dev => Policy {
                plugin_id: Some("dev-template".to_string()),
                version: Some("v1".to_string()),
                cpu: CpuPolicy {
                    max_instructions: 50_000_000,
                    max_wall_ms: 5000,
                },
                memory: MemoryPolicy {
                    max_bytes: 64 * 1024 * 1024,
                },
                runtime: RuntimePolicy {
                    entrypoint: "_start".to_string(),
                },
                fs: FsPolicy {
                    allowed_read_paths: vec!["/".to_string()],
                    allowed_write_paths: vec!["/tmp".to_string()],
                    max_bytes_read: 8 * 1024 * 1024,
                    max_bytes_written: 8 * 1024 * 1024,
                },
                network: NetworkPolicy {
                    allow_dns: true,
                    allowed_hosts: vec!["*.example.com".to_string()],
                    allowed_ports: vec![80, 443],
                    max_connections: 10,
                    max_bytes_egress: 4 * 1024 * 1024,
                    max_bytes_ingress: 4 * 1024 * 1024,
                },
            },
        };

        serde_yaml::to_string(&policy).context("failed to render policy preset")
    }
}

fn validate_path_rule(value: &str, field: &str) -> Result<()> {
    if value.trim().is_empty() {
        anyhow::bail!("{field} entries cannot be empty");
    }
    if !value.starts_with('/') {
        anyhow::bail!("{field} entries must be absolute paths");
    }
    if value.contains("..") {
        anyhow::bail!("{field} entries cannot contain '..'");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn strict_preset_is_valid() {
        let yaml = Policy::preset_yaml(PolicyPreset::Strict).expect("preset");
        let policy: Policy = serde_yaml::from_str(&yaml).expect("yaml parse");
        policy.validate().expect("policy validation");
    }

    #[test]
    fn lint_warns_on_unreachable_fs_budget() {
        let mut policy = Policy::default();
        policy.fs.max_bytes_read = 1024;
        let issues = policy.lint();
        assert!(
            issues
                .iter()
                .any(|issue| issue.code == "fs.read.unreachable_budget")
        );
    }

    proptest! {
        #[test]
        fn random_garbage_policy_input_never_panics(input in any::<String>()) {
            let yaml_res = serde_yaml::from_str::<Policy>(&input);
            let json_res = serde_json::from_str::<Policy>(&input);

            if let Ok(policy) = yaml_res {
                let _ = policy.validate();
            }
            if let Ok(policy) = json_res {
                let _ = policy.validate();
            }
        }

        #[test]
        fn path_validation_rejects_dotdot(path in ".*\\.\\..*") {
            let res = validate_path_rule(&path, "fs.allowed_read_paths");
            prop_assert!(res.is_err());
        }

        #[test]
        fn path_validation_rejects_non_absolute(path in "[^/].*") {
            let res = validate_path_rule(&path, "fs.allowed_write_paths");
            prop_assert!(res.is_err());
        }
    }
}
