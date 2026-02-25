use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditLevel {
    Info,
    Warn,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditDecision {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditContext {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_requested: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_used: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_limit: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub ts_unix_ms: u128,
    pub level: AuditLevel,
    pub event: String,
    pub plugin_path: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<AuditDecision>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<AuditContext>,
}

impl AuditEvent {
    pub fn new(
        level: AuditLevel,
        event: impl Into<String>,
        plugin_path: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            ts_unix_ms: now_unix_ms(),
            level,
            event: event.into(),
            plugin_path: plugin_path.into(),
            message: message.into(),
            rule_id: None,
            reason_code: None,
            decision: None,
            context: None,
        }
    }

    pub fn policy_decision(
        level: AuditLevel,
        plugin_path: impl Into<String>,
        message: impl Into<String>,
        rule_id: impl Into<String>,
        reason_code: impl Into<String>,
        decision: AuditDecision,
        context: AuditContext,
    ) -> Self {
        Self {
            ts_unix_ms: now_unix_ms(),
            level,
            event: match decision {
                AuditDecision::Allow => "capability_allow".to_string(),
                AuditDecision::Deny => "capability_deny".to_string(),
            },
            plugin_path: plugin_path.into(),
            message: message.into(),
            rule_id: Some(rule_id.into()),
            reason_code: Some(reason_code.into()),
            decision: Some(decision),
            context: Some(context),
        }
    }
}

fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}
