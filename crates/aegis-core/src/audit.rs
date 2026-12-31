//! Audit event types, output hashing and the audit sink trait.
//!
//! The audit log is append-only. Event payloads are scrubbed for PII before
//! they leave this module, so no caller can write raw email addresses, phone
//! numbers or card numbers to the log.

use std::fmt::Write as _;
use std::time::SystemTime;

use sha2::{Digest, Sha256};

use crate::guardrails::scrub_pii;
use crate::run::RunId;
use crate::Decision;

/// Kind for a policy verdict event.
pub const KIND_POLICY_VERDICT: &str = "policy_verdict";
/// Kind for a tool call event.
pub const KIND_TOOL_CALL: &str = "tool_call";
/// Kind for a model call event.
pub const KIND_MODEL_CALL: &str = "model_call";

/// SHA-256 of bytes as lowercase hex text.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// One append-only audit record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    /// Database row id. `None` before append.
    pub id: Option<i64>,
    /// Run that owns the event.
    pub run_id: RunId,
    /// Step that produced the event.
    pub step_index: u32,
    /// Event kind, for example `policy_verdict` or `tool_call`.
    pub kind: String,
    /// JSON payload text, already scrubbed for PII.
    pub payload: String,
    /// When the event was created.
    pub created_at: SystemTime,
}

impl AuditEvent {
    /// Create one event. The payload text is scrubbed for PII.
    pub fn new(
        run_id: RunId,
        step_index: u32,
        kind: impl Into<String>,
        payload: impl Into<String>,
    ) -> Self {
        let payload = scrub_pii(&payload.into());
        Self {
            id: None,
            run_id,
            step_index,
            kind: kind.into(),
            payload,
            created_at: SystemTime::now(),
        }
    }

    /// Attach the database id returned by an append.
    pub fn with_id(mut self, id: i64) -> Self {
        self.id = Some(id);
        self
    }

    /// Build a policy verdict event.
    pub fn policy_verdict(
        run_id: RunId,
        step_index: u32,
        tool: &str,
        input: &str,
        decision: Decision,
        reason: &str,
    ) -> Self {
        let payload = format!(
            "{{\"tool\":{},\"input\":{},\"verdict\":{},\"reason\":{}}}",
            json_string(tool),
            json_string(input),
            json_string(decision_text(decision)),
            json_string(reason)
        );
        Self::new(run_id, step_index, KIND_POLICY_VERDICT, payload)
    }

    /// Build a tool call event.
    #[allow(clippy::too_many_arguments)]
    pub fn tool_call(
        run_id: RunId,
        step_index: u32,
        tool: &str,
        input: &str,
        output: Option<&str>,
        output_hash: Option<&str>,
        fuel_used: u64,
        duration_ms: f64,
        error: Option<&str>,
    ) -> Self {
        let payload = format!(
            "{{\"tool\":{},\"input\":{},\"output\":{},\"output_hash\":{},\
             \"fuel_used\":{},\"duration_ms\":{:.4},\"error\":{}}}",
            json_string(tool),
            json_string(input),
            json_option(output),
            json_option(output_hash),
            fuel_used,
            duration_ms,
            json_option(error)
        );
        Self::new(run_id, step_index, KIND_TOOL_CALL, payload)
    }

    /// Build a model call event.
    #[allow(clippy::too_many_arguments)]
    pub fn model_call(
        run_id: RunId,
        step_index: u32,
        model: &str,
        input: &str,
        output: Option<&str>,
        output_hash: Option<&str>,
        prompt_tokens: Option<u32>,
        completion_tokens: Option<u32>,
        duration_ms: f64,
        error: Option<&str>,
    ) -> Self {
        let payload = format!(
            "{{\"model\":{},\"input\":{},\"output\":{},\"output_hash\":{},\n             \"prompt_tokens\":{},\"completion_tokens\":{},\"duration_ms\":{:.4},\"error\":{}}}",
            json_string(model),
            json_string(input),
            json_option(output),
            json_option(output_hash),
            json_option_u32(prompt_tokens),
            json_option_u32(completion_tokens),
            duration_ms,
            json_option(error)
        );
        Self::new(run_id, step_index, KIND_MODEL_CALL, payload)
    }
}

/// Insert-only target for audit events.
pub trait AuditSink {
    /// Append one event. The log has no update or delete operation.
    fn append(&mut self, event: &AuditEvent) -> Result<(), String>;
}

fn decision_text(decision: Decision) -> &'static str {
    match decision {
        Decision::Allow => "allow",
        Decision::Deny => "deny",
        Decision::Ask => "ask",
    }
}

fn json_option(value: Option<&str>) -> String {
    match value {
        Some(value) => json_string(value),
        None => "null".to_string(),
    }
}

fn json_option_u32(value: Option<u32>) -> String {
    match value {
        Some(value) => value.to_string(),
        None => "null".to_string(),
    }
}

fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if ch.is_control() => {
                let _ = write!(out, "\\u{:04x}", ch as u32);
            }
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_hex_is_stable() {
        assert_eq!(
            sha256_hex(b"5"),
            "ef2d127de37b942baad06145e54b0c619a1f22327b2ebbcfbec78f5564afe39d"
        );
        assert_eq!(
            sha256_hex(b"9"),
            "19581e27de7ced00ff1ce50b2047e7a567c76b1cbaebabe5ef03f7c3017bb5b7"
        );
    }

    #[test]
    fn audit_event_scrubs_pii_before_store() {
        let run_id = RunId::new("run-audit").unwrap();
        let event = AuditEvent::new(
            run_id,
            1,
            KIND_TOOL_CALL,
            r#"{"email":"adarsh@example.com","phone":"555-123-4567","card":"4111111111111111"}"#,
        );
        assert!(event.payload.contains("[EMAIL]"));
        assert!(event.payload.contains("[PHONE]"));
        assert!(event.payload.contains("[CARD]"));
        assert!(!event.payload.contains("adarsh@example.com"));
        assert!(!event.payload.contains("555-123-4567"));
        assert!(!event.payload.contains("4111111111111111"));
    }

    #[test]
    fn tool_call_payload_has_hash_and_fuel() {
        let run_id = RunId::new("run-audit").unwrap();
        let event = AuditEvent::tool_call(
            run_id,
            2,
            "add",
            "2 3",
            Some("5"),
            Some(&sha256_hex(b"5")),
            42,
            0.25,
            None,
        );
        assert!(event.payload.contains("\"fuel_used\":42"));
        assert!(event.payload.contains("\"duration_ms\":0.2500"));
        assert!(event.payload.contains("\"output_hash\":\"ef2d127"));
        assert!(event.payload.contains("\"error\":null"));
    }

    #[test]
    fn model_call_payload_has_tokens_and_hash() {
        let run_id = RunId::new("run-audit").unwrap();
        let event = AuditEvent::model_call(
            run_id,
            0,
            "velox-serve",
            "hello",
            Some("pong"),
            Some(&sha256_hex(b"pong")),
            Some(12),
            Some(2),
            125.5,
            None,
        );
        assert_eq!(event.kind, KIND_MODEL_CALL);
        assert!(event.payload.contains("\"model\":\"velox-serve\""));
        assert!(event.payload.contains("\"prompt_tokens\":12"));
        assert!(event.payload.contains("\"completion_tokens\":2"));
        assert!(event.payload.contains("\"duration_ms\":125.5000"));
        assert!(event.payload.contains("\"error\":null"));
    }
}
