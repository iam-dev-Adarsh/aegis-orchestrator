//! Core types for aegis-orchestrator.
//!
//! The crate holds the durable run state machine, the policy gate, the
//! guardrails, the audit event types and the store trait. Storage backends
//! live in separate crates.

mod audit;
mod guardrails;
mod policy;
mod run;
mod store;

pub use audit::{
    sha256_hex, AuditEvent, AuditSink, KIND_MODEL_CALL, KIND_POLICY_VERDICT, KIND_TOOL_CALL,
};
pub use guardrails::{
    check_injection, scrub_pii, InjectionCheck, CARD_MARKER, EMAIL_MARKER, PHONE_MARKER,
};
pub use policy::{Policy, PolicyDecision, PolicyError, Rule};
pub use run::{Run, RunId, RunStatus, StateError, Step, StepStatus};
pub use store::{
    execute_run, has_unfinished_steps, Checkpoint, RunStore, StepExecutor, StepOutput, StoreError,
};

/// Verdict for one tool call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// The tool call may go to the sandbox.
    Allow,
    /// The tool call is blocked and never reaches the sandbox.
    Deny,
    /// The operator must approve the tool call before it runs.
    Ask,
}

/// Map a tool name and an allow-list to a decision.
///
/// The deny-list is checked first, so a tool in both lists is denied.
/// A tool in the allow-list is allowed. Any other tool asks the operator.
/// Names are compared exactly.
pub fn decide(tool_name: &str, allow_list: &[&str], deny_list: &[&str]) -> Decision {
    if deny_list.contains(&tool_name) {
        Decision::Deny
    } else if allow_list.contains(&tool_name) {
        Decision::Allow
    } else {
        Decision::Ask
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_when_tool_is_in_allow_list() {
        let allow = ["read_file", "search"];
        let deny = ["shell"];
        assert_eq!(decide("read_file", &allow, &deny), Decision::Allow);
    }

    #[test]
    fn deny_when_tool_is_in_deny_list() {
        let allow = ["read_file", "shell"];
        let deny = ["shell"];
        assert_eq!(decide("shell", &allow, &deny), Decision::Deny);
    }

    #[test]
    fn ask_when_tool_is_not_listed() {
        let allow = ["read_file"];
        let deny = ["shell"];
        assert_eq!(decide("http_post", &allow, &deny), Decision::Ask);
    }
}
