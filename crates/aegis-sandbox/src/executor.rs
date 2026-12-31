//! Run step executor that calls wasm tools through the sandbox.
//!
//! The policy gate runs before every tool call. A denied call fails the step
//! and never reaches the sandbox. An ask verdict finishes the step with a
//! "needs operator approval" state and does not run the tool. Each verdict
//! and each tool call is written to the optional audit sink.

use std::collections::HashMap;
use std::time::Instant;

use aegis_core::{
    check_injection, sha256_hex, AuditEvent, AuditSink, Decision, Policy, Run, Step, StepExecutor,
    StepOutput,
};

use crate::{SandboxLimits, WasmTool};

/// One wasm tool call made by a run step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolStep {
    /// Name of a tool registered in the executor.
    pub tool: String,
    /// Name of the exported wasm function to call.
    pub export: String,
    /// Arguments passed to the export. All must be i32.
    pub args: Vec<i32>,
    /// Limits for this call. `None` uses the tool's default limits.
    pub limits: Option<SandboxLimits>,
}

/// Step executor that maps a step name to a wasm tool call.
///
/// A step with no registered call finishes with a plain checkpoint. A failed
/// tool call returns the sandbox error text. The run executor marks the step
/// and the run failed and keeps the error text in the returned error.
///
/// The executor starts with the permissive policy and no audit sink.
pub struct SandboxStepExecutor {
    tools: HashMap<String, WasmTool>,
    steps: HashMap<String, ToolStep>,
    policy: Policy,
    audit: Option<Box<dyn AuditSink>>,
    tool_calls: usize,
}

impl SandboxStepExecutor {
    /// Create an empty executor with the permissive policy.
    pub fn new() -> Self {
        Self {
            tools: HashMap::new(),
            steps: HashMap::new(),
            policy: Policy::permissive(),
            audit: None,
            tool_calls: 0,
        }
    }

    /// Register a compiled wasm tool under a name.
    pub fn register_tool(&mut self, name: impl Into<String>, tool: WasmTool) {
        self.tools.insert(name.into(), tool);
    }

    /// Register the tool call for a run step, keyed by the step name.
    pub fn register_step(&mut self, step_name: impl Into<String>, call: ToolStep) {
        self.steps.insert(step_name.into(), call);
    }

    /// Set the policy gate rule set.
    pub fn set_policy(&mut self, policy: Policy) {
        self.policy = policy;
    }

    /// Set the policy gate rule set and return the executor.
    pub fn with_policy(mut self, policy: Policy) -> Self {
        self.policy = policy;
        self
    }

    /// Set the insert-only audit sink.
    pub fn set_audit_sink(&mut self, sink: Box<dyn AuditSink>) {
        self.audit = Some(sink);
    }

    /// Number of tool calls that reached the sandbox.
    pub fn tool_call_count(&self) -> usize {
        self.tool_calls
    }

    fn record(&mut self, event: AuditEvent) -> Result<(), String> {
        if let Some(sink) = self.audit.as_mut() {
            sink.append(&event)
                .map_err(|err| format!("audit log error: {err}"))?;
        }
        Ok(())
    }
}

impl Default for SandboxStepExecutor {
    fn default() -> Self {
        Self::new()
    }
}

fn decision_text(decision: Decision) -> &'static str {
    match decision {
        Decision::Allow => "allow",
        Decision::Deny => "deny",
        Decision::Ask => "ask",
    }
}

impl StepExecutor for SandboxStepExecutor {
    fn execute(&mut self, run: &Run, step: &Step) -> Result<StepOutput, String> {
        let Some(call) = self.steps.get(&step.name).cloned() else {
            return Ok(StepOutput {
                state: format!("step {} finished", step.name),
                side_effect: None,
            });
        };
        let input_text = call
            .args
            .iter()
            .map(|arg| arg.to_string())
            .collect::<Vec<_>>()
            .join(" ");

        let policy_span = tracing::info_span!(
            "policy_check",
            tool = %call.tool,
            decision = tracing::field::Empty,
            duration_ms = tracing::field::Empty
        );
        let policy_started = Instant::now();
        let verdict = {
            let _enter = policy_span.enter();
            let verdict = self.policy.evaluate(&call.tool, &input_text);
            policy_span.record("decision", decision_text(verdict.decision));
            policy_span.record(
                "duration_ms",
                policy_started.elapsed().as_secs_f64() * 1000.0,
            );
            verdict
        };
        self.record(AuditEvent::policy_verdict(
            run.id.clone(),
            step.index,
            &call.tool,
            &input_text,
            verdict.decision,
            &verdict.reason,
        ))?;
        match verdict.decision {
            Decision::Allow => {}
            Decision::Deny => {
                return Err(format!("denied by policy: {}", verdict.reason));
            }
            Decision::Ask => {
                return Ok(StepOutput {
                    state: format!("needs operator approval: {}", verdict.reason),
                    side_effect: None,
                });
            }
        }

        let tool = self
            .tools
            .get(&call.tool)
            .cloned()
            .ok_or_else(|| format!("unknown tool `{}`", call.tool))?;
        let limits = call.limits.unwrap_or_else(|| tool.default_limits());
        self.tool_calls += 1;
        let tool_span = tracing::info_span!(
            "tool_execute",
            tool = %call.tool,
            export = %call.export,
            fuel_used = tracing::field::Empty,
            duration_ms = tracing::field::Empty
        );
        let _tool_enter = tool_span.enter();
        let started = Instant::now();
        let report = tool.call_i32_with_limits_report(&call.export, &call.args, limits);
        let duration_ms = started.elapsed().as_secs_f64() * 1000.0;
        tool_span.record("fuel_used", report.fuel_used);
        tool_span.record("duration_ms", duration_ms);

        match report.value {
            Ok(result) => {
                let output_text = result.to_string();
                let output_hash = sha256_hex(output_text.as_bytes());
                let check = check_injection(&output_text);
                let state = if check.flagged {
                    format!(
                        "tool={} export={} result={} injection={}",
                        call.tool,
                        call.export,
                        result,
                        check.pattern.unwrap_or("flagged")
                    )
                } else {
                    format!(
                        "tool={} export={} result={}",
                        call.tool, call.export, result
                    )
                };
                self.record(AuditEvent::tool_call(
                    run.id.clone(),
                    step.index,
                    &call.tool,
                    &input_text,
                    Some(&output_text),
                    Some(&output_hash),
                    report.fuel_used,
                    duration_ms,
                    None,
                ))?;
                Ok(StepOutput {
                    state,
                    side_effect: None,
                })
            }
            Err(err) => {
                let message = format!("sandbox error: {err}");
                self.record(AuditEvent::tool_call(
                    run.id.clone(),
                    step.index,
                    &call.tool,
                    &input_text,
                    None,
                    None,
                    report.fuel_used,
                    duration_ms,
                    Some(&message),
                ))?;
                Err(message)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::{
        execute_run, Checkpoint, RunId, RunStatus, RunStore, StateError, StepStatus, StoreError,
    };
    use std::time::{Duration, SystemTime};

    type Key = RunId;

    #[derive(Default)]
    struct MemoryStore {
        runs: HashMap<String, Run>,
        checkpoints: Vec<Checkpoint>,
    }

    impl RunStore for MemoryStore {
        fn create_run(&mut self, run: &Run) -> Result<(), StoreError> {
            self.runs.insert(run.id.to_string(), run.clone());
            Ok(())
        }

        fn load_run(&mut self, run_id: &Key) -> Result<Option<Run>, StoreError> {
            Ok(self.runs.get(run_id.as_str()).cloned())
        }

        fn set_run_status(
            &mut self,
            run_id: &Key,
            next: RunStatus,
            now: SystemTime,
        ) -> Result<Run, StoreError> {
            let run = self
                .runs
                .get_mut(run_id.as_str())
                .ok_or_else(|| StoreError::NotFound(run_id.to_string()))?;
            run.transition(next, now)?;
            Ok(run.clone())
        }

        fn start_step(
            &mut self,
            run_id: &Key,
            step_index: u32,
            now: SystemTime,
        ) -> Result<Run, StoreError> {
            let run = self
                .runs
                .get_mut(run_id.as_str())
                .ok_or_else(|| StoreError::NotFound(run_id.to_string()))?;
            if run.status == RunStatus::WaitingForTool {
                run.transition(RunStatus::Running, now)?;
            }
            if run.status != RunStatus::Running {
                return Err(StateError::RunNotRunning(run.status).into());
            }
            run.start_step(step_index, now)?;
            Ok(run.clone())
        }

        fn complete_step(
            &mut self,
            run_id: &Key,
            step_index: u32,
            state: &str,
            _side_effect: Option<&str>,
            now: SystemTime,
        ) -> Result<Checkpoint, StoreError> {
            let run = self
                .runs
                .get_mut(run_id.as_str())
                .ok_or_else(|| StoreError::NotFound(run_id.to_string()))?;
            run.finish_step(step_index, now)?;
            let checkpoint = Checkpoint {
                run_id: run_id.clone(),
                step_index,
                state: state.to_string(),
                created_at: now,
            };
            self.checkpoints.push(checkpoint.clone());
            Ok(checkpoint)
        }

        fn fail_step(
            &mut self,
            run_id: &Key,
            step_index: u32,
            _state: &str,
            now: SystemTime,
        ) -> Result<Run, StoreError> {
            let run = self
                .runs
                .get_mut(run_id.as_str())
                .ok_or_else(|| StoreError::NotFound(run_id.to_string()))?;
            run.fail_step(step_index, now)?;
            Ok(run.clone())
        }

        fn checkpoints(&mut self, run_id: &Key) -> Result<Vec<Checkpoint>, StoreError> {
            Ok(self
                .checkpoints
                .iter()
                .filter(|checkpoint| checkpoint.run_id == *run_id)
                .cloned()
                .collect())
        }
    }

    const ADD_WAT: &str = r#"
(module
  (func (export "add") (param i32 i32) (result i32)
    local.get 0
    local.get 1
    i32.add))
"#;

    const SPIN_WAT: &str = r#"
(module
  (func (export "spin") (result i32)
    (loop $forever
      br $forever)
    i32.const 0))
"#;

    fn test_run(steps: &[&str]) -> Run {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        Run::new(RunId::new("run-1").unwrap(), steps, now).unwrap()
    }

    fn add_executor(args: Vec<i32>) -> SandboxStepExecutor {
        let sandbox = crate::ToolSandbox::new().unwrap();
        let add = sandbox.load_wat(ADD_WAT, SandboxLimits::default()).unwrap();
        let mut executor = SandboxStepExecutor::new();
        executor.register_tool("add", add);
        executor.register_step(
            "tool_add",
            ToolStep {
                tool: "add".to_string(),
                export: "add".to_string(),
                args,
                limits: None,
            },
        );
        executor
    }

    #[test]
    fn tool_step_returns_value_and_run_finishes() {
        let mut executor = add_executor(vec![2, 3]);
        let mut store = MemoryStore::default();
        let run = test_run(&["plan", "tool_add"]);
        store.create_run(&run).unwrap();

        let finished = execute_run(&mut store, &run.id, &mut executor).unwrap();

        assert_eq!(finished.status, RunStatus::Done);
        let checkpoints = store.checkpoints(&run.id).unwrap();
        assert_eq!(checkpoints.len(), 2);
        assert!(checkpoints[1].state.contains("result=5"));
    }

    #[test]
    fn failed_tool_step_fails_run_with_sandbox_error() {
        let sandbox = crate::ToolSandbox::new().unwrap();
        let spin = sandbox
            .load_wat(
                SPIN_WAT,
                SandboxLimits {
                    fuel: 10_000,
                    ..SandboxLimits::default()
                },
            )
            .unwrap();
        let mut executor = SandboxStepExecutor::new();
        executor.register_tool("spin", spin);
        executor.register_step(
            "tool_spin",
            ToolStep {
                tool: "spin".to_string(),
                export: "spin".to_string(),
                args: vec![],
                limits: None,
            },
        );

        let mut store = MemoryStore::default();
        let run = test_run(&["plan", "tool_spin"]);
        store.create_run(&run).unwrap();

        let err = execute_run(&mut store, &run.id, &mut executor).unwrap_err();

        match err {
            StoreError::Execution(message) => {
                assert!(
                    message.contains("fuel exhausted"),
                    "unexpected message: {message}"
                );
            }
            other => panic!("expected execution error, got {other:?}"),
        }
        let failed = store.load_run(&run.id).unwrap().unwrap();
        assert_eq!(failed.status, RunStatus::Failed);
        assert_eq!(failed.steps[0].status, StepStatus::Done);
        assert_eq!(failed.steps[1].status, StepStatus::Failed);
        assert_eq!(store.checkpoints(&run.id).unwrap().len(), 1);
    }

    #[test]
    fn policy_allow_runs_the_tool() {
        let policy = Policy::parse("allow add\n").unwrap();
        let mut executor = add_executor(vec![2, 3]).with_policy(policy);
        let mut store = MemoryStore::default();
        let run = test_run(&["plan", "tool_add"]);
        store.create_run(&run).unwrap();

        let finished = execute_run(&mut store, &run.id, &mut executor).unwrap();

        assert_eq!(finished.status, RunStatus::Done);
        assert_eq!(executor.tool_call_count(), 1);
        let checkpoints = store.checkpoints(&run.id).unwrap();
        assert!(checkpoints[1].state.contains("result=5"));
    }

    #[test]
    fn policy_deny_stops_the_tool_and_never_calls_the_sandbox() {
        let policy = Policy::parse("deny add\n").unwrap();
        let mut executor = add_executor(vec![2, 3]).with_policy(policy);
        let mut store = MemoryStore::default();
        let run = test_run(&["plan", "tool_add"]);
        store.create_run(&run).unwrap();

        let err = execute_run(&mut store, &run.id, &mut executor).unwrap_err();

        match err {
            StoreError::Execution(message) => {
                assert!(
                    message.contains("denied by policy"),
                    "unexpected message: {message}"
                );
            }
            other => panic!("expected execution error, got {other:?}"),
        }
        assert_eq!(
            executor.tool_call_count(),
            0,
            "the denied call must never reach the sandbox"
        );
        let failed = store.load_run(&run.id).unwrap().unwrap();
        assert_eq!(failed.status, RunStatus::Failed);
        assert_eq!(failed.steps[1].status, StepStatus::Failed);
        assert_eq!(store.checkpoints(&run.id).unwrap().len(), 1);
    }

    #[test]
    fn policy_ask_does_not_run_the_tool() {
        let policy = Policy::parse("ask add\n").unwrap();
        let mut executor = add_executor(vec![2, 3]).with_policy(policy);
        let mut store = MemoryStore::default();
        let run = test_run(&["plan", "tool_add"]);
        store.create_run(&run).unwrap();

        let finished = execute_run(&mut store, &run.id, &mut executor).unwrap();

        assert_eq!(finished.status, RunStatus::Done);
        assert_eq!(
            executor.tool_call_count(),
            0,
            "an ask verdict must not run the tool"
        );
        let checkpoints = store.checkpoints(&run.id).unwrap();
        assert!(checkpoints[1].state.contains("needs operator approval"));
        assert!(!checkpoints[1].state.contains("result=5"));
    }

    #[test]
    fn policy_input_condition_denies_matching_argument() {
        let policy = Policy::parse("allow add\ndeny add when input contains 13\n").unwrap();
        let mut executor = add_executor(vec![13, 2]).with_policy(policy);
        let mut store = MemoryStore::default();
        let run = test_run(&["tool_add"]);
        store.create_run(&run).unwrap();

        let err = execute_run(&mut store, &run.id, &mut executor).unwrap_err();

        match err {
            StoreError::Execution(message) => {
                assert!(message.contains("denied by policy"));
                assert!(message.contains("input contains 13"));
            }
            other => panic!("expected execution error, got {other:?}"),
        }
        assert_eq!(executor.tool_call_count(), 0);
    }

    fn test_exporter() -> &'static opentelemetry_sdk::trace::InMemorySpanExporter {
        use opentelemetry::trace::TracerProvider as _;
        use opentelemetry_sdk::trace::{
            InMemorySpanExporter, InMemorySpanExporterBuilder, SdkTracerProvider,
            SimpleSpanProcessor,
        };
        use std::sync::OnceLock;
        use tracing_subscriber::prelude::*;

        static STATE: OnceLock<(InMemorySpanExporter, SdkTracerProvider)> = OnceLock::new();
        let (exporter, _provider) = STATE.get_or_init(|| {
            let exporter = InMemorySpanExporterBuilder::new().build();
            let provider = SdkTracerProvider::builder()
                .with_span_processor(SimpleSpanProcessor::new(exporter.clone()))
                .build();
            let tracer = provider.tracer("aegis-sandbox-test");
            let subscriber = tracing_subscriber::registry()
                .with(tracing_opentelemetry::layer().with_tracer(tracer));
            let _ = tracing::subscriber::set_global_default(subscriber);
            (exporter, provider)
        });
        exporter
    }

    #[test]
    fn tool_execution_creates_policy_and_tool_spans() {
        let exporter = test_exporter();
        let mut executor = add_executor(vec![2, 3]);
        let mut store = MemoryStore::default();
        let run = test_run(&["tool_add"]);
        store.create_run(&run).unwrap();
        execute_run(&mut store, &run.id, &mut executor).unwrap();

        let spans = exporter.get_finished_spans().unwrap();
        let names: Vec<String> = spans.iter().map(|span| span.name.to_string()).collect();
        let policy = spans
            .iter()
            .find(|span| {
                span.name == "policy_check" && attr(span, "decision").as_deref() == Some("allow")
            })
            .unwrap_or_else(|| panic!("policy_check span, got {names:?}"));
        assert_eq!(attr(policy, "decision").as_deref(), Some("allow"));
        let tool = spans
            .iter()
            .find(|span| span.name == "tool_execute")
            .unwrap_or_else(|| panic!("tool_execute span, got {names:?}"));
        assert_eq!(attr(tool, "tool").as_deref(), Some("add"));
        assert!(tool
            .attributes
            .iter()
            .any(|kv| kv.key.as_str() == "fuel_used"));
    }

    fn attr(span: &opentelemetry_sdk::trace::SpanData, key: &str) -> Option<String> {
        span.attributes
            .iter()
            .find(|kv| kv.key.as_str() == key)
            .map(|kv| match &kv.value {
                opentelemetry::Value::String(value) => value.to_string(),
                value => value.to_string(),
            })
    }
}
