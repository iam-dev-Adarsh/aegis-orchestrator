# Architecture

Aegis is the control plane for runs of an AI agent that calls tools. It records what the run did, why each tool call was allowed, and how to stop or undo it.

v0.1 has these parts: a durable run state machine, Postgres checkpoints, a policy gate, a wasmtime tool sandbox, guardrails, an append-only audit log, a model backend and a console. This file describes the design. In code today: the `Decision` type, the M1 run state machine, the run executor, the Postgres store, the M2 wasmtime sandbox and the M3 policy gate, guardrails and append-only audit log.

```
console (Next.js)
      |
      v
orchestrator (Rust)
      |
      +-- run state machine ----+-- Postgres: runs, steps, checkpoints
      |                         +-- audit log: append-only records
      |
      +-- policy gate (allow, deny, ask)
      |
      +-- guardrails (injection check, PII scrub)
      |
      +-- wasmtime sandbox (fuel limit, memory cap)
      |
      +-- model backend (OpenAI-compatible, demo: velox-serve)
```

## Runs

A run is one task given to an agent. A run has an identity, an ordered list of steps, a status and created and updated times. A run status is one of:

- `pending`: the run is created and no step has started.
- `running`: a step is in progress.
- `waiting_for_tool`: a step finished and the run waits for the next step.
- `done`: every step finished.
- `failed`: the run stopped because of an error.

Allowed transitions:

- `pending` to `running` or `failed`
- `running` to `waiting_for_tool`, `done` or `failed`
- `waiting_for_tool` to `running` or `failed`

`done` and `failed` are terminal. Every other transition returns an error.

The run state machine in Rust owns all changes to a run. Nothing else writes run state. The code is in `crates/aegis-core/src/run.rs`.

## Steps

A step is one unit of work inside a run: a model call, a policy check or a tool call. Steps are ordered and numbered from 0. A step has an index, a name, a status and created and updated times. A step status is one of `pending`, `running`, `done` or `failed`.

A tool step has a tool name, an input, a policy verdict and a result. A tool step runs only after the policy gate returns `Allow` or the operator approves an `Ask`.

A step left `running` with no checkpoint means the worker crashed during that step. Resume runs that step again.

## Checkpoints

Each finished step is saved as a checkpoint in Postgres in the same transaction that marks the step done. The schema lives in `migrations/0001_init.sql`:

- `runs`: run id, status, created time, updated time.
- `steps`: run id, step index, name, status, created time, updated time.
- `checkpoints`: run id, step index, state blob, created time. One row per finished step.
- `side_effects`: run id, effect key, applied time. One row per applied external side effect.

The store trait is in `crates/aegis-core/src/store.rs`. The Postgres store is in `crates/aegis-postgres`.

Every state change is one transaction. `complete_step` updates the step to `done`, writes the checkpoint, writes the optional side effect row and moves the run status, all in one transaction. A crash before the commit leaves all of it undone, so the step runs again on resume. See [Crash and resume](resume.md) for the statuses, the crash cases and the test.

## Resume flow

1. Load the run and its steps from Postgres.
2. Find the first step that is not `done`. Done steps are always a prefix. A done step after an unfinished step is an error.
3. If every step is done, return the run.
4. Move the run to `running` if it is `pending` or `waiting_for_tool`.
5. Mark the next step `running`.
6. Execute the step. On success, call `complete_step`. On error, mark the step and run `failed`.
7. Repeat from step 2.

A step with a checkpoint is never executed again, so a side effect applied with its checkpoint happens once. The crash-resume test in `crates/aegis-postgres/tests/crash_resume.rs` starts a 3-step run with a tool side effect, terminates the worker backend pid while the tool step is in flight, resumes from the last checkpoint and checks that the run finishes with one side effect row and 3 checkpoints.

## Policy gate

The policy gate runs before every tool call in `SandboxStepExecutor`. The rule set comes from a small line based config file, `config/policy.conf`. The parser is in `crates/aegis-core/src/policy.rs`.

- Blank lines and lines that start with `#` are ignored.
- `default allow`, `default deny` or `default ask` sets the verdict for calls that match no rule. The default verdict is `allow`, so the shipped config is permissive and allows every tool call.
- `allow <tool>`, `deny <tool>` or `ask <tool>` is a rule for one tool name. The tool name `*` matches every tool.
- `deny <tool> when input contains <text>` adds an input condition. The condition checks the text form of the tool input, which is the tool arguments joined by spaces.

A rule set can hold any mix of allow, deny and ask rules. When several rules match, `Deny` wins over `Ask`, and `Ask` wins over `Allow`. The verdict and the matched rule or default are returned together.

The gate returns one of three verdicts:

- `Allow`: the tool call goes to the sandbox.
- `Deny`: the step fails with a reason that starts with `denied by policy` and the call never reaches the sandbox.
- `Ask`: the step finishes with a state that starts with `needs operator approval` and the tool does not run.

The executor counts sandbox calls, so tests can check that a denied or ask call does not reach the sandbox. The verdict and its reason are written to the audit log before the verdict is applied.

## Sandbox

Each tool runs as a wasm module inside wasmtime, in its own store with a fuel limit and a memory cap per call. The module has no host file system, no environment variables and no sockets. A module that runs out of fuel or memory dies and returns a clear error to the step. The step records fuel used and duration.

The code is in `crates/aegis-sandbox`. The crate depends on `wasmtime` and exposes these items:

- `ToolSandbox`: owns a wasmtime `Engine` with fuel metering turned on. `load_wat` compiles WAT text and `load_wasm` compiles wasm bytes into a `WasmTool`. A bad module returns `SandboxError::BadModule`.
- `WasmTool`: one compiled tool. `call_i32` calls an export that takes i32 parameters and returns one i32. Each call creates a fresh store and a fresh instance, so one call cannot change the state or the limits of the next call. `call_i32_with_limits` sets the limits for one call.
- `SandboxLimits`: `fuel` and `memory_bytes`. The defaults are 1,000,000 fuel units and 16 MiB of linear memory. A call can override both.
- `SandboxError`: `BadModule`, `InstantiationFailed`, `UnknownExport`, `InvalidSignature`, `FuelExhausted`, `MemoryLimitExceeded`, `Trap` and `Engine`. A call that burns its fuel returns `FuelExhausted`. A memory growth past the cap is refused by a wasmtime `ResourceLimiter` and the call returns `MemoryLimitExceeded`. Other traps return `Trap`.
- `SandboxStepExecutor`: implements `aegis_core::StepExecutor`. A step name maps to a `ToolStep` with the tool name, export name, i32 arguments and optional limits. A successful call writes the result into the checkpoint state. A sandbox error fails the step and the run, and `execute_run` returns the sandbox error text. A step with no registered tool call finishes with a plain checkpoint.

The sandbox has tests for a valid call, a fuel-limited loop, a memory-hungry tool, a bad module, an unknown export, a wrong signature, a trap, per-call limit override, a normal call after a failure, and the run executor on success and on failure. The WAT modules live in the test files.

Measured on DEADSKY in WSL with a release build: sandbox start (engine plus compile of a small WAT module) is 0.69 ms, and a call that hits the default fuel limit takes 0.50 ms. Both are means of 20 runs.

## Guardrails

Two checks guard the text. Both are plain string scans in `crates/aegis-core/src/guardrails.rs`, so they add no dependency. Both run in the orchestrator, not in the sandbox.

The prompt injection check runs on tool output text before it can go back to the model. It compares the lowercase text against these named patterns:

- `ignore_previous_instructions`: `ignore previous instructions` or `ignore all previous instructions`.
- `system_prompt`: `system prompt`.
- `role_override`: `you are now`.
- `shell_exfil`: `curl `, `wget ` or `nc -e`.
- `file_exfil`: `/etc/passwd`, `id_rsa` or `.ssh/`.

The check returns a flagged result with the name of the first matched pattern. Clean text returns a result with `flagged` false and no pattern. The step executor runs this check on tool output and adds the pattern name to the checkpoint state when a pattern matches.

The PII scrub runs before text is written to the audit log. `AuditEvent::new` scrubs the payload, so every event type uses the same path. It replaces each match with a stable marker:

- Email addresses become `[EMAIL]`.
- Phone numbers with 10 or 11 digits become `[PHONE]`.
- Card numbers and other digit runs with 13 or more digits become `[CARD]`.

Groups may contain spaces, dots, parentheses or hyphens as separators.

## Audit log

The audit log is append-only. The schema is in `migrations/0002_audit.sql` and the table is `audit_events` with these columns:

- `id`: row id from a sequence.
- `run_id`: run that owns the event.
- `step_index`: step that produced the event.
- `kind`: `policy_verdict` or `tool_call`.
- `payload`: JSONB payload.
- `created_at`: created time.

A policy verdict event holds the tool name, input, verdict and reason. A tool call event holds the tool name, input, output text, SHA-256 output hash in hex, fuel used and duration in ms. Fuel used is the call limit minus the fuel that remains in the wasm store. A failed tool call records the error text and a null output hash. Model call events are not built yet because there is no model backend in M3.

The Postgres store has three audit methods: `append_audit_event` inserts one row, `audit_events` lists the events of a run in id order, and the `AuditSink` trait method `append` wraps the insert for the executor. There is no update or delete method in the API. A trigger on `audit_events` also rejects `UPDATE` and `DELETE`, so the table is append-only at the database level. Text in the payload is scrubbed for PII by `AuditEvent::new` before the insert.

Each audit row is its own insert with the run id and step index, not part of the step transaction. This keeps a policy verdict for a denied or ask call even when the step never commits a checkpoint. It also keeps the verdict durable before the tool runs. The console and the tests read only this log and the checkpoints.

## Model backend

The model backend is any OpenAI-compatible HTTP endpoint. The orchestrator sends chat completion requests and reads the tool calls from the reply. For the demo the endpoint is `velox-serve`, a local model server. Nothing in the orchestrator is specific to velox-serve: the base URL and model name come from config.

## Number measurement points

Each metric in the README table maps to one place:

- Policy check overhead: time around the policy gate call. Measured in M3: 0.000066 ms per call, release build in WSL on DEADSKY, mean of 10,000 calls on a 4-rule config.
- Sandbox start and fuel-limited call time: time around sandbox start and the tool call. Measured in M2: 0.69 ms to start (engine plus small WAT compile) and 0.50 ms for a call that hits the default fuel limit, release build in WSL on DEADSKY.
- Crash resume: kill the process mid-run, resume, count repeated side effects. Measured in M1: 0 repeated side effects, 3 checkpoints for a 3-step run (1 per finished step).
- Deterministic replay: run the same checkpoints twice, compare tool decisions.
- Guardrail latency: time around each guardrail check. Measured in M3: 0.000296 ms per check for the injection check plus the PII scrub on one short text, release build in WSL on DEADSKY, mean of 10,000 checks.
- Audit events per run: 2 per tool call, one policy verdict and one tool call. A run with 2 tool calls writes 4 events.
- End-to-end: one demo task with 3 tools, with and without velox-serve in the loop.
