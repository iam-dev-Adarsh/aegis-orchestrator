# Roadmap

Six milestones, M0 to M5. Each milestone is testable on its own. Numbers in the README are filled in only after they are measured.

## M0: repository groundwork

- [x] LICENSE, README with problem, scope, quickstart and number placeholders
- [x] CONTRIBUTING.md, ROADMAP.md, docs/architecture.md
- [x] First good-first issues drafted in `docs/good-first-issues.md`
- [x] CI with `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`
- [x] Workspace with `crates/aegis-core` and the `Decision` type with tests
- [ ] `cargo deny` license check in CI

## M1: durable runs

- [x] Run state machine: one run is a sequence of steps
- [x] Store trait in `aegis-core` and Postgres store in `aegis-postgres`
- [x] Postgres checkpoints for each finished step, with plain SQL migrations
- [x] Atomic step commit: step status, checkpoint and side effect in one transaction
- [x] Crash-resume test: kill the worker connection mid-run, resume, count repeated side effects (measured: 0)
- [x] Unit tests for the state machine run without Postgres; Postgres tests skip clearly without a database URL
- [x] CI runs the Postgres tests against a Postgres service container

## M2: tool sandbox

- [x] wasmtime sandbox for tool calls
- [x] Fuel limit and memory cap per call
- [x] Tests for a tool that loops and a tool that allocates too much
- [x] Tests for a valid call, a bad module, an unknown export and a fresh store after a failure
- [x] Run step executor maps a failed tool call to a failed step and a failed run

## M3: policy gate, guardrails and audit log

- [x] Policy gate before every tool call with a small config file
- [x] Tests that fail when the policy check is removed
- [x] Prompt injection pattern check on tool output and PII scrub on logged text
- [x] Append-only audit log for policy verdicts and tool calls

## M4: model backend and traces

- [x] OpenAI-compatible model backend, wired to velox-serve for the demo
- [x] OpenTelemetry traces for a step, a tool call and the policy check

## M5: console and launch

- [ ] Next.js console to list runs, open a run and move through steps like a timeline
- [ ] Live demo
- [ ] Measured numbers in the README
- [ ] Write-up and good-first issues for the next round
