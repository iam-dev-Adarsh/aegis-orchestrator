//! OpenAI-compatible HTTP API for aegis-orchestrator.
//!
//! The server accepts OpenAI chat completion requests and proxies them to an
//! OpenAI-compatible upstream such as velox-serve. Before any upstream call
//! the request passes the policy gate, the guardrails and the append-only
//! audit log. Traces cover the request, the policy check, the guardrails, the
//! audit write and the upstream call.

pub mod config;
pub mod server;
pub mod telemetry;

pub use config::Config;
pub use server::{build_router, AppState, MemoryAuditSink};
