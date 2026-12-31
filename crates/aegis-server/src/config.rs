//! Server configuration read from environment variables.

use std::net::SocketAddr;
use std::path::PathBuf;

/// Configuration for the aegis HTTP server.
#[derive(Debug, Clone)]
pub struct Config {
    /// Address the server listens on. From `AEGIS_BIND_ADDR`, default `127.0.0.1:3000`.
    pub bind_addr: SocketAddr,
    /// Base URL of the OpenAI-compatible upstream. From `AEGIS_UPSTREAM_URL`,
    /// default `http://127.0.0.1:8080`.
    pub upstream_url: String,
    /// Timeout for upstream calls in ms. From `AEGIS_UPSTREAM_TIMEOUT_MS`, default 30000.
    pub upstream_timeout_ms: u64,
    /// Timeout for the upstream health probe in ms. Default 2000.
    pub health_timeout_ms: u64,
    /// Model name reported by `/v1/models`. From `AEGIS_MODEL`, default `velox-serve`.
    pub model: String,
    /// Policy config file. From `AEGIS_POLICY_PATH`. `None` loads `config/policy.conf`
    /// when that file exists, otherwise the permissive policy.
    pub policy_path: Option<PathBuf>,
    /// Postgres URL for the audit log. From `AEGIS_DATABASE_URL`. When unset the
    /// server keeps audit events in memory.
    pub database_url: Option<String>,
}

impl Config {
    /// Read configuration from the environment. Missing values use the defaults.
    pub fn from_env() -> Self {
        let bind_addr = env_or("AEGIS_BIND_ADDR", "127.0.0.1:3000")
            .parse()
            .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 3000)));
        let upstream_timeout_ms = env_or("AEGIS_UPSTREAM_TIMEOUT_MS", "30000")
            .parse()
            .ok()
            .filter(|value| *value > 0)
            .unwrap_or(30_000);
        let policy_path = std::env::var("AEGIS_POLICY_PATH")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .map(PathBuf::from);
        let database_url = std::env::var("AEGIS_DATABASE_URL")
            .ok()
            .filter(|value| !value.trim().is_empty());
        Self {
            bind_addr,
            upstream_url: env_or("AEGIS_UPSTREAM_URL", "http://127.0.0.1:8080"),
            upstream_timeout_ms,
            health_timeout_ms: 2_000,
            model: env_or("AEGIS_MODEL", "velox-serve"),
            policy_path,
            database_url,
        }
    }
}

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| default.to_string())
}
