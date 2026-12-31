//! Entry point for the aegis HTTP server.

use std::path::Path;

use aegis_core::{AuditSink, Policy};
use aegis_server::{build_router, telemetry, AppState, Config, MemoryAuditSink};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _telemetry = telemetry::init_telemetry();
    let config = Config::from_env();
    let policy = load_policy(&config)?;

    let audit: Box<dyn AuditSink + Send> = match &config.database_url {
        Some(url) => {
            let mut store = aegis_postgres::PostgresStore::connect(url)?;
            store.migrate()?;
            Box::new(store)
        }
        None => {
            eprintln!("AEGIS_DATABASE_URL is not set, audit events are kept in memory only");
            Box::new(MemoryAuditSink::default())
        }
    };

    let state = AppState::new(config.clone(), policy, audit)?;
    let listener = tokio::net::TcpListener::bind(config.bind_addr).await?;
    println!(
        "aegis server listening on http://{}, upstream {}",
        config.bind_addr, config.upstream_url
    );
    axum::serve(listener, build_router(state))
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

fn load_policy(config: &Config) -> Result<Policy, Box<dyn std::error::Error>> {
    if let Some(path) = &config.policy_path {
        return Ok(Policy::from_file(path)?);
    }
    let default_path = Path::new("config/policy.conf");
    if default_path.exists() {
        Ok(Policy::from_file(default_path)?)
    } else {
        Ok(Policy::permissive())
    }
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
