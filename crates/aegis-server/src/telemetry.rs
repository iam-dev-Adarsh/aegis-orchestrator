//! OpenTelemetry setup for the aegis HTTP server.
//!
//! When `OTEL_EXPORTER_OTLP_ENDPOINT` is set, spans go to that OTLP endpoint
//! over HTTP. When it is unset, nothing is exported and spans are only logged
//! locally through the `tracing` formatter.

use opentelemetry::trace::TracerProvider as _;
use opentelemetry_otlp::SpanExporter;
use opentelemetry_sdk::trace::{BatchSpanProcessor, SdkTracerProvider};
use tracing_subscriber::fmt::format::FmtSpan;
use tracing_subscriber::prelude::*;

/// Keeps the tracer provider alive and flushes spans on shutdown.
pub struct TelemetryGuard {
    provider: SdkTracerProvider,
}

impl Drop for TelemetryGuard {
    fn drop(&mut self) {
        let _ = self.provider.shutdown();
    }
}

/// Install the tracing subscriber and return the guard.
///
/// Export is on only when `OTEL_EXPORTER_OTLP_ENDPOINT` is set and not empty.
/// A bad exporter setup logs a warning and falls back to local logging.
pub fn init_telemetry() -> TelemetryGuard {
    let export_enabled = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT")
        .map(|value| !value.trim().is_empty())
        .unwrap_or(false);

    let mut provider_builder = SdkTracerProvider::builder();
    if export_enabled {
        match SpanExporter::builder().with_http().build() {
            Ok(exporter) => {
                provider_builder = provider_builder
                    .with_span_processor(BatchSpanProcessor::builder(exporter).build());
            }
            Err(err) => {
                eprintln!("OTLP exporter setup failed, spans are logged locally only: {err}");
            }
        }
    }
    let provider = provider_builder.build();

    let tracer = provider.tracer("aegis-server");
    let otel_layer = tracing_opentelemetry::layer().with_tracer(tracer);
    let fmt_layer = tracing_subscriber::fmt::layer()
        .with_span_events(FmtSpan::NEW | FmtSpan::CLOSE)
        .with_target(false);
    let subscriber = tracing_subscriber::registry()
        .with(fmt_layer)
        .with(otel_layer);
    let _ = tracing::subscriber::set_global_default(subscriber);
    opentelemetry::global::set_tracer_provider(provider.clone());

    TelemetryGuard { provider }
}

/// Install one process-wide in-memory exporter for tests and return it.
///
/// A global subscriber is used instead of a scoped one, so spans from
/// parallel test threads always reach the exporter.
#[cfg(test)]
pub fn test_exporter() -> &'static opentelemetry_sdk::trace::InMemorySpanExporter {
    use opentelemetry_sdk::trace::{
        InMemorySpanExporter, InMemorySpanExporterBuilder, SimpleSpanProcessor,
    };
    use std::sync::OnceLock;

    static STATE: OnceLock<(InMemorySpanExporter, SdkTracerProvider)> = OnceLock::new();
    let (exporter, _provider) = STATE.get_or_init(|| {
        let exporter = InMemorySpanExporterBuilder::new().build();
        let provider = SdkTracerProvider::builder()
            .with_span_processor(SimpleSpanProcessor::new(exporter.clone()))
            .build();
        let tracer = provider.tracer("aegis-server-test");
        let subscriber =
            tracing_subscriber::registry().with(tracing_opentelemetry::layer().with_tracer(tracer));
        let _ = tracing::subscriber::set_global_default(subscriber);
        (exporter, provider)
    });
    exporter
}
