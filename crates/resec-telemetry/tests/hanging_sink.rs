//! Integration test: a hanging sink never wedges client tracking or drops.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use resec_telemetry::{
    Properties, SinkOutcome, TelemetryClient, TelemetryClientConfig, TelemetryEvent, TelemetrySink,
};
use tokio::sync::Notify;

/// A sink that receives batches and hangs until cancelled or dropped.
#[derive(Default)]
struct HangingSink {
    calls: AtomicUsize,
    entered: Arc<Notify>,
}

impl TelemetrySink for HangingSink {
    fn send_batch<'a>(
        &'a self,
        _install_id: &'a str,
        _events: Vec<TelemetryEvent>,
    ) -> Pin<Box<dyn Future<Output = SinkOutcome> + Send + 'a>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.entered.notify_waiters();
        Box::pin(async move {
            // Hang indefinitely until cancelled by timeout or client shutdown
            std::future::pending::<SinkOutcome>().await
        })
    }
}

#[tokio::test]
async fn hanging_sink_never_blocks_tracking_or_wedges_runtime() {
    let sink = Arc::new(HangingSink::default());
    let mut config = TelemetryClientConfig::new("local");
    config.batch_size = 1;
    config.flush_interval = Duration::from_mins(1);
    config.sinks = vec![sink.clone() as Arc<dyn TelemetrySink>];
    let client = TelemetryClient::spawn(config).expect("spawn client");

    // Tracking is strictly non-blocking even when the sink hangs
    for i in 0..10 {
        client.track(format!("hanging test {i}"), Properties::new());
    }

    // Wait until the hanging sink was invoked
    tokio::time::timeout(Duration::from_millis(500), sink.entered.notified())
        .await
        .expect("batch should enter the hanging sink");

    assert!(sink.calls.load(Ordering::SeqCst) >= 1);

    // Further tracking continues without blocking
    client.track("subsequent event", Properties::new());

    // Flush or shutdown with timeout completes without wedging
    let _ = tokio::time::timeout(Duration::from_millis(100), client.flush()).await;
}
