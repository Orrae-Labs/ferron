use std::path::PathBuf;
use std::time::Duration;

use async_trait::async_trait;
use notify::RecursiveMode;
use notify_debouncer_full::{DebounceEventResult, new_debouncer_opt};
use tokio::sync::mpsc;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct DisabledConfigurationWatcher;

#[async_trait]
impl ferron_core::config::adapter::ConfigurationWatcher for DisabledConfigurationWatcher {
    async fn watch(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        std::future::pending().await
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct FerronConfConfigurationWatcher {
    _debouncer: notify_debouncer_full::Debouncer<
        notify::RecommendedWatcher,
        notify_debouncer_full::NoCache,
    >,
    change_rx: mpsc::Receiver<Result<(), Box<dyn std::error::Error + Send + Sync>>>,
}

impl FerronConfConfigurationWatcher {
    pub(super) fn new(files: &[PathBuf]) -> Result<Self, Box<dyn std::error::Error>> {
        let (tx, rx) = mpsc::channel(32);

        // Default notify::Config would exclude access events.
        let debouncer_config = notify_debouncer_full::Config::default()
            .with_timeout(Duration::from_millis(100))
            .with_notify_config(notify::Config::default());
        let mut debouncer = new_debouncer_opt(
            debouncer_config,
            move |result: DebounceEventResult| {
                let new_result: Result<(), Box<dyn std::error::Error + Send + Sync>> =
                    result.map(|_| ()).map_err(|e| {
                        e.into_iter()
                            .next()
                            .map_or_else(|| "Unknown watcher error".into(), |e| Box::new(e).into())
                    });
                // Sending fails only when the watcher (and its receiver) was dropped,
                // in which case nobody is waiting for the change notification.
                let _receiver_gone = tx.blocking_send(new_result);
            },
            notify_debouncer_full::NoCache,
        )?;

        for file in files {
            debouncer.watch(file, RecursiveMode::NonRecursive)?;
        }

        Ok(Self {
            _debouncer: debouncer,
            change_rx: rx,
        })
    }
}

#[async_trait]
impl ferron_core::config::adapter::ConfigurationWatcher for FerronConfConfigurationWatcher {
    async fn watch(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        match self.change_rx.recv().await {
            Some(Ok(())) => Ok(()),
            Some(Err(e)) => Err(e),
            None => Err("Watcher channel closed".into()),
        }
    }
}
