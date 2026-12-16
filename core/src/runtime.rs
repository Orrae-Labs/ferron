//! Multi-threaded async runtime supporting both `io_uring` and traditional async I/O.
//!
//! The runtime uses a dual-model design:
//!
//! - **Primary tasks** run on dedicated per-CPU threads via
//!   [zincio](https://crates.io/crates/zincio) with optional `io_uring`
//!   on Linux. These are used for high-throughput I/O work (listeners,
//!   connection loops).
//! - **Secondary tasks** run on a standard tokio multi-threaded executor.
//!   These are used for background work that does not need dedicated CPU
//!   threads (metrics aggregation, certificate renewal, etc.).
//!
//! # Usage
//!
//! ```ignore
//! use ferron_core::runtime::Runtime;
//!
//! let mut runtime = Runtime::new(&Default::default())?;
//!
//! // Spawn a primary task (runs once per CPU thread)
//! runtime.spawn_primary_task(move || {
//!     Box::pin(async move {
//!         // ... high-throughput I/O ...
//!     })
//! });
//!
//! // Spawn a secondary task (runs on tokio)
//! runtime.spawn_secondary_task(async {
//!     // ... background work ...
//! });
//! ```

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, LazyLock};

use zincio::blocking::DefaultBlockingThreadPool;

use crate::admin::IoUringState;
use crate::log_warn;

static IO_URING_FAILED_WARNING_LOGGED: std::sync::Once = std::sync::Once::new();
static CPU_AFFINITY_WARNING_LOGGED: std::sync::Once = std::sync::Once::new();

/// A task factory sent to one or more primary threads; each receiving thread
/// calls it once.
type PrimaryTaskFactory =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = ()>>> + Send + Sync + 'static>;

/// Manages async task execution across primary and secondary runtimes.
///
/// The primary runtime spawns one thread per CPU core (pinned via
/// `core_affinity`). Each thread runs a zincio executor with optional
/// `io_uring` on Linux. The secondary runtime is a standard tokio
/// multi-threaded executor.
///
/// Modules receive a `&mut Runtime` in
/// [`Module::start`](crate::Module::start) and use it to spawn tasks.
pub struct Runtime {
    primary_task_channels: Vec<tokio::sync::mpsc::UnboundedSender<PrimaryTaskFactory>>,
    secondary_runtime: tokio::runtime::Runtime,
}

/// Cores to pin primary threads to, after applying the `cpu_affinity`
/// filter. `None` means "do not pin".
fn resolve_core_ids(cpu_affinity: Option<&[usize]>) -> Option<Vec<core_affinity::CoreId>> {
    let mut core_ids = core_affinity::get_core_ids();
    let Some(cpu_affinity) = cpu_affinity else {
        return core_ids;
    };
    let Some(available) = core_ids.as_mut() else {
        CPU_AFFINITY_WARNING_LOGGED.call_once(|| {
            log_warn!(
                "Cannot determine CPU cores for primary threads; \
                falling back to all available cores"
            );
        });
        return None;
    };
    available.retain(|core_id| cpu_affinity.contains(&core_id.id));
    if available.is_empty() {
        CPU_AFFINITY_WARNING_LOGGED.call_once(|| {
            log_warn!(
                "No CPU cores available for primary threads after applying \
                 cpu_affinity filter; falling back to all available cores"
            );
        });
        core_ids = core_affinity::get_core_ids();
    } else if available.len() < cpu_affinity.len() {
        CPU_AFFINITY_WARNING_LOGGED.call_once(|| {
            log_warn!(
                "Some CPU cores specified in cpu_affinity are not available; \
                 falling back to available cores"
            );
        });
    }
    core_ids
}

/// Whether a primary thread tries `io_uring`, decided before its runtime is
/// built.
#[derive(Clone, Copy)]
enum IoUringPlan {
    DisabledByConfig,
    Unsupported,
    Attempt,
}

impl IoUringPlan {
    fn new(io_uring_enabled: bool) -> Self {
        if !io_uring_enabled {
            Self::DisabledByConfig
        } else if zincio::util::supports_io_uring() {
            Self::Attempt
        } else {
            Self::Unsupported
        }
    }

    /// The state once the runtime is running. Call it on the primary
    /// thread, inside its runtime, because the driver is read from there.
    fn outcome(self) -> IoUringState {
        match self {
            Self::DisabledByConfig => IoUringState::DisabledByConfig,
            Self::Unsupported => IoUringState::Unsupported,
            Self::Attempt if zincio::util::supports_completion() => IoUringState::Enabled,
            Self::Attempt => {
                IO_URING_FAILED_WARNING_LOGGED.call_once(|| {
                    log_warn!(
                        "io_uring is enabled in configuration and \
                         supported on this system, but failed to \
                         initialize io_uring; falling back to epoll"
                    );
                });
                IoUringState::InitFailed
            }
        }
    }
}

/// Builds the zincio runtime for one primary thread.
fn build_primary_runtime(
    #[cfg_attr(
        not(target_os = "linux"),
        expect(unused_variables, reason = "io_uring exists only on Linux")
    )]
    io_uring_plan: IoUringPlan,
) -> Result<zincio::Runtime, std::io::Error> {
    let rt_builder = zincio::RuntimeBuilder::new()
        .enable_timer(true)
        .blocking_pool(Box::new(BlockingThreadPool));

    #[cfg(target_os = "linux")]
    let rt_builder = match io_uring_plan {
        IoUringPlan::Attempt => {
            let mut runtime_metrics = crate::admin::ADMIN_METRICS.runtime_metrics.write();
            runtime_metrics.io_uring = runtime_metrics.io_uring.attempt_started();
            drop(runtime_metrics);
            rt_builder
        }
        IoUringPlan::DisabledByConfig | IoUringPlan::Unsupported => {
            rt_builder.driver(zincio::DriverKind::Mio)
        }
    };
    rt_builder.build()
}

/// Starts one primary thread and returns the channel that feeds it tasks.
///
/// Waits until the thread has built its runtime, so a build failure is
/// returned here instead of leaving a thread that never runs tasks.
fn spawn_primary_thread(
    core_id: Option<core_affinity::CoreId>,
    io_uring_enabled: bool,
) -> Result<tokio::sync::mpsc::UnboundedSender<PrimaryTaskFactory>, std::io::Error> {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<PrimaryTaskFactory>();
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), std::io::Error>>(1);
    std::thread::Builder::new()
        .name("Primary runtime".to_string())
        .spawn(move || {
            if let Some(core_id) = core_id {
                core_affinity::set_for_current(core_id);
            }
            let io_uring_plan = IoUringPlan::new(io_uring_enabled);
            let rt = match build_primary_runtime(io_uring_plan) {
                Ok(rt) => rt,
                Err(error) => {
                    let _caller_already_gone = ready_tx.send(Err(error));
                    return;
                }
            };
            let _caller_already_gone = ready_tx.send(Ok(()));
            rt.block_on(async move {
                let io_uring = io_uring_plan.outcome();
                crate::admin::ADMIN_METRICS.runtime_metrics.write().io_uring = io_uring;
                while let Some(task_factory) = rx.recv().await {
                    zincio::spawn_detached((task_factory.as_ref())());
                }
            });
        })?;
    ready_rx.recv().map_err(|_| {
        std::io::Error::other("primary runtime thread exited before reporting readiness")
    })??;
    Ok(tx)
}

impl Runtime {
    /// Create a new runtime with primary threads equal to available parallelism.
    ///
    /// # Arguments
    ///
    /// * `settings` -- Runtime configuration (e.g. whether to enable `io_uring`).
    ///
    /// # Errors
    ///
    /// Returns `std::io::Error` if a primary thread cannot be spawned or cannot
    /// build its runtime, or if the secondary tokio runtime fails to build.
    pub fn new(settings: &RuntimeSettings) -> Result<Self, std::io::Error> {
        // Spawn multiple threads (with pinning to each CPU core) to run primary tasks
        let core_ids = resolve_core_ids(settings.cpu_affinity.as_deref());
        let available_parallelism = core_ids.as_ref().map_or_else(
            || std::thread::available_parallelism().map_or(1, std::num::NonZero::get),
            Vec::len,
        );

        crate::admin::ADMIN_METRICS
            .runtime_metrics
            .write()
            .primary_threads = available_parallelism;

        let primary_task_channels = (0..available_parallelism)
            .map(|i| {
                let core_id = core_ids
                    .as_ref()
                    .and_then(|ids| ids.get(i % ids.len()).copied());
                spawn_primary_thread(core_id, settings.io_uring_enabled)
            })
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self {
            primary_task_channels,
            secondary_runtime: tokio::runtime::Builder::new_multi_thread()
                .thread_name("Secondary runtime".to_string())
                .worker_threads((available_parallelism / 2).max(1))
                .enable_all()
                .build()?,
        })
    }

    /// Spawn a task factory to all primary threads.
    ///
    /// The factory is called once per primary thread (one per CPU core),
    /// allowing thread-local initialization. The returned future runs on the
    /// zincio executor with optional `io_uring`.
    ///
    /// Use this for high-throughput I/O work such as TCP accept loops.
    ///
    /// # Arguments
    ///
    /// * `task_factory` -- A closure that returns a pinned future. Called
    ///   once per primary thread.
    pub fn spawn_primary_task<F>(&mut self, task_factory: F)
    where
        F: Fn() -> Pin<Box<dyn Future<Output = ()>>> + Send + Sync + 'static,
    {
        let task_factory: PrimaryTaskFactory = Arc::new(task_factory);
        for channel in &self.primary_task_channels {
            // A send fails only if that primary thread has exited.
            let _thread_exited = channel.send(task_factory.clone());
        }
    }

    /// Number of primary (per-CPU) threads backing this runtime.
    #[inline]
    pub fn primary_thread_count(&self) -> usize {
        self.primary_task_channels.len()
    }

    /// The primary threads in index order, for pinning a distinct task (such
    /// as one of several QUIC endpoints) to each of them.
    pub fn primary_threads(&self) -> impl ExactSizeIterator<Item = PrimaryThread<'_>> {
        self.primary_task_channels
            .iter()
            .enumerate()
            .map(|(index, channel)| PrimaryThread { index, channel })
    }

    /// Spawn a task on the secondary (tokio) runtime.
    ///
    /// Use this for background work that does not need dedicated CPU threads:
    /// metrics collection, certificate renewal, log processing, etc.
    pub fn spawn_secondary_task<F>(&self, task: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.secondary_runtime.spawn(task);
    }

    /// Block the current thread and execute a future to completion.
    ///
    /// Delegates to the secondary (tokio) runtime. Useful for synchronous
    /// initialization code that needs to await a future.
    pub fn block_on<F>(&self, task: F) -> F::Output
    where
        F: Future + 'static,
    {
        self.secondary_runtime.block_on(task)
    }
}

/// One primary thread of a [`Runtime`], from [`Runtime::primary_threads`].
///
/// It can only be obtained for a thread that exists, so a task spawned
/// through it always has a thread to run on.
#[derive(Clone, Copy)]
pub struct PrimaryThread<'a> {
    index: usize,
    channel: &'a tokio::sync::mpsc::UnboundedSender<PrimaryTaskFactory>,
}

impl PrimaryThread<'_> {
    /// Position of this thread among the primary threads, from zero.
    #[inline]
    #[must_use]
    pub const fn index(&self) -> usize {
        self.index
    }

    /// Spawn a task factory on this primary thread only.
    ///
    /// Unlike [`Runtime::spawn_primary_task`], the factory runs exactly once,
    /// on this thread.
    pub fn spawn<F>(&self, task_factory: F)
    where
        F: Fn() -> Pin<Box<dyn Future<Output = ()>>> + Send + Sync + 'static,
    {
        // A send fails only if that primary thread has exited.
        let _thread_exited = self.channel.send(Arc::new(task_factory));
    }
}

/// Settings for the Ferron runtime.
#[derive(Default)]
#[non_exhaustive]
pub struct RuntimeSettings {
    /// Whether to enable `io_uring` on primary threads (if the kernel
    /// supports it). If initialization fails, Ferron falls back to `epoll`
    /// and logs a warning. Default: disabled.
    pub io_uring_enabled: bool,
    /// Optional CPU core identifiers to pin primary threads to.
    /// If not set, Ferron uses all available cores. Default: not set.
    pub cpu_affinity: Option<Vec<usize>>,
}

// FIXME: Runtime owns every primary zincio runtime, so it should own this
// pool and hand each primary thread an Arc of it. As a static the pool is a
// second owner and is never dropped, even after the Runtime is.
static GLOBAL_BLOCKING_POOL: LazyLock<DefaultBlockingThreadPool> =
    LazyLock::new(|| DefaultBlockingThreadPool::with_max_threads(1536));

/// Forwards each primary runtime's blocking tasks to the one shared pool.
struct BlockingThreadPool;

impl zincio::blocking::BlockingThreadPool for BlockingThreadPool {
    #[inline]
    fn spawn(&self, task: Box<dyn FnOnce() + Send + 'static>) {
        GLOBAL_BLOCKING_POOL.spawn(task);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_task_spawned_on_each_primary_thread_runs_once_per_thread() {
        // Requirement: primary_threads yields every primary thread once, in
        // index order, and a task spawned on one runs exactly once.
        let runtime = Runtime::new(&RuntimeSettings::default()).unwrap();
        let (ran_tx, ran_rx) = std::sync::mpsc::channel();
        for primary_thread in runtime.primary_threads() {
            let index = primary_thread.index();
            let ran_tx = ran_tx.clone();
            primary_thread.spawn(move || {
                let ran_tx = ran_tx.clone();
                Box::pin(async move {
                    ran_tx.send(index).unwrap();
                })
            });
        }
        drop(ran_tx);
        let mut ran: Vec<usize> = ran_rx.iter().collect();
        ran.sort_unstable();
        assert_eq!(ran, (0..runtime.primary_thread_count()).collect::<Vec<_>>());
    }
}
