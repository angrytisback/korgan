//! Binary entrypoint: loads configuration, initialises telemetry and serves
//! the HTTP API with graceful shutdown and background worker execution.

// Before telemetry is initialised, stderr is the only channel for fatal
// start-up errors.
#![allow(clippy::print_stderr)]

use std::error::Error;
use std::io::IsTerminal as _;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use korgan::adapters::inbound::cli::{
    AuditCommands, Cli, Commands, UserCommands, handle_audit_verify, handle_bootstrap,
    handle_user_unlock, read_bootstrap_password,
};
use korgan::adapters::inbound::http::{AppState, build_router};
use korgan::application::use_cases::cancellation::wait_for_shielded_tasks;
use korgan::application::workers::{EventWorker, RetentionGcWorker, join_worker};
use korgan::config::Settings;
use korgan::{
    ServeError, build_metrics_router, security, serve, serve_with_limits, shutdown_signal,
    telemetry,
};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("fatal: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn Error>> {
    // 1. Process memory hardening against core dumps
    let hardening = security::harden_process_memory();

    match dotenvy::dotenv() {
        Ok(_) => {}
        Err(error) if error.not_found() => {}
        Err(error) => return Err(Box::new(error)),
    }

    let cli = Cli::parse();

    let settings = Arc::new(Settings::load()?);
    telemetry::init(&settings.telemetry)?;
    hardening.log();
    for store in settings.insecure_transports() {
        tracing::warn!(
            store,
            "connecting without required TLS because allow_insecure_transport is set"
        );
    }

    let (state, mut worker) =
        korgan::bootstrap::build_state(settings.clone()).map_err(|e| e as Box<dyn Error>)?;

    // Bring the schema up to date before anything touches the database.
    if settings.database.run_migrations {
        tracing::info!("applying database migrations");
        korgan::bootstrap::run_migrations(&state.pg_pool).await?;
    }

    match cli.command {
        Some(Commands::Serve) | None => serve_until_shutdown(&settings, state, worker).await,
        Some(command) => run_cli_command(command, &state, &mut worker).await,
    }
}

/// Runs a one-shot CLI subcommand. Commands that emit events drain the worker before returning,
/// even when the command failed, so no buffered audit/mail event is lost.
async fn run_cli_command(
    command: Commands,
    state: &AppState,
    worker: &mut EventWorker,
) -> Result<(), Box<dyn Error>> {
    match command {
        Commands::Bootstrap { email } => {
            let stdin = std::io::stdin();
            if stdin.is_terminal() {
                eprint!("Superadmin password (visible while typing): ");
            }
            let password = read_bootstrap_password(stdin.lock())?;
            let result = handle_bootstrap(state, &email, &password).await;
            worker.drain().await;
            result?;
        }
        Commands::Audit {
            command: AuditCommands::Verify,
        } => handle_audit_verify(state).await?,
        Commands::User {
            command: UserCommands::Unlock { email },
        } => {
            let result = handle_user_unlock(state, &email).await;
            worker.drain().await;
            result?;
        }
        // `run` dispatches `Serve` to `serve_until_shutdown`.
        Commands::Serve => {}
    }
    Ok(())
}

/// The two background tasks that outlive individual requests, with their stop channels.
struct BackgroundWorkers {
    events_stop: watch::Sender<bool>,
    events: JoinHandle<()>,
    gc_stop: watch::Sender<bool>,
    gc: JoinHandle<()>,
}

impl BackgroundWorkers {
    fn start(settings: &Settings, state: &AppState, worker: EventWorker) -> Self {
        let (events_stop, events_stop_rx) = watch::channel(false);
        let events = tokio::spawn(worker.run(events_stop_rx));

        let (gc_stop, gc_stop_rx) = watch::channel(false);
        let gc_worker = RetentionGcWorker::new(
            state.session_repo.clone(),
            state.user_repo.clone(),
            settings.workers.gc_interval(),
            settings.workers.gc_batch_size,
            settings.workers.unverified_retention(),
        )
        .with_token_store(state.token_store.clone());
        let gc = tokio::spawn(gc_worker.run(gc_stop_rx));

        Self {
            events_stop,
            events,
            gc_stop,
            gc,
        }
    }

    /// Signals both workers to drain and stop, then waits for them. Returns `true` when both
    /// exited cleanly.
    async fn stop(self) -> bool {
        // INVARIANT: a send error only means the worker already exited; its exit
        // status is reported by `join_worker` below.
        let _ = self.events_stop.send(true);
        let _ = self.gc_stop.send(true);
        let events_clean = join_worker("event-worker", self.events).await;
        let gc_clean = join_worker("retention-gc", self.gc).await;
        events_clean && gc_clean
    }
}

/// Binds the listeners, serves until the shutdown signal, then drains tasks and workers in
/// order (ADR 0004): listeners, shielded tasks, background workers.
async fn serve_until_shutdown(
    settings: &Settings,
    state: AppState,
    worker: EventWorker,
) -> Result<(), Box<dyn Error>> {
    let address = settings.socket_addr()?;
    let grace = settings.server.shutdown_grace();
    let environment = settings.server.environment;

    let workers = BackgroundWorkers::start(settings, &state, worker);

    let gauge_state = state.clone();
    let app = build_router(state)?;
    let listener = TcpListener::bind(address).await?;

    // Seed the DB-backed gauges only after the socket is bound: with an
    // unreachable database this call waits for the pool acquire timeout and
    // must not delay readiness/liveness endpoints.
    tokio::spawn(async move { gauge_state.sync_telemetry_gauges().await });

    tracing::info!(
        %address,
        ?environment,
        version = env!("CARGO_PKG_VERSION"),
        "korgan listening"
    );

    // One OS signal stops every listener.
    let (signal_tx, signal_rx) = watch::channel(false);
    tokio::spawn(async move {
        shutdown_signal().await;
        // Receivers only disappear when the servers are already gone.
        let _ = signal_tx.send(true);
    });

    let metrics_handle = spawn_metrics_listener(settings, signal_rx.clone(), grace).await?;

    // Keep the result: workers must be drained even when the server failed,
    // otherwise buffered audit events would be lost on an unclean exit.
    let served = serve_with_limits(
        listener,
        app,
        wait_for_signal(signal_rx),
        grace,
        settings.server.connection_limits(),
    )
    .await;
    join_metrics_listener(metrics_handle).await;
    if let Err(error) = &served {
        tracing::error!(%error, "http server terminated with an error; draining workers");
    }

    // 2. Drain active shielded background tasks before terminating
    drain_shielded_tasks(settings.workers.shutdown_drain()).await;

    // 3. Signal workers to drain remaining jobs and shut down
    let workers_clean = workers.stop().await;

    served?;
    if !workers_clean {
        return Err("a background worker terminated abnormally".into());
    }

    tracing::info!("korgan stopped");
    Ok(())
}

/// Starts the dedicated metrics listener (`server.metrics_addr`), when one is configured.
async fn spawn_metrics_listener(
    settings: &Settings,
    signal: watch::Receiver<bool>,
    grace: Duration,
) -> Result<Option<JoinHandle<Result<(), ServeError>>>, Box<dyn Error>> {
    let Some(metrics_addr) = settings.metrics_socket_addr() else {
        return Ok(None);
    };
    let listener = TcpListener::bind(metrics_addr).await?;
    tracing::info!(address = %metrics_addr, "metrics listener started");
    Ok(Some(tokio::spawn(serve(
        listener,
        build_metrics_router(),
        wait_for_signal(signal),
        grace,
    ))))
}

/// Waits for the metrics listener to finish and logs how it ended.
async fn join_metrics_listener(handle: Option<JoinHandle<Result<(), ServeError>>>) {
    let Some(handle) = handle else { return };
    match handle.await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::error!(%error, "metrics listener terminated with an error"),
        Err(error) => tracing::error!(%error, "metrics listener task failed"),
    }
}

/// Gives in-flight shielded tasks (work that must not be cancelled mid-way) time to finish.
async fn drain_shielded_tasks(timeout: Duration) {
    tracing::info!(
        timeout_secs = timeout.as_secs(),
        "draining active shielded tasks"
    );
    if wait_for_shielded_tasks(timeout).await {
        tracing::info!("all shielded tasks drained successfully");
    } else {
        tracing::warn!(
            timeout_secs = timeout.as_secs(),
            "shielded task draining timed out"
        );
    }
}

/// Resolves once the shared shutdown signal has fired.
async fn wait_for_signal(mut signal: watch::Receiver<bool>) {
    // A closed channel means the signal task is gone: treat it as shutdown.
    let _ = signal.wait_for(|fired| *fired).await;
}
