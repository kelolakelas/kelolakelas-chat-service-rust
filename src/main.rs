use axum::serve::ListenerExt;
use kelolakelas_chat_service_rust::{Academic, Identity, Service, router};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::{env, future::IntoFuture, process::ExitCode, time::Duration};
use tokio::{
    net::TcpListener,
    signal::unix::{SignalKind, signal},
    sync::oneshot,
};

/// How long a peer may take to accept its close frame during shutdown.
const SOCKET_CLOSE_WAIT: Duration = Duration::from_secs(5);
const DB_CONNECTIONS: u32 = 16;

fn value(key: &str, default: &str) -> String {
    env::var(key)
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default.to_owned())
}
fn timeout(key: &str, default: u64) -> u64 {
    value(key, "")
        .parse()
        .ok()
        .filter(|v| *v > 0)
        .unwrap_or(default)
}
fn database() -> Result<PgConnectOptions, &'static str> {
    let raw = value("DATABASE_URL", "");
    let options = if raw.trim().is_empty() {
        PgConnectOptions::new()
            .host(&value("DB_HOST", "localhost"))
            .port(
                value("DB_PORT", "5432")
                    .parse()
                    .map_err(|_| "invalid DB_PORT")?,
            )
            .username(&value("DB_USER", "postgres"))
            .password(&value("DB_PASSWORD", ""))
            .database(&value("DB_NAME", "chat"))
            .ssl_mode(
                value("DB_SSLMODE", "disable")
                    .parse::<PgSslMode>()
                    .map_err(|_| "invalid DB_SSLMODE")?,
            )
    } else {
        raw.trim().parse().map_err(|_| "invalid DATABASE_URL")?
    };
    Ok(options.options([("timezone", "UTC")]))
}
/// Every connection is opened before the listener and kept open. A WebSocket
/// rechecks access in the database before each frame, so a recheck that has to
/// open a connection can outlast the 16-event buffer and evict a healthy reader.
fn pool_options() -> PgPoolOptions {
    PgPoolOptions::new()
        .max_connections(DB_CONNECTIONS)
        .min_connections(DB_CONNECTIONS)
        .acquire_timeout(Duration::from_secs(5))
}
async fn run() -> Result<(), &'static str> {
    if env::args_os().len() != 1 {
        return Err("chat-server accepts configuration by environment only");
    }
    let jwt = value("JWT_SECRET", "");
    if jwt.is_empty() {
        return Err("JWT_SECRET is required");
    }
    let internal_credential = value("INTERNAL_SERVICE_CREDENTIAL", "").trim().to_owned();
    if internal_credential.is_empty() {
        return Err("INTERNAL_SERVICE_CREDENTIAL is required");
    }
    let db = pool_options()
        .connect_with(database()?)
        .await
        .map_err(|_| "database unavailable")?;
    // Match Go's explicit database Ping before opening the listener. Connecting
    // alone does not establish that a SQL round trip succeeds under this role.
    sqlx::query("SELECT 1")
        .execute(&db)
        .await
        .map_err(|_| "database unavailable")?;
    let identity = Identity::new(
        value("IDENTITY_GRPC_HOST", "localhost:50051").trim(),
        Duration::from_millis(timeout("IDENTITY_PERMISSION_TIMEOUT_MS", 500)),
    )
    .map_err(|_| "invalid Identity configuration")?;
    let academic = Academic::new(
        value("ACADEMIC_SERVICE_URL", "").trim(),
        &internal_credential,
        Duration::from_millis(timeout("ACADEMIC_TIMEOUT_MS", 1000)),
    )
    .map_err(|_| "invalid Academic configuration")?;
    let port = value("PORT", "8083")
        .parse::<u16>()
        .map_err(|_| "invalid PORT")?;
    let mut term = signal(SignalKind::terminate()).map_err(|_| "signal handler failed")?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|_| "signal handler failed")?;
    let listener = TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, port))
        .await
        .map_err(|_| "listen failed")?
        // Small event frames must not wait for the previous one to be acked.
        .tap_io(|socket| {
            let _ = socket.set_nodelay(true);
        });
    let service = Service::new(db, identity, academic);
    let (stop, done) = oneshot::channel();
    let server = axum::serve(listener, router(service.clone(), jwt, internal_credential))
        .with_graceful_shutdown(async {
            let _ = done.await;
        })
        .into_future();
    tokio::pin!(server);
    tokio::select! {
        result=&mut server=>return result.map_err(|_|"HTTP server stopped"),
        _=term.recv()=>{},
        _=interrupt.recv()=>{},
    }
    service.close_sockets();
    let _ = stop.send(());
    tokio::time::timeout(
        Duration::from_secs(timeout("SERVER_SHUTDOWN_TIMEOUT_SECONDS", 15)),
        server,
    )
    .await
    .map_err(|_| "HTTP shutdown deadline exceeded")?
    .map_err(|_| "HTTP shutdown failed")?;
    // Upgraded sockets are no longer HTTP connections. Give their close frames a
    // bounded chance; a stalled reader is not a shutdown failure.
    let _ = tokio::time::timeout(SOCKET_CLOSE_WAIT, service.sockets_closed()).await;
    Ok(())
}
#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("chat-server: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_request_has_to_open_a_database_connection() {
        let options = pool_options();
        assert_eq!(options.get_min_connections(), DB_CONNECTIONS);
        assert_eq!(options.get_max_connections(), DB_CONNECTIONS);
    }
}
