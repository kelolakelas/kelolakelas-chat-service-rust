use kelolakelas_chat_service_rust::{
    Academic, Identity, Limits, PushConfig, PushWorker, RedisBus, Service, router_with_previous,
    serve,
};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::{env, process::ExitCode, time::Duration};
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
        .parse::<u64>()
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
fn parse_max_connections(raw: Option<&str>, default: u32) -> Result<u32, &'static str> {
    match raw.map(str::trim) {
        None | Some("") => Ok(default),
        Some(value) => value
            .parse::<u32>()
            .ok()
            .filter(|n| *n >= 1)
            .ok_or("invalid DB_MAX_CONNECTIONS"),
    }
}
/// Every connection is opened before the listener and kept open. A WebSocket
/// rechecks access in the database before each frame, so a recheck that has to
/// open a connection can outlast the 16-event buffer and evict a healthy reader.
fn pool_options_with(connections: u32) -> PgPoolOptions {
    PgPoolOptions::new()
        .max_connections(connections)
        .min_connections(connections)
        .acquire_timeout(Duration::from_secs(5))
}
#[cfg(test)]
fn pool_options() -> PgPoolOptions {
    pool_options_with(DB_CONNECTIONS)
}
async fn run() -> Result<(), &'static str> {
    if env::args_os().len() != 1 {
        return Err("chat-server accepts configuration by environment only");
    }
    let jwt = value("JWT_SECRET", "");
    if jwt.is_empty() {
        return Err("JWT_SECRET is required");
    }
    let jwt_previous = {
        let prev = value("JWT_SECRET_PREVIOUS", "");
        (!prev.trim().is_empty()).then(|| prev.trim().to_owned())
    };
    let internal_credential = value("INTERNAL_SERVICE_CREDENTIAL", "").trim().to_owned();
    if internal_credential.is_empty() {
        return Err("INTERNAL_SERVICE_CREDENTIAL is required");
    }
    let internal_credential_previous = {
        let prev = value("INTERNAL_SERVICE_CREDENTIAL_PREVIOUS", "");
        (!prev.trim().is_empty()).then(|| prev.trim().to_owned())
    };
    let db_connections = parse_max_connections(
        env::var("DB_MAX_CONNECTIONS").ok().as_deref(),
        DB_CONNECTIONS,
    )?;
    let db = pool_options_with(db_connections)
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
    // Go's `seconds()`: a positive whole number of seconds, anything else is
    // the Go default. Applied to the real listener, not to the router tests.
    let limits = Limits {
        read_header: Duration::from_secs(timeout("SERVER_READ_HEADER_TIMEOUT_SECONDS", 5)),
        read: Duration::from_secs(timeout("SERVER_READ_TIMEOUT_SECONDS", 30)),
        write: Duration::from_secs(timeout("SERVER_WRITE_TIMEOUT_SECONDS", 60)),
        idle: Duration::from_secs(timeout("SERVER_IDLE_TIMEOUT_SECONDS", 120)),
    };
    let mut term = signal(SignalKind::terminate()).map_err(|_| "signal handler failed")?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|_| "signal handler failed")?;
    let listener = TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, port))
        .await
        .map_err(|_| "listen failed")?;
    let redis = RedisBus::from_env()?;
    let push_cfg = PushConfig::from_env()?;
    let (push_stop, push_stop_rx) = tokio::sync::watch::channel(false);
    let push_task = PushWorker::build(db.clone(), &push_cfg)?.map(|w| w.spawn(push_stop_rx));
    let service = Service::new_with_redis(db, identity, academic, redis);
    let app = router_with_previous(
        service.clone(),
        jwt,
        jwt_previous,
        internal_credential,
        internal_credential_previous,
    );
    let (stop, done) = oneshot::channel::<()>();
    let server = listening(listener, app, limits, async move {
        let _ = done.await;
    });
    tokio::pin!(server);
    tokio::select! {
        result=&mut server=>{
            let _ = push_stop.send(true);
            return result;
        },
        _=term.recv()=>{},
        _=interrupt.recv()=>{},
    }
    let _ = push_stop.send(true);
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
    if let Some(task) = push_task {
        let _ = tokio::time::timeout(SOCKET_CLOSE_WAIT, task).await;
    }
    Ok(())
}

/// Serve `app` on `listener` until `shutdown` resolves, then stop accepting and
/// wait for in-flight connections to finish. Thin alias so the binary reads
/// like the Go `cmd/server` entrypoint.
async fn listening(
    listener: TcpListener,
    app: axum::Router,
    limits: Limits,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), &'static str> {
    serve(listener, app, limits, shutdown).await
}

fn main() -> ExitCode {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    match runtime.block_on(run()) {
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

    #[test]
    fn max_connections_parsing_and_override() {
        assert_eq!(
            parse_max_connections(None, DB_CONNECTIONS),
            Ok(DB_CONNECTIONS)
        );
        assert_eq!(
            parse_max_connections(Some(""), DB_CONNECTIONS),
            Ok(DB_CONNECTIONS)
        );
        assert_eq!(parse_max_connections(Some("4"), DB_CONNECTIONS), Ok(4));
        assert!(parse_max_connections(Some("0"), DB_CONNECTIONS).is_err());
        assert!(parse_max_connections(Some("-1"), DB_CONNECTIONS).is_err());
        assert!(parse_max_connections(Some("abc"), DB_CONNECTIONS).is_err());
        let options = pool_options_with(4);
        assert_eq!(options.get_min_connections(), 4);
        assert_eq!(options.get_max_connections(), 4);
    }

    /// Go `cmd/server/main.go` `seconds()`: only a positive whole number is
    /// accepted (no upper bound); `""`, `"abc"`, `"0"`, `"-1"`, `"1.5"` and
    /// `" 5"` all fall back to the default 5/30/60/120.
    #[test]
    fn server_timeout_env_follows_go_seconds_fallback() {
        let defaults = [5, 30, 60, 120];
        let keys = [
            "SERVER_READ_HEADER_TIMEOUT_SECONDS",
            "SERVER_READ_TIMEOUT_SECONDS",
            "SERVER_WRITE_TIMEOUT_SECONDS",
            "SERVER_IDLE_TIMEOUT_SECONDS",
        ];
        for raw in ["", "abc", "0", "-1", "1.5", " 5", "+5", "5 "] {
            // SAFETY: the test is the only user of these variables.
            unsafe { env::set_var(keys[0], raw) };
            assert_eq!(timeout(keys[0], 5), 5, "{raw:?}");
        }
        unsafe { env::set_var(keys[0], "7") };
        assert_eq!(timeout(keys[0], 5), 7);
        unsafe { env::set_var(keys[0], "86400") };
        assert_eq!(timeout(keys[0], 5), 86_400);
        unsafe { env::remove_var(keys[0]) };
        assert_eq!(timeout(keys[0], 5), 5);
        assert_eq!(
            keys.iter()
                .zip(defaults)
                .map(|(key, default)| timeout(key, default))
                .collect::<Vec<_>>(),
            defaults.to_vec()
        );
    }
}
