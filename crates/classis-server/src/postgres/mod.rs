//! The Server's records in one PostgreSQL database: the connection every PostgreSQL
//! adapter shares, the lock that keeps one Server per database, and the schema the Server applies
//! itself.
//!
//! The connection is TLS 1.3 on the aws-lc-rs client of `opamp::tls`, the database's
//! certificate verified against the public roots or the root `ca_file` names and its host name
//! checked — what libpq calls `verify-full`. Plaintext only to a loopback IP literal, and only when
//! `tls = false` says so. Every setting comes from `[database.postgres]`: the configuration is
//! built field by field, never from a connection string, and `tokio-postgres` reads no `PG*`
//! variable.
//!
//! The ports are synchronous and `tokio-postgres` is not, so the database bridges inside itself as
//! the S3 store does ([`Bridge`]): the pool lives on a runtime of its own, and every call waits on
//! a channel for its work there.

pub mod agents;
pub mod clients;
pub mod configs;
pub mod deployments;
pub mod import;
pub mod packages;
pub mod schema;
pub mod spaces;

use std::future::Future;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use deadpool_postgres::{Manager, ManagerConfig, Object, Pool, RecyclingMethod, Runtime};
use tokio_postgres::config::SslMode;
use tokio_postgres::NoTls;
use tokio_postgres_rustls::MakeRustlsConnect;

use crate::bridge::Bridge;
use crate::config::PostgresConfig;

/// How long a connection may take to be made, at startup and while the Server runs.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a call waits for a pooled connection before it fails, as a failed write fails: one
/// call fails fast rather than queueing behind a database that does not answer.
const WAIT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long one call — every round trip of its transaction, the wait for a connection included —
/// may take before it fails. The Server's callers hold their own locks while a record is written,
/// so a database that stops answering holds them this long at most. The
/// database's own timeouts below end a statement it is still working on; this one ends a call
/// whose database, or the network to it, does not answer at all.
pub(crate) const CALL_TIMEOUT: Duration = Duration::from_secs(15);

/// What a call that writes many records may take beyond [`CALL_TIMEOUT`], per record: a rollout
/// writes every Agent it assigns in one transaction.
pub(crate) const PER_RECORD: Duration = Duration::from_millis(20);

/// What the copy of `server migrate-to-postgres` may take: the whole of an old `data_dir` in one
/// transaction, while no Server runs.
pub(crate) const IMPORT_TIMEOUT: Duration = Duration::from_secs(60 * 60);

/// The database's own bounds, set on every connection: a statement, a wait for a lock, a
/// transaction left open by a client that went away, and the database's own TCP keepalives and
/// user timeout on the connection. A statement of the Server touches a few rows; one that runs
/// longer is stuck.
///
/// The advisory lock's connection sits idle, so only the database's backend notices a Server
/// that vanished without closing it, and the lock goes with the backend: about a minute here,
/// against the two hours of the database's own default. The figures are twice the Server's own
/// ([`KEEPALIVES_IDLE`] and its siblings), so that a Server cut off from the database normally
/// finds its lock connection dead, and stops, before the database frees the lock for another
/// Server. Only normally: the two clocks run on different hosts and nothing orders them.
const SESSION_TIMEOUTS: &str = "-c statement_timeout=10s -c lock_timeout=5s \
                                -c idle_in_transaction_session_timeout=60s \
                                -c tcp_keepalives_idle=30 -c tcp_keepalives_interval=10 \
                                -c tcp_keepalives_count=3 -c tcp_user_timeout=60s";

/// TCP keepalives and user timeout on every connection, from the Server's side, so a database
/// host that is gone is noticed within about half a minute rather than never, whether the
/// connection is idle (keepalives) or has data nobody acknowledges (user timeout).
const KEEPALIVES_IDLE: Duration = Duration::from_secs(15);
const KEEPALIVES_INTERVAL: Duration = Duration::from_secs(5);
const KEEPALIVES_RETRIES: u32 = 3;
const USER_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a Server waits at startup for the database to answer and for the lock to be free, and
/// how often it asks again: long enough for a failover of the database or for the
/// Server it replaces to stop, short enough that a database nobody brings back fails startup.
const START_WAIT: Duration = Duration::from_secs(180);
const START_RETRY: Duration = Duration::from_secs(5);

/// The connections the pool holds at most. The Server writes one record at a time per act, and
/// the in-memory state answers every read, so a few suffice.
const POOL_SIZE: usize = 8;

/// The name the Server's connections carry in `pg_stat_activity`.
const APPLICATION_NAME: &str = "classis-server";

/// One database, reached through a pool, held by this Server alone while it runs.
pub struct Database {
    pool: Pool,
    /// The connection that holds the session-level advisory lock, open for as long as
    /// the Server runs.
    _lock: tokio_postgres::Client,
    /// The server process of that connection, as `pg_stat_activity` names it.
    #[cfg_attr(not(test), allow(dead_code))]
    lock_pid: i32,
    /// Set once the lock's connection has ended: from then on another Server may hold the
    /// database, and this one refuses every call ([`run_within`](Self::run_within)).
    lost: Arc<AtomicBool>,
    /// Set while the database is dropped, so the lock's connection ending then is no loss.
    closing: Arc<AtomicBool>,
    /// `database <dbname> on <host>:<port>`, what every error names.
    name: String,
    /// What one call may take ([`CALL_TIMEOUT`]).
    bound: Duration,
    /// Dropped last: the connections' tasks run on it.
    bridge: Bridge,
}

/// What a Server does about the lock beyond taking it once.
#[derive(Clone, Copy)]
pub(crate) struct LockPolicy {
    /// How long to ask again while another Server holds the lock or the database cannot be
    /// reached for a reason that may pass.
    pub(crate) wait: Duration,
    /// Whether the process exits when the lock's connection ends while it runs.
    pub(crate) exit_on_loss: bool,
}

impl LockPolicy {
    /// The Server's own: wait for the database and the lock at startup, exit when it is lost.
    const SERVER: Self = Self {
        wait: START_WAIT,
        exit_on_loss: true,
    };
    /// One attempt, and a loss only refuses calls: what the tests and the import tool run under.
    pub(crate) const ONCE: Self = Self {
        wait: Duration::ZERO,
        exit_on_loss: false,
    };
}

/// The TLS of the connection, or none on the loopback.
#[derive(Clone)]
enum Tls {
    Rustls(MakeRustlsConnect),
    Plain,
}

impl Database {
    /// Connects to the database `config` names, takes its lock and brings its schema up to date.
    ///
    /// # Errors
    /// Returns an error naming the key when the password or CA file cannot be read, naming the host
    /// and the database when it cannot be reached or another Server holds it, and naming both
    /// versions when its schema needs a newer Server.
    pub fn open(config: &PostgresConfig) -> Result<Arc<Self>, String> {
        Self::open_with(config, None, LockPolicy::SERVER)
    }

    /// [`open`](Self::open), in the schema `schema` rather than the role's default: what the tests
    /// work in, one schema each.
    #[cfg(test)]
    pub(crate) fn open_in(
        config: &PostgresConfig,
        schema: Option<&str>,
    ) -> Result<Arc<Self>, String> {
        Self::open_with(config, schema, LockPolicy::ONCE)
    }

    /// [`open_in`](Self::open_in) under `policy`.
    fn open_with(
        config: &PostgresConfig,
        schema: Option<&str>,
        policy: LockPolicy,
    ) -> Result<Arc<Self>, String> {
        let database = Self::connect_within(config, schema, CALL_TIMEOUT, policy)?;
        let applied = database.apply_schema(schema::MIGRATIONS)?;
        if !applied.versions.is_empty() {
            tracing::info!(
                database = %database.name,
                migrations = ?applied.versions,
                "applied the Server's schema"
            );
        }
        Ok(Arc::new(database))
    }

    /// Connects and takes the lock, and touches nothing else.
    ///
    /// # Errors
    /// As [`open`](Self::open), the schema aside.
    pub(crate) fn connect(config: &PostgresConfig, schema: Option<&str>) -> Result<Self, String> {
        Self::connect_within(config, schema, CALL_TIMEOUT, LockPolicy::ONCE)
    }

    /// [`connect`](Self::connect), its every call bounded by `bound` rather than
    /// [`CALL_TIMEOUT`]: what the tests of a database that stops answering wait for.
    pub(crate) fn connect_within(
        config: &PostgresConfig,
        schema: Option<&str>,
        bound: Duration,
        policy: LockPolicy,
    ) -> Result<Self, String> {
        let name = format!(
            "database {} on {}:{}",
            config.dbname, config.host, config.port
        );
        let password = crate::config::read_secret_file(
            "[database.postgres] password_file",
            &config.password_file,
        )?;
        let tls = tls(config)?;
        // `tokio-postgres` copies the password into its own `Config`; the one read is wiped when it
        // is dropped.
        let pg = pg_config(config, &password, schema);
        let bridge = Bridge::new("records-postgres")?;
        let started = std::time::Instant::now();
        // Why the last attempt did not get the lock: `None` when another Server holds it, the
        // reason when the database did not answer.
        let mut unreached: Option<String> = None;
        let (lock, lost, closing, lock_pid) = retry_until(policy.wait, START_RETRY, || {
            // One set of flags per attempt: the connection of an attempt that did not get the lock
            // ends when it is dropped, or when the database goes away while the lock is asked
            // for, and that is no loss of a lock — only `held` makes its end one.
            let (lost, closing, armed) = (
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicBool::new(false)),
            );
            let attempt = bridge.run({
                let (pg, tls) = (pg.clone(), tls.clone());
                let watch = LockWatch {
                    name: name.clone(),
                    lost: lost.clone(),
                    closing: closing.clone(),
                    held: armed.clone(),
                    exit_on_loss: policy.exit_on_loss,
                };
                bounded_attempt(bound, async move {
                    let client = connect_watched(&pg, &tls, watch).await?;
                    let row = client
                        .query_one(
                            "SELECT pg_try_advisory_lock(hashtextextended('classis-server:' \
                             || coalesce(current_schema(), ''), 0)), pg_backend_pid()",
                            &[],
                        )
                        .await
                        .map_err(Unreached::of)?;
                    Ok::<_, Unreached>((client, row.get::<_, bool>(0), row.get::<_, i32>(1)))
                })
            });
            let left = policy.wait.saturating_sub(started.elapsed());
            let (client, held, lock_pid) = match attempt {
                Ok(attempt) => attempt,
                // What may pass — the name not yet resolving, the connection refused while the
                // database fails over — is asked again until the time is up; a refusal that will
                // not change (the credentials, the certificate, the database's name) ends the
                // wait at once.
                Err(failure) if failure.transient && !left.is_zero() => {
                    tracing::warn!(
                        database = %name,
                        error = %failure.why,
                        retry_in_secs = START_RETRY.as_secs(),
                        left_secs = left.as_secs(),
                        "cannot reach the database yet; asking again"
                    );
                    unreached = Some(failure.why);
                    return Ok(None);
                }
                Err(failure) => return Err(format!("cannot reach the {name}: {}", failure.why)),
            };
            if held {
                // Armed before `lost` is read, as the watch sets `lost` before it reads `held`: a
                // connection that ends in between is seen by one side at least.
                armed.store(true, Ordering::SeqCst);
                if lost.load(Ordering::SeqCst) {
                    closing.store(true, Ordering::SeqCst);
                    let why = "the connection ended as the lock was taken".to_string();
                    if left.is_zero() {
                        return Err(format!("cannot reach the {name}: {why}"));
                    }
                    tracing::warn!(
                        database = %name,
                        error = %why,
                        retry_in_secs = START_RETRY.as_secs(),
                        left_secs = left.as_secs(),
                        "cannot reach the database yet; asking again"
                    );
                    unreached = Some(why);
                    return Ok(None);
                }
                unreached = None;
                Ok(Some((client, lost, closing, lock_pid)))
            } else {
                closing.store(true, Ordering::SeqCst);
                unreached = None;
                tracing::info!(
                    database = %name,
                    left_secs = left.as_secs(),
                    "another Server holds the lock; waiting for it"
                );
                Ok(None)
            }
        })?
        .ok_or_else(|| match &unreached {
            Some(why) => format!("cannot reach the {name}: {why}"),
            None => format!(
                "another Server holds the {name} — one Server per database; stop the other one \
                 first"
            ),
        })?;
        let manager = match tls {
            Tls::Rustls(tls) => Manager::from_config(
                pg,
                tls,
                ManagerConfig {
                    recycling_method: RecyclingMethod::Fast,
                },
            ),
            Tls::Plain => Manager::from_config(
                pg,
                NoTls,
                ManagerConfig {
                    recycling_method: RecyclingMethod::Fast,
                },
            ),
        };
        let pool = Pool::builder(manager)
            .max_size(POOL_SIZE)
            .runtime(Runtime::Tokio1)
            .wait_timeout(Some(WAIT_TIMEOUT))
            .create_timeout(Some(CONNECT_TIMEOUT))
            .recycle_timeout(Some(CONNECT_TIMEOUT))
            .build()
            .map_err(|e| format!("cannot pool the connections to the {name}: {e}"))?;
        Ok(Database {
            pool,
            _lock: lock,
            lock_pid,
            lost,
            closing,
            name,
            bound,
            bridge,
        })
    }

    /// Whether the Server holds its lock and the database answers a query.
    ///
    /// # Errors
    /// Returns the loss of the lock, or why the query failed.
    pub fn ready(&self) -> Result<(), String> {
        self.run(|pool| async move {
            client(&pool)
                .await?
                .query_one("SELECT 1", &[])
                .await
                .map_err(sql)
                .map(|_| ())
        })
    }

    /// What every error of this database names.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Applies `migrations` in one transaction.
    ///
    /// # Errors
    /// Returns an error naming the database when the schema needs a newer Server or a statement
    /// fails; the transaction is then rolled back and the database left as it was.
    pub(crate) fn apply_schema(
        &self,
        migrations: &'static [schema::Migration],
    ) -> Result<schema::Applied, String> {
        let ours = schema::server_version();
        self.run(move |pool| async move {
            let mut client = client(&pool).await?;
            let transaction = client.transaction().await.map_err(sql)?;
            let applied = schema::apply(&*transaction, migrations, ours).await?;
            transaction.commit().await.map_err(sql)?;
            Ok(applied)
        })
    }

    /// The Server's tables this database already holds, in the schema the Server works in.
    ///
    /// # Errors
    /// Returns an error naming the database when it cannot be asked.
    pub fn server_tables(&self) -> Result<Vec<String>, String> {
        self.run(|pool| async move {
            let client = client(&pool).await?;
            let names: Vec<String> = schema::TABLES.iter().map(ToString::to_string).collect();
            let rows = client
                .query(
                    "SELECT table_name::text FROM information_schema.tables \
                     WHERE table_schema = current_schema() AND table_name = ANY($1) \
                     ORDER BY table_name",
                    &[&names],
                )
                .await
                .map_err(sql)?;
            Ok(rows.iter().map(|row| row.get(0)).collect())
        })
    }

    /// Runs `work` on the database's runtime with the pool, and waits for it at most
    /// [`CALL_TIMEOUT`]. Every error names the database.
    ///
    /// # Errors
    /// Whatever `work` answers, named, or that it did not answer in time.
    pub(crate) fn run<T, F>(&self, work: impl FnOnce(Pool) -> F) -> Result<T, String>
    where
        F: Future<Output = Result<T, String>> + Send + 'static,
        T: Send + 'static,
    {
        self.run_within(self.bound, work)
    }

    /// [`run`](Self::run) for a call that writes `records` records in one transaction: its bound
    /// grows by [`PER_RECORD`] for each.
    ///
    /// # Errors
    /// As [`run`](Self::run).
    pub(crate) fn run_writing<T, F>(
        &self,
        records: usize,
        work: impl FnOnce(Pool) -> F,
    ) -> Result<T, String>
    where
        F: Future<Output = Result<T, String>> + Send + 'static,
        T: Send + 'static,
    {
        let records = u32::try_from(records).unwrap_or(u32::MAX);
        self.run_within(
            self.bound
                .saturating_add(PER_RECORD.saturating_mul(records)),
            work,
        )
    }

    /// [`run`](Self::run), bounded by `bound`.
    ///
    /// # Errors
    /// As [`run`](Self::run).
    pub(crate) fn run_within<T, F>(
        &self,
        bound: Duration,
        work: impl FnOnce(Pool) -> F,
    ) -> Result<T, String>
    where
        F: Future<Output = Result<T, String>> + Send + 'static,
        T: Send + 'static,
    {
        if self.lost.load(Ordering::SeqCst) {
            return Err(lost_lock(&self.name));
        }
        self.bridge
            .run(bounded(bound, work(self.pool.clone())))
            .map_err(|e| format!("{}: {e}", self.name))
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        self.closing.store(true, Ordering::SeqCst);
    }
}

/// Runs `attempt` until it returns a value or `wait` has passed, asking again every `interval`:
/// `Ok(None)` is an attempt that found the lock held, and what is returned when the time
/// passes; an error ends the wait at once.
fn retry_until<T>(
    wait: Duration,
    interval: Duration,
    mut attempt: impl FnMut() -> Result<Option<T>, String>,
) -> Result<Option<T>, String> {
    let deadline = std::time::Instant::now() + wait;
    loop {
        if let Some(found) = attempt()? {
            return Ok(Some(found));
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            return Ok(None);
        }
        std::thread::sleep(interval.min(deadline - now));
    }
}

/// Why every call is refused once the lock's connection has ended.
fn lost_lock(name: &str) -> String {
    format!(
        "this Server lost its lock on the {name} — another Server may hold it now, so \
         this one writes nothing more; restart it once the database answers"
    )
}

/// What watches the connection that holds the lock.
struct LockWatch {
    name: String,
    lost: Arc<AtomicBool>,
    closing: Arc<AtomicBool>,
    /// Set once the connection holds the lock: before, its end is a failed attempt, asked again
    /// within the wait, and no loss.
    held: Arc<AtomicBool>,
    /// Whether the process exits once the loss is logged.
    exit_on_loss: bool,
}

/// `work`, or an error once `bound` has passed without its answer. What it left unfinished is
/// dropped: a transaction not committed is rolled back by the database.
async fn bounded<T>(
    bound: Duration,
    work: impl Future<Output = Result<T, String>>,
) -> Result<T, String> {
    tokio::time::timeout(bound, work).await.unwrap_or_else(|_| {
        Err(format!(
            "no answer within {} ms — the database or the network to it does not answer",
            bound.as_millis()
        ))
    })
}

/// [`bounded`], for an attempt to reach the database: running past `bound` is a failure that may
/// pass.
async fn bounded_attempt<T>(
    bound: Duration,
    work: impl Future<Output = Result<T, Unreached>>,
) -> Result<T, Unreached> {
    tokio::time::timeout(bound, work).await.unwrap_or_else(|_| {
        Err(Unreached {
            why: format!(
                "no answer within {} ms — the database or the network to it does not answer",
                bound.as_millis()
            ),
            transient: true,
        })
    })
}

/// An attempt that did not reach the database: why, and whether asking again may change the
/// answer.
struct Unreached {
    why: String,
    transient: bool,
}

impl Unreached {
    fn of(error: tokio_postgres::Error) -> Self {
        let transient = may_pass(&error);
        Self {
            why: sql(error),
            transient,
        }
    }
}

/// Whether the failure to reach or use the database may pass on its own: a name that does not
/// resolve yet, a refused or reset connection, a database that is starting, shutting down or full.
/// What will not change by asking again is refused at once: the credentials, the database's name,
/// a certificate that does not verify, a configuration the client rejects.
fn may_pass(error: &tokio_postgres::Error) -> bool {
    use tokio_postgres::error::SqlState;
    if let Some(db) = error.as_db_error() {
        let code = db.code();
        return *code == SqlState::CANNOT_CONNECT_NOW
            || *code == SqlState::TOO_MANY_CONNECTIONS
            || *code == SqlState::ADMIN_SHUTDOWN
            || *code == SqlState::CRASH_SHUTDOWN
            || code.code().starts_with("08");
    }
    if error.is_closed() {
        return true;
    }
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            // The handshake reports a certificate that does not verify as invalid data. A connect
            // that fails with `EPERM` (PermissionDenied) is what Cilium's socket load balancer
            // answers for a Service that has no backend — the `-rw` Service while the primary is
            // being replaced — so it is a transient failure, bounded like the others.
            return !matches!(
                io.kind(),
                std::io::ErrorKind::InvalidData
                    | std::io::ErrorKind::InvalidInput
                    | std::io::ErrorKind::Unsupported
            );
        }
        source = cause.source();
    }
    false
}

/// A pooled connection, or why there is none: a database lost while the Server runs fails the
/// calls that need it.
///
/// # Errors
/// Returns an error when no connection can be had within the pool's timeouts.
pub(crate) async fn client(pool: &Pool) -> Result<Object, String> {
    pool.get()
        .await
        .map_err(|e| format!("cannot reach the database: {e}"))
}

/// A database error as text: the server's own message where it sent one.
pub(crate) fn sql(error: tokio_postgres::Error) -> String {
    match error.as_db_error() {
        Some(db) => format!("{}: {} ({})", db.severity(), db.message(), db.code().code()),
        None => match std::error::Error::source(&error) {
            Some(source) => format!("{error}: {source}"),
            None => error.to_string(),
        },
    }
}

/// The connection's settings, every one from `[database.postgres]` — nothing from the
/// environment, and nothing from a connection string. `schema`, when named, is the only schema
/// the connection sees.
fn pg_config(
    config: &PostgresConfig,
    password: &str,
    schema: Option<&str>,
) -> tokio_postgres::Config {
    let mut pg = tokio_postgres::Config::new();
    pg.host(&config.host)
        .port(config.port)
        .dbname(&config.dbname)
        .user(&config.user)
        .password(password)
        .application_name(APPLICATION_NAME)
        .connect_timeout(CONNECT_TIMEOUT)
        .keepalives(true)
        .keepalives_idle(KEEPALIVES_IDLE)
        .keepalives_interval(KEEPALIVES_INTERVAL)
        .keepalives_retries(KEEPALIVES_RETRIES)
        .tcp_user_timeout(USER_TIMEOUT)
        .ssl_mode(if config.tls {
            SslMode::Require
        } else {
            SslMode::Disable
        });
    match schema {
        Some(schema) => pg.options(format!("{SESSION_TIMEOUTS} -c search_path={schema}")),
        None => pg.options(SESSION_TIMEOUTS),
    };
    pg
}

/// The TLS client: TLS 1.3 on aws-lc-rs alone, the database's certificate verified
/// against the public roots, or against the roots of `ca_file` alone when it names one, and its
/// host name checked by rustls. `None` — plaintext — only where `tls = false`, which the
/// configuration allows on a loopback IP literal alone.
fn tls(config: &PostgresConfig) -> Result<Tls, String> {
    if !config.tls {
        return Ok(Tls::Plain);
    }
    let roots = match &config.ca_file {
        Some(path) => ca_roots(path)?,
        None => rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        },
    };
    let client = opamp::tls::client_builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Tls::Rustls(MakeRustlsConnect::new(client)))
}

/// The roots of `[database.postgres] ca_file`.
fn ca_roots(path: &Path) -> Result<rustls::RootCertStore, String> {
    let named = |e: String| format!("[database.postgres] ca_file {}: {e}", path.display());
    let pem = std::fs::read(path).map_err(|e| named(e.to_string()))?;
    let mut roots = rustls::RootCertStore::empty();
    for certificate in opamp::tls::certificates(&pem).map_err(named)? {
        roots.add(certificate).map_err(|e| named(e.to_string()))?;
    }
    if roots.is_empty() {
        return Err(named("holds no certificate".to_string()));
    }
    Ok(roots)
}

/// One connection outside the pool, its task on the current runtime: what the tests reach the
/// database with past every adapter.
#[cfg(test)]
async fn connect(pg: &tokio_postgres::Config, tls: &Tls) -> Result<tokio_postgres::Client, String> {
    match tls {
        Tls::Rustls(tls) => {
            let (client, connection) = pg.connect(tls.clone()).await.map_err(sql)?;
            tokio::spawn(drive(connection));
            Ok(client)
        }
        Tls::Plain => {
            let (client, connection) = pg.connect(NoTls).await.map_err(sql)?;
            tokio::spawn(drive(connection));
            Ok(client)
        }
    }
}

/// The connection that holds the lock, its task on the current runtime. When it ends while the
/// Server runs — the database restarted, the session was ended, the host is gone and the
/// keepalives noticed — the lock is gone with it: the Server refuses every call from then on and
/// logs why, rather than writing on while a second Server may start.
async fn connect_watched(
    pg: &tokio_postgres::Config,
    tls: &Tls,
    watch: LockWatch,
) -> Result<tokio_postgres::Client, Unreached> {
    let ended = move |result: Result<(), tokio_postgres::Error>| {
        if watch.closing.load(Ordering::SeqCst) {
            return;
        }
        watch.lost.store(true, Ordering::SeqCst);
        if !watch.held.load(Ordering::SeqCst) {
            return;
        }
        let why = result
            .err()
            .map_or_else(|| "it was closed".to_string(), sql);
        tracing::error!(
            database = %watch.name,
            error = %why,
            "{}",
            lost_lock(&watch.name)
        );
        if watch.exit_on_loss {
            // A Server that lost its lock is replaced, not kept refusing calls.
            std::process::exit(1);
        }
    };
    match tls {
        Tls::Rustls(tls) => {
            let (client, connection) = pg.connect(tls.clone()).await.map_err(Unreached::of)?;
            tokio::spawn(async move { ended(connection.await) });
            Ok(client)
        }
        Tls::Plain => {
            let (client, connection) = pg.connect(NoTls).await.map_err(Unreached::of)?;
            tokio::spawn(async move { ended(connection.await) });
            Ok(client)
        }
    }
}

/// Drives one connection until it ends, saying why when it ends in an error.
#[cfg(test)]
async fn drive<C>(connection: C)
where
    C: Future<Output = Result<(), tokio_postgres::Error>>,
{
    if let Err(e) = connection.await {
        tracing::warn!(error = %sql(e), "a connection to the database ended");
    }
}

/// An unsigned integer as the `bigint` that keeps it, its bits unchanged, so every value
/// round-trips.
pub(crate) fn signed(value: u64) -> i64 {
    value.cast_signed()
}

/// The unsigned integer a `bigint` keeps.
pub(crate) fn unsigned(value: i64) -> u64 {
    value.cast_unsigned()
}

#[cfg(test)]
pub(crate) mod testing {
    //! The database the PostgreSQL tests run against: the one the
    //! `CLASSIS_TEST_POSTGRES_*` variables name, never one the tests start. Each test works in a
    //! schema of its own and drops it afterwards.

    use std::sync::Arc;

    use super::*;

    /// One test's schema in the named database, dropped with it.
    pub(crate) struct TestDatabase {
        pub(crate) config: PostgresConfig,
        pub(crate) schema: String,
    }

    impl TestDatabase {
        /// The database the variables name, in a fresh schema; `None`, said aloud, where none is
        /// named. `CLASSIS_TEST_POSTGRES_CA_FILE` asks for TLS against that root; without it, the
        /// connection is plaintext, which the configuration allows to a loopback IP literal alone.
        pub(crate) fn named() -> Option<Self> {
            let variable = |name: &str| std::env::var(name).ok().filter(|value| !value.is_empty());
            let (Some(host), Some(dbname), Some(user), Some(password_file)) = (
                variable("CLASSIS_TEST_POSTGRES_HOST"),
                variable("CLASSIS_TEST_POSTGRES_DBNAME"),
                variable("CLASSIS_TEST_POSTGRES_USER"),
                variable("CLASSIS_TEST_POSTGRES_PASSWORD_FILE"),
            ) else {
                eprintln!(
                    "skipped: no PostgreSQL is named — set CLASSIS_TEST_POSTGRES_HOST, \
                     CLASSIS_TEST_POSTGRES_PORT, CLASSIS_TEST_POSTGRES_DBNAME, \
                     CLASSIS_TEST_POSTGRES_USER and CLASSIS_TEST_POSTGRES_PASSWORD_FILE to run the \
                     PostgreSQL store's tests"
                );
                return None;
            };
            let ca_file = variable("CLASSIS_TEST_POSTGRES_CA_FILE").map(Into::into);
            let config = PostgresConfig {
                host,
                port: variable("CLASSIS_TEST_POSTGRES_PORT").map_or(5432, |port| {
                    port.parse().expect("CLASSIS_TEST_POSTGRES_PORT")
                }),
                dbname,
                user,
                password_file: password_file.into(),
                tls: ca_file.is_some(),
                ca_file,
            };
            let mut random = [0u8; 8];
            ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut random)
                .expect("random");
            let test = TestDatabase {
                config,
                schema: format!("fleet_test_{}", hex::encode(random)),
            };
            test.admin(&format!("CREATE SCHEMA {}", test.schema));
            Some(test)
        }

        /// The settings again, as a second Server start would read them.
        pub(crate) fn config(&self) -> PostgresConfig {
            PostgresConfig {
                host: self.config.host.clone(),
                port: self.config.port,
                dbname: self.config.dbname.clone(),
                user: self.config.user.clone(),
                password_file: self.config.password_file.clone(),
                ca_file: self.config.ca_file.clone(),
                tls: self.config.tls,
            }
        }

        /// A Server's database in this schema, its schema applied.
        pub(crate) fn open(&self) -> Arc<Database> {
            Database::open_in(&self.config, Some(&self.schema)).expect("open the test database")
        }

        /// Runs `statements` in this schema, past every adapter.
        pub(crate) fn sql(&self, statements: &str) {
            self.admin(&format!("SET search_path = {};\n{statements}", self.schema));
        }

        /// Makes every insert or update of `table` whose new row meets `condition` fail, as a
        /// write the database refuses part-way through a call: the failure the "fails part-way"
        /// tests inject. [`mend`](Self::mend) takes it away.
        pub(crate) fn refuse(&self, table: &str, condition: &str) {
            self.sql(&format!(
                "CREATE OR REPLACE FUNCTION fleet_test_refuse() RETURNS trigger \
                 LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$; \
                 CREATE TRIGGER fleet_test_refuse BEFORE INSERT OR UPDATE ON {table} \
                 FOR EACH ROW WHEN ({condition}) EXECUTE FUNCTION fleet_test_refuse();"
            ));
        }

        /// Takes away what [`refuse`](Self::refuse) put on `table`.
        pub(crate) fn mend(&self, table: &str) {
            self.sql(&format!("DROP TRIGGER fleet_test_refuse ON {table}"));
        }

        /// The rows `query` answers in this schema, each column as text.
        pub(crate) fn rows(&self, query: &str) -> Vec<Vec<Option<String>>> {
            let (pg, tls) = self.admin_connection();
            let query = format!("SET search_path = {};", self.schema) + query;
            Bridge::new("records-test")
                .expect("runtime")
                .run(async move {
                    let client = connect(&pg, &tls).await?;
                    let messages = client.simple_query(&query).await.map_err(sql)?;
                    Ok::<_, String>(
                        messages
                            .into_iter()
                            .filter_map(|message| match message {
                                tokio_postgres::SimpleQueryMessage::Row(row) => Some(
                                    (0..row.len())
                                        .map(|i| row.get(i).map(str::to_string))
                                        .collect(),
                                ),
                                _ => None,
                            })
                            .collect(),
                    )
                })
                .expect("query")
        }

        fn admin_connection(&self) -> (tokio_postgres::Config, Tls) {
            let password =
                crate::config::read_secret_file("password_file", &self.config.password_file)
                    .expect("the test database's password");
            (
                pg_config(&self.config, &password, None),
                tls(&self.config).expect("tls"),
            )
        }

        fn admin(&self, statements: &str) {
            let (pg, tls) = self.admin_connection();
            let statements = statements.to_string();
            Bridge::new("records-test")
                .expect("runtime")
                .run(async move {
                    let client = connect(&pg, &tls).await?;
                    client.batch_execute(&statements).await.map_err(sql)
                })
                .expect("run on the test database");
        }
    }

    impl Drop for TestDatabase {
        fn drop(&mut self) {
            self.admin(&format!("DROP SCHEMA IF EXISTS {} CASCADE", self.schema));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::TestDatabase;
    use super::*;

    fn config(host: &str, tls: bool) -> PostgresConfig {
        PostgresConfig {
            host: host.to_string(),
            port: 5432,
            dbname: "fleet".to_string(),
            user: "fleet".to_string(),
            password_file: "/nonexistent".into(),
            ca_file: None,
            tls,
        }
    }

    /// The marker that makes [`pg_variables_child`] check the environment it was started with.
    const CHILD: &str = "CLASSIS_TEST_PG_VARIABLES_CHILD";

    /// `PGHOST`, `PGSSLMODE` and their kin, set in the Server's environment, change neither the
    /// database nor whether plaintext is allowed: the connection is built from
    /// `[database.postgres]` alone. The environment is the real one of a child
    /// process.
    #[test]
    fn pg_variables_change_neither_the_database_nor_plaintext() {
        let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "postgres::tests::pg_variables_child",
                "--exact",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("PGHOST", "203.0.113.9")
            .env("PGHOSTADDR", "203.0.113.9")
            .env("PGPORT", "6543")
            .env("PGDATABASE", "elsewhere")
            .env("PGUSER", "elsewhere")
            .env("PGPASSWORD", "elsewhere")
            .env("PGSSLMODE", "disable")
            .env("PGOPTIONS", "-c search_path=elsewhere")
            .output()
            .expect("run the child");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// The child of [`pg_variables_change_neither_the_database_nor_plaintext`]; it passes
    /// trivially when run by itself.
    #[test]
    fn pg_variables_child() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        let pg = pg_config(&config("db.example", true), "secret", None);
        assert_eq!(
            pg.get_hosts(),
            [tokio_postgres::config::Host::Tcp("db.example".to_string())]
        );
        assert!(pg.get_hostaddrs().is_empty());
        assert_eq!(pg.get_ports(), [5432]);
        assert_eq!(pg.get_dbname(), Some("fleet"));
        assert_eq!(pg.get_user(), Some("fleet"));
        assert_eq!(pg.get_password(), Some(b"secret".as_slice()));
        assert_eq!(pg.get_ssl_mode(), SslMode::Require);
        assert_eq!(pg.get_options(), Some(SESSION_TIMEOUTS), "ours alone");
        assert!(matches!(
            tls(&config("db.example", true)),
            Ok(Tls::Rustls(_))
        ));
    }

    /// The database ends a connection of a vanished Server in about a minute, not two hours, and
    /// later than the Server ends its own: what the database itself reports for a session, with
    /// the figures written out here and not read from the constants.
    #[test]
    fn the_database_ends_a_vanished_servers_connection_in_about_a_minute() {
        let Some(test) = TestDatabase::named() else {
            return;
        };
        let database = test.open();
        let seen: Vec<String> = database
            .run(|pool| async move {
                let client = client(&pool).await?;
                let mut seen = Vec::new();
                for name in [
                    "tcp_keepalives_idle",
                    "tcp_keepalives_interval",
                    "tcp_keepalives_count",
                    "tcp_user_timeout",
                ] {
                    let row = client
                        .query_one("SELECT setting FROM pg_settings WHERE name = $1", &[&name])
                        .await
                        .map_err(sql)?;
                    seen.push(format!("{name}={}", row.get::<_, String>(0)));
                }
                Ok(seen)
            })
            .expect("settings");
        assert_eq!(
            seen,
            [
                "tcp_keepalives_idle=30",
                "tcp_keepalives_interval=10",
                "tcp_keepalives_count=3",
                "tcp_user_timeout=60000",
            ]
        );
    }

    /// The Server gives up on its side of a connection sooner than the database does on its own,
    /// so a Server cut off normally stops before another may take the lock.
    #[test]
    fn the_server_gives_up_on_a_connection_before_the_database_does() {
        let pg = pg_config(&config("db.example", true), "secret", None);
        let options = pg.get_options().expect("options");
        let value = |name: &str| -> u64 {
            options
                .split_whitespace()
                .find_map(|w| w.strip_prefix(&format!("{name}=")))
                .unwrap_or_else(|| panic!("{name} in {options}"))
                .trim_end_matches('s')
                .parse()
                .expect("a number")
        };
        let database_idle = value("tcp_keepalives_idle")
            + value("tcp_keepalives_interval") * value("tcp_keepalives_count");
        let server_idle = KEEPALIVES_IDLE.as_secs()
            + KEEPALIVES_INTERVAL.as_secs() * u64::from(KEEPALIVES_RETRIES);
        assert!(
            server_idle < database_idle,
            "{server_idle} < {database_idle}"
        );
        assert!(USER_TIMEOUT.as_secs() < value("tcp_user_timeout"));
        assert_eq!(pg.get_tcp_user_timeout(), Some(&USER_TIMEOUT));
    }

    /// Without TLS only where `tls = false` says so; a CA file is read as roots and nothing else.
    #[test]
    fn the_connection_requires_tls_unless_the_configuration_waives_it() {
        let pg = pg_config(&config("127.0.0.1", false), "secret", Some("s"));
        assert_eq!(pg.get_ssl_mode(), SslMode::Disable);
        assert_eq!(
            pg.get_options(),
            Some(format!("{SESSION_TIMEOUTS} -c search_path=s").as_str())
        );
        assert!(matches!(tls(&config("127.0.0.1", false)), Ok(Tls::Plain)));

        let dir = tempfile::tempdir().expect("tempdir");
        let mut with_ca = config("db.example", true);
        with_ca.ca_file = Some(dir.path().join("ca.pem"));
        let err = tls(&with_ca).map(|_| ()).expect_err("no file");
        assert!(err.contains("[database.postgres] ca_file"), "{err}");
        std::fs::write(dir.path().join("ca.pem"), "not a certificate").expect("write");
        let err = tls(&with_ca).map(|_| ()).expect_err("no certificate");
        assert!(err.contains("[database.postgres] ca_file"), "{err}");
    }

    /// The password comes from its file, which its owner and group alone may read; one that
    /// others may read or its group may write fails startup naming the key, before any
    /// connection is made.
    #[cfg(unix)]
    #[test]
    fn a_password_file_others_may_read_fails_startup_naming_it() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("password");
        std::fs::write(&path, "secret\n").expect("write");
        let mut named = config("192.0.2.1", true);
        named.password_file = path.clone();
        // Others may read it, or its group may write it.
        for mode in [0o644, 0o604, 0o660] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
            let err = Database::connect(&named, None)
                .map(|_| ())
                .expect_err("readable by others");
            assert!(
                err.contains("[database.postgres] password_file"),
                "{mode:o}: {err}"
            );
            assert!(err.contains(&path.display().to_string()), "{err}");
        }
        // Its group may read it, as an orchestrator's secret mount lets it: accepted.
        for mode in [0o640, 0o440, 0o400] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
            assert_eq!(
                crate::config::read_secret_file("[database.postgres] password_file", &path)
                    .expect("group read is allowed")
                    .as_str(),
                "secret"
            );
        }
    }

    /// A database that cannot be reached fails startup naming the host and the database.
    #[test]
    fn an_unreachable_database_fails_startup_naming_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("password");
        std::fs::write(&path, "secret").expect("write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        // A port nothing listens on: the listener is bound, its port read, and dropped.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .expect("a free port")
            .port();
        let mut gone = config("127.0.0.1", false);
        gone.port = port;
        gone.password_file = path;
        let err = Database::connect(&gone, None)
            .map(|_| ())
            .expect_err("nothing listens");
        assert!(
            err.contains(&format!("database fleet on 127.0.0.1:{port}")),
            "{err}"
        );
    }

    /// A listener that takes every connection and never answers: a database host that hangs.
    fn silent_listener() -> (std::net::TcpListener, u16) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let accepting = listener.try_clone().expect("clone");
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for stream in accepting.incoming() {
                // Kept open, read from never, answered never.
                held.push(stream);
            }
        });
        (listener, port)
    }

    /// A database that takes the connection and never answers fails startup within the bound of
    /// one call, naming it, rather than holding the Server forever.
    #[test]
    fn a_database_that_never_answers_fails_startup_within_the_bound() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("password");
        std::fs::write(&path, "secret").expect("write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        let (_listener, port) = silent_listener();
        let mut silent = config("127.0.0.1", false);
        silent.port = port;
        silent.password_file = path;
        let started = std::time::Instant::now();
        let err =
            Database::connect_within(&silent, None, Duration::from_millis(500), LockPolicy::ONCE)
                .map(|_| ())
                .expect_err("no answer");
        assert!(started.elapsed() < Duration::from_secs(5), "{err}");
        assert!(err.contains("no answer within 500 ms"), "{err}");
        assert!(
            err.contains(&format!("database fleet on 127.0.0.1:{port}")),
            "{err}"
        );
    }

    /// Forwards one connection between `client` and `server` until either ends, holding every
    /// byte back while `frozen` is set: a database, or the network to it, that stops answering.
    fn forward(
        client: std::net::TcpStream,
        server: std::net::TcpStream,
        frozen: &Arc<std::sync::atomic::AtomicBool>,
    ) {
        use std::io::{Read as _, Write as _};
        for (mut from, mut to) in [
            (
                client.try_clone().expect("clone"),
                server.try_clone().expect("clone"),
            ),
            (server, client),
        ] {
            let frozen = frozen.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 16 * 1024];
                loop {
                    let n = match from.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    while frozen.load(std::sync::atomic::Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    if to.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
                let _ = to.shutdown(std::net::Shutdown::Both);
            });
        }
    }

    /// A database that stops answering while the Server runs fails the one call that needs it
    /// within that call's bound, and the call after it as fast; the Server is held no longer.
    /// The database is reached through a proxy that is frozen mid-run.
    #[test]
    fn a_database_that_stops_answering_fails_the_call_within_the_bound() {
        let Some(test) = TestDatabase::named() else {
            return;
        };
        let proxy = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = proxy.local_addr().expect("addr").port();
        let frozen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let target = (test.config.host.clone(), test.config.port);
        std::thread::spawn({
            let frozen = frozen.clone();
            move || {
                for client in proxy.incoming().flatten() {
                    let server =
                        std::net::TcpStream::connect((target.0.as_str(), target.1)).expect("db");
                    forward(client, server, &frozen);
                }
            }
        });
        let mut through = test.config();
        through.port = port;
        let bound = Duration::from_secs(1);
        let database = Arc::new(
            Database::connect_within(&through, Some(&test.schema), bound, LockPolicy::ONCE)
                .expect("connect"),
        );
        database.apply_schema(schema::MIGRATIONS).expect("schema");
        let store = configs::PgConfigBackend::new(database.clone());
        crate::configs::ConfigBackend::load(&store).expect("answers while it answers");

        frozen.store(true, std::sync::atomic::Ordering::SeqCst);
        for _ in 0..2 {
            let started = std::time::Instant::now();
            let err = crate::configs::ConfigBackend::remove(&store, "base").expect_err("no answer");
            assert!(
                started.elapsed() < bound + Duration::from_secs(2),
                "{:?}: {err}",
                started.elapsed()
            );
            assert!(err.contains("no answer within 1000 ms"), "{err}");
        }
        frozen.store(false, std::sync::atomic::Ordering::SeqCst);
    }

    /// The CA `ca_name` and a certificate it signed for `names`, as PEM: (CA, certificate, key).
    fn signed_for(ca_name: &str, names: &[&str]) -> (String, String, String) {
        let ca_key = rcgen::KeyPair::generate().expect("key");
        let mut ca = rcgen::CertificateParams::default();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca.distinguished_name
            .push(rcgen::DnType::CommonName, ca_name);
        let ca_pem = ca.clone().self_signed(&ca_key).expect("ca").pem();
        let issuer = rcgen::Issuer::new(ca, ca_key);
        let key = rcgen::KeyPair::generate().expect("key");
        let names: Vec<String> = names.iter().map(ToString::to_string).collect();
        let certificate = rcgen::CertificateParams::new(names)
            .expect("params")
            .signed_by(&key, &issuer)
            .expect("certificate");
        (ca_pem, certificate.pem(), key.serialize_pem())
    }

    /// A listener that answers PostgreSQL's `SSLRequest` with `S` and then completes a TLS 1.3
    /// handshake with `certificate` — as far as a client's verification of the database reaches.
    /// What follows the handshake is not served. Answers its port, and whether a handshake was
    /// completed.
    fn tls_database(certificate: &str, key: &str) -> (u16, Arc<AtomicBool>) {
        use std::io::{Read as _, Write as _};
        let config = Arc::new(
            opamp::tls::server_builder()
                .with_no_client_auth()
                .with_single_cert(
                    opamp::tls::certificates(certificate.as_bytes()).expect("certificate"),
                    opamp::tls::private_key(key.as_bytes()).expect("key"),
                )
                .expect("server config"),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let completed = Arc::new(AtomicBool::new(false));
        let handshaken = completed.clone();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut request = [0u8; 8];
                // Length 8, then the SSLRequest code 80877103.
                if stream.read_exact(&mut request).is_err()
                    || request != [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f]
                {
                    continue;
                }
                if stream.write_all(b"S").is_err() {
                    continue;
                }
                let mut tls = rustls::ServerConnection::new(config.clone()).expect("connection");
                while tls.is_handshaking() {
                    if tls.complete_io(&mut stream).is_err() {
                        break;
                    }
                }
                if !tls.is_handshaking() {
                    handshaken.store(true, Ordering::SeqCst);
                }
            }
        });
        (port, completed)
    }

    /// The connection is what libpq calls `verify-full`: a database whose certificate a root of
    /// `ca_file` signed but that does not name `host`, or that names it but no root of
    /// `ca_file` signed, is refused before a password is sent; one that a root signed for `host`
    /// is accepted. Run against a listener that speaks the start of the
    /// protocol, so it needs no database.
    #[test]
    fn the_database_certificate_is_verified_against_its_root_and_its_host_name() {
        let dir = tempfile::tempdir().expect("tempdir");
        let password = dir.path().join("password");
        std::fs::write(&password, "secret").expect("write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&password, std::fs::Permissions::from_mode(0o600))
                .expect("chmod");
        }
        let attempt = |ca: &str, certificate: &str, key: &str| {
            let ca_file = dir.path().join(format!("ca-{}.pem", ca.len()));
            std::fs::write(&ca_file, ca).expect("write");
            let mut named = config("localhost", true);
            let (port, handshaken) = tls_database(certificate, key);
            named.port = port;
            named.password_file = password.clone();
            named.ca_file = Some(ca_file);
            let err =
                Database::connect_within(&named, None, Duration::from_secs(5), LockPolicy::ONCE)
                    .map(|_| ())
                    .expect_err("nothing serves past the handshake");
            (err, handshaken.load(Ordering::SeqCst))
        };

        let (ca, elsewhere, key) = signed_for("database CA", &["db.example"]);
        let (err, handshaken) = attempt(&ca, &elsewhere, &key);
        assert!(err.contains("not valid for name") && !handshaken, "{err}");

        let (_, local, key) = signed_for("database CA", &["localhost"]);
        let (other_ca, _, _) = signed_for("another CA", &["localhost"]);
        let (err, handshaken) = attempt(&other_ca, &local, &key);
        assert!(err.contains("UnknownIssuer") && !handshaken, "{err}");

        let (ca, local, key) = signed_for("database CA", &["localhost"]);
        let (err, handshaken) = attempt(&ca, &local, &key);
        assert!(
            handshaken,
            "a root that signed the host's name is accepted: {err}"
        );
    }

    /// A password file the Server accepts (owner-only), holding `secret`.
    fn password_file(dir: &Path, secret: &str) -> std::path::PathBuf {
        let path = dir.join(format!("password-{}", secret.len()));
        std::fs::write(&path, secret).expect("write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        path
    }

    /// A database that does not answer yet — the port refused, the name not resolving — is asked
    /// again until the wait has passed and then fails naming it; with no wait it is asked once. A
    /// certificate that does not verify, which asking again would not change, fails at once
    /// however long the wait. Needs no database.
    #[test]
    fn a_database_that_does_not_answer_yet_is_asked_again_until_the_wait_passes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let password = password_file(dir.path(), "secret");
        let wait = Duration::from_millis(700);
        let policy = LockPolicy {
            wait,
            exit_on_loss: false,
        };
        let attempt = |named: &PostgresConfig, policy: LockPolicy| {
            let started = std::time::Instant::now();
            let err = Database::connect_within(named, None, Duration::from_secs(5), policy)
                .map(|_| ())
                .expect_err("nothing answers");
            (err, started.elapsed())
        };

        // The port is refused: a listener bound and dropped leaves its port closed.
        let closed = std::net::TcpListener::bind("127.0.0.1:0")
            .expect("bind")
            .local_addr()
            .expect("addr")
            .port();
        let mut refused = config("127.0.0.1", false);
        refused.port = closed;
        refused.password_file = password.clone();
        let (err, took) = attempt(&refused, policy);
        assert!(err.contains("cannot reach the database fleet"), "{err}");
        assert!(took >= wait, "it asked again for the wait: {took:?}");
        let (_, once) = attempt(&refused, LockPolicy::ONCE);
        assert!(once < wait, "no wait is one attempt: {once:?}");

        // The name does not resolve (`.invalid` never does).
        let mut unresolved = config("db.invalid", true);
        unresolved.password_file = password.clone();
        let (err, took) = attempt(&unresolved, policy);
        assert!(err.contains("cannot reach the database fleet"), "{err}");
        assert!(took >= wait, "it asked again for the wait: {took:?}");

        // A certificate no root of `ca_file` signed: refused at once, the wait unused.
        let (_, local, key) = signed_for("database CA", &["localhost"]);
        let (other_ca, _, _) = signed_for("another CA", &["localhost"]);
        let ca_file = dir.path().join("other-ca.pem");
        std::fs::write(&ca_file, other_ca).expect("write");
        let mut unverified = config("localhost", true);
        unverified.port = tls_database(&local, &key).0;
        unverified.password_file = password;
        unverified.ca_file = Some(ca_file);
        let (err, took) = attempt(
            &unverified,
            LockPolicy {
                wait: Duration::from_secs(60),
                exit_on_loss: false,
            },
        );
        assert!(err.contains("UnknownIssuer"), "{err}");
        assert!(took < Duration::from_secs(5), "refused at once: {took:?}");
    }

    /// A database that accepts every connection and closes it once the lock is asked for: what a
    /// database that goes away mid-attempt looks like. Needs no database.
    fn database_that_closes_on_the_query() -> u16 {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                // The startup message: its length, then the rest of it.
                let mut length = [0u8; 4];
                if stream.read_exact(&mut length).is_err() {
                    continue;
                }
                let mut startup =
                    vec![0u8; (u32::from_be_bytes(length) as usize).saturating_sub(4)];
                if stream.read_exact(&mut startup).is_err() {
                    continue;
                }
                // AuthenticationOk, then ReadyForQuery.
                if stream
                    .write_all(b"R\0\0\0\x08\0\0\0\0Z\0\0\0\x05I")
                    .is_err()
                {
                    continue;
                }
                // The first bytes of the lock's query, then the connection ends.
                let mut query = [0u8; 1];
                let _ = stream.read(&mut query);
            }
        });
        port
    }

    /// The marker that makes [`ended_attempt_child`] run.
    const ENDED_ATTEMPT_CHILD: &str = "CLASSIS_TEST_ENDED_ATTEMPT_CHILD";

    /// A connection that ends while the lock is asked for is a failed attempt, asked again until
    /// the wait has passed, not a lost lock: the Server's own policy, which exits on a loss, does
    /// not exit. Run in a child process, which such an exit would end.
    #[test]
    fn a_connection_that_ends_while_the_lock_is_asked_for_is_asked_again() {
        let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "postgres::tests::ended_attempt_child",
                "--exact",
                "--nocapture",
            ])
            .env(ENDED_ATTEMPT_CHILD, "1")
            .output()
            .expect("run the child");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// The child of [`a_connection_that_ends_while_the_lock_is_asked_for_is_asked_again`]; it
    /// passes trivially when run by itself.
    #[test]
    fn ended_attempt_child() {
        if std::env::var_os(ENDED_ATTEMPT_CHILD).is_none() {
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let mut closing = config("127.0.0.1", false);
        closing.port = database_that_closes_on_the_query();
        closing.password_file = password_file(dir.path(), "secret");
        let wait = Duration::from_millis(700);
        let started = std::time::Instant::now();
        let err = Database::connect_within(
            &closing,
            None,
            Duration::from_secs(5),
            LockPolicy {
                wait,
                exit_on_loss: true,
            },
        )
        .map(|_| ())
        .expect_err("the lock is never taken");
        assert!(err.contains("cannot reach the database fleet"), "{err}");
        assert!(started.elapsed() >= wait, "it asked again for the wait");
    }

    /// A password the database refuses is no reason to ask again: startup fails at once, naming
    /// the refusal, however long the wait.
    #[test]
    fn a_refused_password_fails_startup_at_once() {
        let Some(test) = TestDatabase::named() else {
            return;
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let mut wrong = test.config();
        wrong.password_file = password_file(dir.path(), "not the password");
        let started = std::time::Instant::now();
        let err = Database::connect_within(
            &wrong,
            Some(&test.schema),
            Duration::from_secs(5),
            LockPolicy {
                wait: Duration::from_secs(60),
                exit_on_loss: false,
            },
        )
        .map(|_| ())
        .expect_err("the password is wrong");
        assert!(err.contains("28P01"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(5), "{err}");
    }

    /// What the tests of this module log, read back: the global subscriber of the test process,
    /// since the database logs from threads of its own runtime.
    fn logged() -> &'static std::sync::Mutex<Vec<u8>> {
        static LOG: std::sync::OnceLock<Arc<std::sync::Mutex<Vec<u8>>>> =
            std::sync::OnceLock::new();
        LOG.get_or_init(|| {
            let log = Arc::new(std::sync::Mutex::new(Vec::new()));
            let writer = log.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_writer(move || LogBuffer(writer.clone()))
                .with_ansi(false)
                .finish();
            let _ = tracing::subscriber::set_global_default(subscriber);
            log
        })
    }

    /// A `tracing` writer into a shared buffer.
    struct LogBuffer(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for LogBuffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("log").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A Server that finds the lock held asks again until it gets it, and gives up once the wait
    /// has passed; a failed attempt ends the wait at once.
    #[test]
    fn the_wait_for_the_lock_is_bounded_and_ends_with_the_lock() {
        let mut asked = 0;
        let got = retry_until(Duration::from_secs(5), Duration::from_millis(1), || {
            asked += 1;
            Ok((asked == 3).then_some(asked))
        });
        assert_eq!(got, Ok(Some(3)));

        let started = std::time::Instant::now();
        let mut asked = 0;
        let got = retry_until::<()>(Duration::from_millis(60), Duration::from_millis(10), || {
            asked += 1;
            Ok(None)
        });
        assert_eq!(got, Ok(None));
        assert!(asked > 1, "it asked again");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the wait is bounded"
        );

        let mut asked = 0;
        let got = retry_until::<()>(Duration::ZERO, Duration::from_secs(60), || {
            asked += 1;
            Ok(None)
        });
        assert_eq!((got, asked), (Ok(None), 1), "no wait is one attempt");

        let got = retry_until::<()>(Duration::from_secs(60), Duration::from_secs(60), || {
            Err("cannot reach".to_string())
        });
        assert_eq!(got, Err("cannot reach".to_string()));
    }

    /// A Server whose lock's connection ends while it runs notices: it logs why and refuses every
    /// call from then on, rather than writing on while a second Server may start. The session is
    /// ended from the database's side, as a restart or an operator
    /// would end it.
    #[test]
    fn a_server_that_loses_its_lock_logs_it_and_writes_nothing_more() {
        let Some(test) = TestDatabase::named() else {
            return;
        };
        let log = logged();
        let database = test.open();
        let store = configs::PgConfigBackend::new(database.clone());
        crate::configs::ConfigBackend::remove(&store, "base").expect("writes while it holds it");

        test.sql(&format!(
            "SELECT pg_terminate_backend({})",
            database.lock_pid
        ));
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !database.lost.load(Ordering::SeqCst) {
            assert!(
                std::time::Instant::now() < deadline,
                "the loss went unnoticed"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let err = crate::configs::ConfigBackend::remove(&store, "base").expect_err("refused");
        assert!(err.contains("lost its lock"), "{err}");
        assert!(err.contains(&test.config.dbname), "{err}");
        // The flag is set before the line is written, so the Server refuses at once; the line
        // follows on the watcher's thread.
        loop {
            let logged = String::from_utf8(log.lock().expect("log").clone()).expect("utf-8");
            if logged
                .lines()
                .any(|line| line.contains("ERROR") && line.contains("lost its lock"))
            {
                break;
            }
            assert!(std::time::Instant::now() < deadline, "{logged}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// A second Server against the same database fails startup naming it; once the first is
    /// gone, the lock is free again.
    #[test]
    fn a_second_server_against_the_same_database_fails_startup_naming_it() {
        let Some(test) = TestDatabase::named() else {
            return;
        };
        let first = test.open();
        let err = Database::open_in(&test.config(), Some(&test.schema))
            .map(|_| ())
            .expect_err("held by the first");
        assert!(
            err.contains(&format!("database {}", test.config.dbname)),
            "{err}"
        );
        assert!(err.contains("one Server per database"), "{err}");
        drop(first);
        // The lock goes with its session, which the server notices when the connection closes.
        let mut reopened = None;
        for _ in 0..50 {
            if let Ok(database) = Database::open_in(&test.config(), Some(&test.schema)) {
                reopened = Some(database);
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(reopened.is_some(), "the lock was not released");
    }

    /// The database is ready while the Server holds its lock and the database answers, and is not
    /// once the lock's connection is gone.
    #[test]
    fn the_database_is_ready_while_it_holds_its_lock() {
        let Some(test) = TestDatabase::named() else {
            return;
        };
        let database = test.open();
        database.ready().expect("ready");
        test.sql(&format!(
            "SELECT pg_terminate_backend({})",
            database.lock_pid
        ));
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while database.ready().is_ok() {
            assert!(std::time::Instant::now() < deadline, "still ready");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// A Server started while another holds the lock waits for it and takes it once the first is
    /// gone.
    #[test]
    fn a_server_waits_for_the_lock_the_one_it_replaces_releases() {
        let Some(test) = TestDatabase::named() else {
            return;
        };
        let first = test.open();
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(1));
            drop(first);
        });
        let policy = LockPolicy {
            wait: Duration::from_secs(30),
            exit_on_loss: false,
        };
        let second = Database::open_with(&test.config(), Some(&test.schema), policy);
        releaser.join().expect("releaser");
        assert!(second.is_ok(), "the lock was not taken within the wait");
    }

    /// The schema is applied at startup and recorded; a database one migration behind is migrated
    /// at startup; a database whose schema names an oldest Server above this one fails startup
    /// naming both versions and is left unchanged.
    #[test]
    fn the_server_applies_its_schema_and_refuses_a_newer_one() {
        let Some(test) = TestDatabase::named() else {
            return;
        };
        static BEHIND: &[schema::Migration] = &[schema::Migration {
            version: 1,
            oldest_server: "0.0.0",
            sql: "CREATE TABLE configurations (name text PRIMARY KEY)",
        }];
        static AHEAD: &[schema::Migration] = &[
            schema::Migration {
                version: 1,
                oldest_server: "0.0.0",
                sql: "CREATE TABLE configurations (name text PRIMARY KEY)",
            },
            schema::Migration {
                version: 2,
                oldest_server: "0.0.0",
                sql: "CREATE TABLE deployments (name text PRIMARY KEY)",
            },
        ];
        {
            let database = Database::connect(&test.config(), Some(&test.schema)).expect("connect");
            assert_eq!(database.apply_schema(BEHIND).expect("first").versions, [1]);
            assert_eq!(
                database.apply_schema(BEHIND).expect("again").versions,
                Vec::<i32>::new(),
                "nothing twice"
            );
            assert_eq!(
                database.apply_schema(AHEAD).expect("one behind").versions,
                [2],
                "the migration it had not seen"
            );
            assert_eq!(
                database.server_tables().expect("tables"),
                ["configurations", "deployments", "fleet_schema"]
            );
        }

        test.sql("INSERT INTO fleet_schema (version, oldest_server) VALUES (99, '999.0.0')");
        let before = test.rows("SELECT version, oldest_server FROM fleet_schema ORDER BY version");
        let err = Database::open_in(&test.config(), Some(&test.schema))
            .map(|_| ())
            .expect_err("a newer schema");
        assert!(err.contains("999.0.0"), "{err}");
        assert!(err.contains(schema::server_version()), "{err}");
        assert!(
            err.contains(&format!("database {}", test.config.dbname)),
            "{err}"
        );
        assert_eq!(
            test.rows("SELECT version, oldest_server FROM fleet_schema ORDER BY version"),
            before,
            "left unchanged"
        );
        assert_eq!(
            test.rows(
                "SELECT count(*) FROM information_schema.tables \
                 WHERE table_schema = current_schema() AND table_name = 'agents'"
            ),
            [[Some("0".to_string())]],
            "no migration of this Server was applied"
        );
    }

    /// The whole schema applies on an empty database, and every table it names is there.
    #[test]
    fn the_embedded_schema_applies_on_an_empty_database() {
        let Some(test) = TestDatabase::named() else {
            return;
        };
        let database = test.open();
        let mut tables = database.server_tables().expect("tables");
        tables.sort();
        let mut expected: Vec<String> = schema::TABLES.iter().map(ToString::to_string).collect();
        expected.sort();
        assert_eq!(tables, expected);
    }
}
