//! The Classis Server: the control plane that tells Agents which
//! configuration they should run and records what they report back.
//!
//! A library crate so integration tests can assemble the exact router the binary serves.

#![forbid(unsafe_code)]

#[cfg(unix)]
pub mod admin;
pub mod agent_rate;
pub mod agent_store;
pub mod api;
pub mod blobs;
pub mod bridge;
pub mod client_store;
pub mod clock;
pub mod config;
pub mod configs;
pub mod credentials;
pub mod deployments;
pub mod enrolment;
pub mod fleet;
pub mod fs;
pub mod labels;
pub mod listen;
pub mod migrate;
pub mod packages;
pub mod postgres;
pub mod repository;
pub mod s3;
pub mod space_store;
pub mod spaces;
pub mod throttle;
pub mod transport;

use std::sync::Arc;

use axum::Router;

use deployments::DeploymentStore;
use fleet::{AppState, PackageOffering};
use fs::{
    FsAgentStore, FsBlobStore, FsClientStore, FsConfigBackend, FsDeploymentBackend,
    FsPackageBackend, FsSpaceStore,
};

/// Where the Server keeps its records: files under `data_dir`, or one
/// PostgreSQL database. The composition root asks it for each port's adapter, so the rest of the
/// Server names the ports alone.
pub enum Records {
    /// One file per record under this `data_dir`.
    Files(std::path::PathBuf),
    /// One PostgreSQL database, held by this Server alone.
    Postgres(Arc<postgres::Database>),
}

impl Records {
    /// Opens the store `[database]` chooses: the data directory, its layout created owner-only
    /// and checked, and with PostgreSQL the database, its lock taken and its schema applied.
    ///
    /// # Errors
    /// Returns an error naming the path or the key when the data directory or the database cannot
    /// be opened.
    pub fn open(config: &config::ServerConfig) -> Result<Self, String> {
        match config.database.postgres() {
            None => {
                fs::open_data_dir(&config.data_dir, config.filesystem_blobs())?;
                Ok(Records::Files(config.data_dir.clone()))
            }
            Some(database) => {
                fs::open_data_dir_beside_database(&config.data_dir, config.filesystem_blobs())?;
                Ok(Records::Postgres(postgres::Database::open(database)?))
            }
        }
    }

    /// The Agent records.
    ///
    /// # Errors
    /// Returns an error when the filesystem adapter's directory cannot be created.
    pub fn agents(&self) -> Result<Box<dyn agent_store::AgentStore>, String> {
        Ok(match self {
            Records::Files(dir) => Box::new(FsAgentStore::open(dir)?),
            Records::Postgres(db) => Box::new(postgres::agents::PgAgentStore::new(db.clone())),
        })
    }

    /// The Configurations.
    ///
    /// # Errors
    /// As [`agents`](Self::agents).
    pub fn configs(&self) -> Result<Box<dyn configs::ConfigBackend>, String> {
        Ok(match self {
            Records::Files(dir) => Box::new(FsConfigBackend::open(dir)?),
            Records::Postgres(db) => Box::new(postgres::configs::PgConfigBackend::new(db.clone())),
        })
    }

    /// The Deployments.
    ///
    /// # Errors
    /// As [`agents`](Self::agents).
    pub fn deployments(&self) -> Result<Box<dyn deployments::DeploymentBackend>, String> {
        Ok(match self {
            Records::Files(dir) => Box::new(FsDeploymentBackend::open(dir)?),
            Records::Postgres(db) => {
                Box::new(postgres::deployments::PgDeploymentBackend::new(db.clone()))
            }
        })
    }

    /// The Package records.
    ///
    /// # Errors
    /// As [`agents`](Self::agents).
    pub fn packages(&self) -> Result<Box<dyn packages::PackageBackend>, String> {
        Ok(match self {
            Records::Files(dir) => Box::new(FsPackageBackend::open(dir)?),
            Records::Postgres(db) => {
                Box::new(postgres::packages::PgPackageBackend::new(db.clone()))
            }
        })
    }

    /// The Spaces and their enrolment keys; [`spaces::Spaces`] is the
    /// service over them.
    ///
    /// # Errors
    /// As [`agents`](Self::agents), and when a Space's file does not parse.
    pub fn spaces(&self) -> Result<Box<dyn space_store::SpaceStore>, String> {
        Ok(match self {
            Records::Files(dir) => Box::new(FsSpaceStore::open(dir)?),
            Records::Postgres(db) => Box::new(postgres::spaces::PgSpaceStore::new(db.clone())),
        })
    }

    /// The OAuth clients, their secret hashes and their active tokens.
    ///
    /// # Errors
    /// As [`agents`](Self::agents), and when a client's file does not parse.
    pub fn clients(&self) -> Result<Box<dyn client_store::ClientStore>, String> {
        Ok(match self {
            Records::Files(dir) => Box::new(FsClientStore::open(dir)?),
            Records::Postgres(db) => Box::new(postgres::clients::PgClientStore::new(db.clone())),
        })
    }
}

/// The default wiring of the fleet's state to its storage adapters: it lives here, in
/// the composition root, so the fleet logic names the port — [`AgentStore`](agent_store::AgentStore)
/// — and never the filesystem behind it.
impl AppState {
    /// Builds the state on the default storage adapters in the data directory `data_dir`
    /// — one JSON file per Agent, its labels inside, under `agents/`, and one per
    /// Configuration under `configurations/` — restoring every persisted Configuration and Agent
    /// record. A store that cannot be opened (or holds an unparsable file) fails startup loudly.
    ///
    /// # Errors
    /// Returns an error when a store cannot be opened or holds an unparsable record.
    pub fn new(data_dir: std::path::PathBuf) -> Result<Self, String> {
        let agents = FsAgentStore::open(&data_dir)?;
        let configs = FsConfigBackend::open(&data_dir)?;
        Self::with_stores(
            Box::new(agents),
            Box::new(configs),
            Box::new(clock::SystemClock),
        )
    }

    /// Builds the state on the adapters of `records`, restoring every persisted
    /// Configuration and Agent record.
    ///
    /// # Errors
    /// Returns an error when a store cannot be opened or holds a record that does not decode.
    pub fn on(records: &Records) -> Result<Self, String> {
        Self::with_stores(
            records.agents()?,
            records.configs()?,
            Box::new(clock::SystemClock),
        )
    }
}

/// The default wiring of the package store to its filesystem adapter.
impl packages::PackageStore {
    /// Opens the store in the data directory `data_dir`, loading every persisted Package.
    ///
    /// # Errors
    /// Returns an error when the store cannot be opened, or a Package in it cannot be read, does
    /// not match its recorded hash, or is in a layout this Server does not write.
    pub fn open(data_dir: std::path::PathBuf) -> Result<Self, String> {
        Self::with_backend(
            Box::new(FsPackageBackend::open(&data_dir)?),
            Box::new(FsBlobStore::open(&data_dir)?),
        )
    }

    /// Opens the store in the data directory `data_dir` with the artifacts in the store `[blobs]`
    /// chooses: the filesystem as [`open`](Self::open) does, or the bucket of
    /// `[blobs.s3]`. On the bucket, a referenced artifact it lacks and `data_dir/blobs/` holds is
    /// copied into it first.
    ///
    /// # Errors
    /// Returns an error when the store cannot be opened, as [`open`](Self::open) does, when the
    /// bucket cannot be reached or listed, or when an artifact to copy does not match its name.
    pub fn open_with(
        data_dir: std::path::PathBuf,
        blobs: &config::BlobsConfig,
    ) -> Result<Self, String> {
        Self::open_on(&Records::Files(data_dir.clone()), &data_dir, blobs)
    }

    /// [`open_with`](Self::open_with), the Package records in `records` and the bytes
    /// in the store `[blobs]` chooses, the filesystem's under `data_dir`.
    ///
    /// # Errors
    /// As [`open_with`](Self::open_with).
    pub fn open_on(
        records: &Records,
        data_dir: &std::path::Path,
        blobs: &config::BlobsConfig,
    ) -> Result<Self, String> {
        let backend = records.packages()?;
        let Some(bucket) = blobs.s3() else {
            return Self::with_backend(backend, Box::new(FsBlobStore::open(data_dir)?));
        };
        let store = s3::S3BlobStore::open(bucket)?;
        let referenced: Vec<String> = backend
            .load()?
            .iter()
            .flat_map(|package| package.entries.values())
            .map(|entry| hex::encode(&entry.content_hash))
            .collect();
        s3::copy_from_filesystem(
            &data_dir.join(fs::BLOBS),
            referenced.iter().map(String::as_str),
            &store,
        )?;
        Self::with_backend(backend, Box::new(store))
    }

    /// Opens the store on the Package Repository `repository` names, read once, here. The records
    /// hold no Package of their own then, and one they hold stops the startup naming it rather
    /// than being hidden. The store is armed with no verifier yet, as from a backend.
    ///
    /// # Errors
    /// Returns an error when the records hold a Package, or when the repository has no path, does
    /// not exist, or cannot be listed.
    pub fn on_repository(
        records: &Records,
        repository: &config::RepositoryConfig,
    ) -> Result<Self, String> {
        let uploaded = records.packages()?.load()?;
        if !uploaded.is_empty() {
            let named: Vec<String> = uploaded.iter().map(|p| p.id.to_string()).collect();
            return Err(format!(
                "the records hold uploaded Packages ({}), and [packages.repository] is set — \
                 with a Package Repository the Server reads no Package from its records; move \
                 them into the repository and out of the records, as \"Moving uploaded \
                 Packages into a Package Repository\" in the Server manual says, and start the \
                 Server again",
                named.join(", ")
            ));
        }
        let repository = repository::Repository::open(repository.path()?)?;
        let packages = repository.read()?;
        tracing::info!(
            repository = %repository.name(),
            packages = packages.len(),
            "read the Packages from the Package Repository, which the Server does not write"
        );
        Ok(Self::from_repository(
            repository.name(),
            packages,
            Box::new(repository.blobs()),
        ))
    }
}

/// The default wiring of the package offering to the Deployments' filesystem adapter.
impl PackageOffering {
    /// Arms the **Deployments** beside the package store, from `deployments/` in the data
    /// directory `data_dir`.
    ///
    /// # Errors
    /// Returns an error when the Deployments cannot be opened or one of them cannot be read.
    pub fn new(data_dir: &std::path::Path, store: packages::PackageStore) -> Result<Self, String> {
        let backend = FsDeploymentBackend::open(data_dir)?;
        let deployments = DeploymentStore::open(Box::new(backend))?;
        Ok(Self::with_deployments(store, deployments))
    }

    /// Arms the Deployments of `records` beside the package store.
    ///
    /// # Errors
    /// Returns an error when the Deployments cannot be opened or one of them does not decode.
    pub fn on(records: &Records, store: packages::PackageStore) -> Result<Self, String> {
        let deployments = DeploymentStore::open(records.deployments()?)?;
        Ok(Self::with_deployments(store, deployments))
    }
}

/// The **Agent plane**: the OpAMP endpoint and the package download route beside it,
/// the routes that enrol a host and issue its token, the routes a host installs the Client from
/// before it has one, and the bearer admission that guards the first two, with the back-off round
/// all of them.
///
/// The download lives here rather than with the rest of `/api/v1` because the split between the
/// two planes is by *audience*, not by path: this route is the one an Agent calls, and its
/// `download_url` is resolved against the Agent's own endpoint.
///
/// The plane never fails open: it is built from an [`Enrolment`](enrolment::Enrolment) or not at
/// all, and every request to the OpAMP endpoint or the download route is admitted by its Bearer
/// credential. What stands outside that admission answers only by what it carries — an enrolment
/// key, a client secret — or by nothing at all, which is the install routes: a host that has not
/// enrolled yet has no token, and they give out only what this build fixes. They are no cheaper to
/// serve than a package download, so they draw on the same rate limit — with no token to name a
/// host, on the bucket of the peer address.
pub fn agent_app(state: Arc<AppState>, enrolment: Arc<enrolment::Enrolment>) -> Router {
    // `/v1/enrol`, `/v1/token` and the install routes authenticate by what they carry (a key, a
    // client secret) or by nothing, so they are not behind bearer admission; the back-off round all
    // of them counts the refusals.
    let install_rate = state.agent_rate().cloned();
    let routes = transport::admit(agent_routes(state.clone()), enrolment.clone())
        .route(
            enrolment::ENROL_PATH,
            oauth_registration::server::endpoint(enrolment.clone(), enrolment::REALM)
                .expect("the realm is a valid header value"),
        )
        .route(
            enrolment::TOKEN_PATH,
            oauth_token::server::endpoint(enrolment.clone(), enrolment.lifetime()),
        )
        .merge(transport::limit_downloads(
            api::install_router(state),
            install_rate,
        ));
    transport::back_off(routes, enrolment.throttle().clone())
}

/// What bearer admission guards: the OpAMP endpoint and the package download.
fn agent_routes(state: Arc<AppState>) -> Router {
    let downloads = transport::limit_downloads(
        api::download_router(state.clone()),
        state.agent_rate().cloned(),
    );
    transport::router(state).merge(downloads)
}

/// **For tests only.** The Agent plane without its admission layer — what a route mounted by
/// mistake would serve, for the tests that prove it serves nothing: every OpAMP request is refused
/// and every download answered `404`.
///
/// It exists only under the `test-support` feature, which `classis-server` enables for its own
/// tests alone, through a dev-dependency on itself: a build of the Server binary does not contain
/// it.
#[cfg(feature = "test-support")]
pub fn agent_app_unadmitted_for_tests(state: Arc<AppState>) -> Router {
    agent_routes(state)
}

/// **For tests only.** The Agent plane with every request arriving as `host`: what admission hands
/// the handlers once a token names a host, a WebSocket session's watch included (one no token
/// replacement ends), for the tests that are about what the plane does by the host and not by how
/// it was admitted. Under the same feature, and absent from the Server binary alike.
#[cfg(feature = "test-support")]
pub fn agent_app_admitted_as_for_tests(state: Arc<AppState>, host: &str) -> Router {
    agent_app_admitted_in_space_for_tests(state, host, TEST_SPACE)
}

/// The Space of a host that [`agent_app_admitted_as_for_tests`] admits.
#[cfg(feature = "test-support")]
pub const TEST_SPACE: &str = "lab";

/// **For tests only.** [`agent_app_admitted_as_for_tests`] for a host of the Space `space`.
#[cfg(feature = "test-support")]
pub fn agent_app_admitted_in_space_for_tests(
    state: Arc<AppState>,
    host: &str,
    space: &str,
) -> Router {
    let proofs = transport::Proofs {
        host: host.to_string(),
        space: space.to_string(),
    };
    agent_routes(state)
        .layer(axum::Extension(proofs))
        .layer(axum::Extension(enrolment::SessionWatch::never_replaced()))
}

/// Serves the Agent plane `router` under `base_path`, the path the proxy in front of the Server
/// publishes it under, so that the proxy forwards the path as it is. Empty leaves the plane at the
/// root. The Operator plane is a listener of its own and does not move.
///
/// # Panics
/// Panics when `base_path` is `/` or ends with `/`, which `config::ServerConfig` refuses at load.
pub fn under_base_path(router: Router, base_path: &str) -> Router {
    if base_path.is_empty() {
        router
    } else {
        Router::new().nest(base_path, router)
    }
}

/// The **Operator plane**: the REST API, its OpenAPI document and docs page, and the
/// bundled UI — on their own listener, guarded as a whole by `[rest.auth]` when one is configured.
/// Without it the plane is open, which is what its loopback default is for.
pub fn operator_app(state: Arc<AppState>, auth: Option<api::OperatorAuth>) -> Router {
    api::router(state, auth)
}
