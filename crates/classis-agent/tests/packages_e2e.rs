//! Package delivery end to end: the real Server armed with a package store,
//! the real Client binary running a `command` Supervisor that consents to package updates — which
//! artifact it gets is the Server's choice, not this configuration's. The Client downloads the
//! offered artifact, verifies its content hash and Ed25519 signature, swaps it over the managed
//! binary, health-gates the restart, and reports `Installed` — visible in the fleet view. The
//! Package comes from an upload, or from a Package Repository the Server reads at startup.

mod common;

use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use classis_server::fleet::{AgentView, AppState, PackageOffering};
use classis_server::packages::{PackageStore, Platform};

/// Puts a Package into a ring aimed at the Agent type it is built for, with the artifact's signature
/// on the ring — where a signature lives — and hands back the ring's name. A Package
/// reaches nobody by itself, so a test that wants one delivered has to say which ring the host is
/// in, and a Client installs nothing unsigned.
fn ring_holding_signed(
    state: &classis_server::fleet::AppState,
    id: &classis_server::packages::PackageId,
    signature: Option<(&classis_server::packages::Platform, Vec<u8>)>,
) -> String {
    let deployments = state.deployment_store().expect("deployments are armed");
    let selector =
        std::collections::BTreeMap::from([("service.name".to_string(), id.agent_type.clone())]);
    deployments.put("stable", selector).expect("ring");
    // `replace`: a ring holds one Package per Agent type, so pointing it at another
    // version is a swap, which is exactly what a test walking through versions is doing.
    deployments
        .put_package("stable", id, true)
        .expect("package into the ring");
    // The signature is the entry's own.
    if let Some((platform, bytes)) = signature {
        state
            .packages()
            .expect("package delivery")
            .put_signature(id, platform, bytes)
            .expect("signature onto the entry");
    }
    "stable".to_string()
}

/// The Platform this test's Client will report about itself — an artifact stored for
/// any other one would not fit it, and would rightly never be offered. `std::env::consts` is the
/// same source the Client reports from, and the store canonicalises both the same way.
fn this_host() -> Platform {
    Platform::new(std::env::consts::OS, std::env::consts::ARCH).expect("this host has a platform")
}

struct ClientUnderTest(Child);

impl Drop for ClientUnderTest {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn wait_until<T>(what: &str, mut probe: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if let Some(value) = probe() {
            return value;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for {what}");
}

async fn spawn_server(
    store: PackageStore,
) -> (std::net::SocketAddr, Arc<AppState>, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let state = Arc::new(
        AppState::new(dir.path().join("fleet-configs"))
            .expect("configs")
            .with_packages(Some(
                PackageOffering::new(dir.path(), store).expect("deployments"),
            )),
    );
    let admission = common::Admission::new(dir.path());
    let app = admission.app(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    // The Client is a host of the Server's Space: the `state.json` of the state directory the
    // tests below name.
    admission
        .enrol(addr, &dir.path().join("client-state"))
        .await;
    (addr, state, dir)
}

fn spawn_client(config_path: &Path) -> ClientUnderTest {
    ClientUnderTest(
        Command::new(env!("CARGO_BIN_EXE_supervisor"))
            .env(
                classis_core::package::DEBUG_ROOT_ENV,
                common::package_root_file(
                    config_path.parent().expect("the configuration's directory"),
                ),
            )
            .arg("--config")
            .arg(config_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn the client"),
    )
}

/// Finds an Agent by the operator's name for it — `service.instance.name`, which is the
/// `[[supervisor]]` block's `name`. The block below is deliberately named something other than its
/// program, so looking up by `service.name` would find nothing: that attribute is the Agent type,
/// and with no `service_name` set it falls back to the program's file name.
fn view<'a>(agents: &'a [AgentView], name: &str) -> Option<&'a AgentView> {
    agents.iter().find(|a| a.service_instance_name == name)
}

/// Verifies: G-10
#[tokio::test]
async fn a_signed_package_is_downloaded_verified_swapped_and_reported_installed() {
    // The artifact is the stub binary itself — a real executable that stays up when swapped in.
    let artifact = std::fs::read(env!("CARGO_BIN_EXE_stub_agent")).expect("read stub");
    let signature = common::package_roots()
        .signer
        .sign(&classis_core::package::statement(
            "managed-agent",
            "2.0.0",
            &<sha2::Sha256 as sha2::Digest>::digest(&artifact),
        ));

    let store_dir = tempfile::tempdir().expect("store dir");
    let store = common::server_store(store_dir.path());
    // The Set's identity states the Agent type it is built for: the
    // Supervisor below names its program `managed-agent` and sets no `service_name`, so that file
    // name is the type it reports.
    let set =
        classis_server::packages::PackageId::new("managed-agent", "2.0.0").expect("package id");
    store.create(&set).expect("create package");
    store
        .put_entry(&set, &this_host(), artifact.clone())
        .expect("put entry");

    let (addr, state, dir) = spawn_server(store).await;
    installed_end_to_end(addr, &state, dir.path(), &set, Some(signature)).await;
}

/// The same with a Package Repository in place of the upload: another party wrote the artifact and
/// its manifest, the signature inside, into a directory, and the Server only reads it. The Client
/// still downloads the artifact from the Server, and from nowhere else. When the Server starts
/// again on a repository that no longer holds the Package, the Agent whose assignment pins it is
/// offered nothing: the Client keeps the version it runs and uninstalls nothing.
#[tokio::test]
async fn a_package_read_from_a_repository_is_installed_and_kept_once_the_repository_lacks_it() {
    let artifact = std::fs::read(env!("CARGO_BIN_EXE_stub_agent")).expect("read stub");
    let hash = <sha2::Sha256 as sha2::Digest>::digest(&artifact);
    let signature = common::package_roots()
        .signer
        .sign(&classis_core::package::statement(
            "managed-agent",
            "2.0.0",
            &hash,
        ));
    let root = tempfile::tempdir().expect("repository");
    std::fs::create_dir_all(root.path().join("blobs")).expect("blobs/");
    std::fs::create_dir_all(root.path().join("packages")).expect("packages/");
    std::fs::write(root.path().join("blobs").join(hex::encode(hash)), &artifact)
        .expect("write the blob");
    let host = this_host();
    let manifest = root.path().join("packages/managed-agent@2.0.0.json");
    std::fs::write(
        &manifest,
        serde_json::to_vec(&serde_json::json!({
            "agent_type": "managed-agent",
            "version": "2.0.0",
            "entries": [{
                "os": host.os,
                "arch": host.arch,
                "sha256": hex::encode(hash),
                "size": artifact.len(),
                "signature_hex": hex::encode(&signature),
            }],
        }))
        .expect("manifest"),
    )
    .expect("write the manifest");
    let set =
        classis_server::packages::PackageId::new("managed-agent", "2.0.0").expect("package id");

    let dir = tempfile::tempdir().expect("tempdir");
    let admission = common::Admission::new(dir.path());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let first = Served::start(
        dir.path(),
        repository_store(root.path()),
        &admission,
        listener,
    );
    let addr = first.addr;
    admission
        .enrol(addr, &dir.path().join("client-state"))
        .await;
    let installed = installed_end_to_end(addr, &first.state, dir.path(), &set, None).await;
    first.stop().await;

    // The repository no longer holds the Package, and the Server starts again on its records, at
    // the address the Client knows.
    std::fs::remove_file(&manifest).expect("remove the manifest");
    let listener = std::net::TcpListener::bind(addr).expect("bind the same address again");
    let second = Served::start(
        dir.path(),
        repository_store(root.path()),
        &admission,
        listener,
    );
    let reported = |state: &AppState| {
        view(&state.snapshot(), "myagent")
            .filter(|agent| agent.connected)
            .map(|agent| agent.sequence_num)
    };
    let back = wait_until("the Client to report to the Server started again", || {
        reported(&second.state)
    })
    .await;
    // Two reports later the Client has had the Server's answer to the first, which offers
    // nothing, and reported what it runs after it.
    wait_until("two more reports", || {
        reported(&second.state).filter(|now| *now >= back + 2)
    })
    .await;
    let snapshot = second.state.snapshot();
    let agent = view(&snapshot, "myagent").expect("the agent");
    assert_eq!(
        agent.assigned_package, "managed-agent@2.0.0",
        "still pinned"
    );
    let package = agent
        .packages
        .iter()
        .find(|p| p.name == "managed-agent")
        .expect("the package it reports");
    assert_eq!(
        (package.status.as_str(), package.version.as_str()),
        ("Installed", "2.0.0"),
        "the Agent keeps the version it runs"
    );
    assert_eq!(
        std::fs::read(&installed.managed).expect("the program is still there"),
        artifact,
        "the program is the one installed"
    );
    let record = std::fs::read_to_string(&installed.record).expect("the installation record");
    assert!(record.contains("2.0.0"), "nothing is uninstalled: {record}");
}

/// The package store on the Package Repository in `root`, its signatures checked up to the test
/// Package Roots, as the binary opens it.
fn repository_store(root: &Path) -> PackageStore {
    let repository =
        classis_server::repository::Repository::open(root).expect("open the repository");
    PackageStore::from_repository(
        repository.name(),
        repository.read().expect("read the repository"),
        Box::new(repository.blobs()),
    )
    .with_verifier(Box::new(common::server_verifier()))
}

/// A Server on the records under `dir` and on `store`, its Agent plane served on `listener` as the
/// binary serves it, until it is stopped: a second one on the same records and the same address is
/// the first one started again.
struct Served {
    addr: std::net::SocketAddr,
    state: Arc<AppState>,
    handle: opamp::server::listen::Handle,
    serving: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl Served {
    fn start(
        dir: &Path,
        store: PackageStore,
        admission: &common::Admission,
        listener: std::net::TcpListener,
    ) -> Served {
        let state = Arc::new(
            AppState::new(dir.join("fleet-configs"))
                .expect("configs")
                .with_packages(Some(PackageOffering::new(dir, store).expect("deployments"))),
        );
        let addr = listener.local_addr().expect("addr");
        let handle = opamp::server::listen::Handle::new();
        let serving = tokio::spawn(
            classis_server::listen::plane(listener, 64, handle.clone())
                .serve(admission.app(state.clone())),
        );
        Served {
            addr,
            state,
            handle,
            serving,
        }
    }

    /// Cuts every connection, the Agents' WebSocket sessions among them, and waits until the
    /// listener is closed.
    async fn stop(self) {
        self.handle.shutdown();
        self.serving
            .await
            .expect("the Server ends")
            .expect("the Server served");
    }
}

/// What an installation left for a test to look at: the managed program, the record of the
/// installation, and the running Client.
struct Installed {
    managed: std::path::PathBuf,
    record: std::path::PathBuf,
    _client: ClientUnderTest,
}

/// The real Client of the host enrolled under `dir`, on the Server at `addr` whose state is
/// `state`: the rollout act releases `set` — writing `signature` onto its entry first, when one
/// is given — and the Client downloads it, verifies it, swaps it in, and reports it `Installed`.
async fn installed_end_to_end(
    addr: std::net::SocketAddr,
    state: &AppState,
    dir: &Path,
    set: &classis_server::packages::PackageId,
    signature: Option<Vec<u8>>,
) -> Installed {
    // The managed binary starts as a copy of the stub, in the Supervisor's own `program/`
    // directory — which is what a bare `command` names, and what consents to the update.
    // The package swap replaces it there.
    let state_dir = dir.join("client-state");
    let program_dir = state_dir.join("supervisors/myagent/program");
    std::fs::create_dir_all(&program_dir).expect("create the program dir");
    let managed = program_dir.join("managed-agent");
    std::fs::copy(env!("CARGO_BIN_EXE_stub_agent"), &managed).expect("copy stub");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&managed, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    let marker = dir.join("marker");
    let toml = format!(
        concat!(
            "endpoint = \"ws://{addr}/v1/opamp\"\n",
            "state_dir = {state:?}\n",
            "heartbeat_interval_secs = 1\n\n",
            "[packages]\n",
            "[[supervisor]]\n",
            "type = \"command\"\n",
            "name = \"myagent\"\n",
            "apply_grace_secs = 1\n",
            "command = \"managed-agent\"\n",
            "args = [\"--touch\", {marker:?}]\n",
        ),
        addr = addr,
        state = state_dir.to_string_lossy(),
        marker = marker.to_string_lossy(),
    );
    let config_path = dir.join("supervisor.toml");
    std::fs::write(&config_path, toml).expect("write supervisor.toml");

    let client = spawn_client(&config_path);
    let host = this_host();

    // A saved Set reaches nobody: the rollout act releases it, retried until the
    // Agent has reported and can be assigned — which is the decision, not an accident of the
    // test.
    wait_until("the rollout act to reach the agent", || {
        state
            .rollout_deployment(&ring_holding_signed(
                state,
                set,
                signature.clone().map(|signature| (&host, signature)),
            ))
            .ok()
            .filter(|assigned| *assigned >= 1)
            .map(|_| ())
    })
    .await;

    // The Agent connects, is offered the package, downloads and verifies it, swaps the binary,
    // and reports Installed at the offered version.
    wait_until("the package to be reported Installed", || {
        let snapshot = state.snapshot();
        let agent = view(&snapshot, "myagent")?;
        // The wire name is the Agent type — the program's file name here, since
        // the block states no `service_name`, not the Supervisor's own name `myagent`.
        let package = agent.packages.iter().find(|p| p.name == "managed-agent")?;
        (package.status == "Installed" && package.version == "2.0.0").then_some(())
    })
    .await;

    // Name and type are the two things this block states separately, and they differ here: the
    // operator called the Supervisor `myagent`, its program is `managed-agent`, and with no
    // `service_name` set the program's file name is what the Agent reports as its type.
    let agent = view(&state.snapshot(), "myagent")
        .expect("the agent is found by the operator's name for it")
        .service_name
        .clone();
    assert_eq!(agent, "managed-agent");

    // The managed process ran the swapped-in binary (the marker exists) and the persisted record
    // survives — a restart is not re-offered the same package.
    assert!(marker.exists(), "the swapped binary ran");
    let record = state_dir.join("supervisors/myagent/installed-package.json");
    assert!(record.exists());
    Installed {
        managed,
        record,
        _client: client,
    }
}

/// The preflight, reached through the `command` kind's own configuration: `version_args`
/// is the arguments an operator has declared safe to invoke the program with, so they are also
/// what proves a *staged* program runs before the running one is stopped.
///
/// The stub is asked to exit non-zero on them — what a binary this host's libc cannot satisfy
/// does, with the dynamic linker's message in place of the stub's silence. The package must be
/// refused with that message and nothing may be recorded as installed. Without the wiring the
/// swap itself would be the first thing to try the new binary, and this would report `Installed`.
#[tokio::test]
async fn a_package_that_fails_the_configured_version_check_is_refused() {
    let artifact = std::fs::read(env!("CARGO_BIN_EXE_stub_agent")).expect("read stub");
    // Signed, as everything a Client installs is: the refusal under test is the version
    // check's, not the signature policy's.
    let signature = common::package_roots()
        .signer
        .sign(&classis_core::package::statement(
            "managed-agent",
            "2.0.0",
            &<sha2::Sha256 as sha2::Digest>::digest(&artifact),
        ));

    let store_dir = tempfile::tempdir().expect("store dir");
    let store = common::server_store(store_dir.path());
    let set =
        classis_server::packages::PackageId::new("managed-agent", "2.0.0").expect("package id");
    store.create(&set).expect("create package");
    store
        .put_entry(&set, &this_host(), artifact)
        .expect("put entry");

    let (addr, state, dir) = spawn_server(store).await;

    let state_dir = dir.path().join("client-state");
    let program_dir = state_dir.join("supervisors/myagent/program");
    std::fs::create_dir_all(&program_dir).expect("create the program dir");
    let managed = program_dir.join("managed-agent");
    std::fs::copy(env!("CARGO_BIN_EXE_stub_agent"), &managed).expect("copy stub");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&managed, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    let marker = dir.path().join("marker");
    // `--exit-code 1` is both the version check and the refusal: the same arguments the probe
    // already runs after every swap, failing the way an unrunnable build fails. The supervised
    // process itself is started with `--touch` and is untouched by any of it.
    let toml = format!(
        concat!(
            "endpoint = \"ws://{addr}/v1/opamp\"\n",
            "state_dir = {state:?}\n",
            "heartbeat_interval_secs = 1\n\n",
            "[packages]\n",
            "[[supervisor]]\n",
            "type = \"command\"\n",
            "name = \"myagent\"\n",
            "apply_grace_secs = 1\n",
            "command = \"managed-agent\"\n",
            "args = [\"--touch\", {marker:?}]\n",
            "version_args = [\"--exit-code\", \"1\"]\n",
        ),
        addr = addr,
        state = state_dir.to_string_lossy(),
        marker = marker.to_string_lossy(),
    );
    let config_path = dir.path().join("supervisor.toml");
    std::fs::write(&config_path, toml).expect("write supervisor.toml");

    let _client = spawn_client(&config_path);

    wait_until("the rollout act to reach the agent", || {
        state
            .rollout_deployment(&ring_holding_signed(
                &state,
                &set,
                Some((&this_host(), signature.clone())),
            ))
            .ok()
            .filter(|assigned| *assigned >= 1)
            .map(|_| ())
    })
    .await;

    let error = wait_until("the package to be reported InstallFailed", || {
        let snapshot = state.snapshot();
        let agent = view(&snapshot, "myagent")?;
        // The wire name is the Agent type — the program's file name here, since
        // the block states no `service_name`, not the Supervisor's own name `myagent`.
        let package = agent.packages.iter().find(|p| p.name == "managed-agent")?;
        (package.status == "InstallFailed").then(|| package.error.clone())
    })
    .await;

    // The refusal carries what the program said rather than an exit status: a real one names the
    // library or the symbol version, which is the whole reason the check runs the program at all.
    assert!(
        error.contains("does not run on this host"),
        "the refusal names the preflight: {error:?}"
    );

    // Nothing was installed, and the process the operator configured ran throughout.
    assert!(
        !state_dir
            .join("supervisors/myagent/installed-package.json")
            .exists(),
        "a refused package records no installation"
    );
    assert!(marker.exists(), "the configured process kept running");
}
