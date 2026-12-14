//! A Server that reads its Packages from a Package Repository: it lists and offers them as it does
//! uploaded ones and serves their downloads from the directory, refuses every write to them
//! through the REST API, holds a Package that a Deployment holds and the directory does not as
//! missing, and never starts beside `[blobs]`, without a directory, or beside records that hold an
//! uploaded Package.

mod support;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use classis_server::config::{RepositoryConfig, RootsVerifier};
use classis_server::fleet::{AppState, PackageOffering};
use classis_server::packages::PackageStore;
use classis_server::repository::Repository;
use opamp::proto::{
    AgentCapabilities, AgentToServer, PackageStatus, PackageStatusEnum, PackageStatuses,
    ServerCapabilities, ServerToAgent,
};
use opamp::uid::InstanceUid;
use prost::Message as _;
use sha2::{Digest, Sha256};
use support::{full_report, TestServer};

const PROTOBUF: &str = "application/x-protobuf";

/// Writes `bytes` at `key` under `root`, as the party that writes the repository does.
fn put(root: &Path, key: &str, bytes: &[u8]) {
    let path = root.join(key);
    std::fs::create_dir_all(path.parent().expect("a key has a directory"))
        .expect("create the directory");
    std::fs::write(&path, bytes).expect("write");
}

/// Publishes the Package `agent_type@version`, signed by the test Package Signer for each of
/// `platforms`: its Blobs first, its manifest last.
fn publish_as(root: &Path, agent_type: &str, version: &str, platforms: &[(&str, &str, &[u8])]) {
    let mut entries = Vec::new();
    for (os, arch, artifact) in platforms {
        let hash = Sha256::digest(artifact);
        put(root, &format!("blobs/{}", hex::encode(hash)), artifact);
        entries.push(serde_json::json!({
            "os": os,
            "arch": arch,
            "sha256": hex::encode(hash),
            "size": artifact.len(),
            "signature_hex": support::signature_hex(agent_type, version, &hash),
        }));
    }
    let manifest = serde_json::json!({
        "agent_type": agent_type,
        "version": version,
        "entries": entries,
    });
    put(
        root,
        &format!("packages/{agent_type}@{version}.json"),
        &serde_json::to_vec_pretty(&manifest).expect("manifest"),
    );
}

/// Publishes one Package of the test fleet's Agent type.
fn publish(root: &Path, version: &str, platforms: &[(&str, &str, &[u8])]) {
    publish_as(root, support::AGENT_TYPE, version, platforms);
}

/// The package store on the repository in `root`, its signatures checked up to the test Root, as
/// the binary opens it.
fn store_on(root: &Path) -> PackageStore {
    let repository = Repository::open(root).expect("open the repository");
    PackageStore::from_repository(
        repository.name(),
        repository.read().expect("read the repository"),
        Box::new(repository.blobs()),
    )
    .with_verifier(Box::new(RootsVerifier::new(support::test_root().0.roots())))
}

/// The fleet's state on the records in `records`, with the Packages of the repository in `root`.
fn state_on(records: &Path, root: &Path) -> Arc<AppState> {
    Arc::new(
        AppState::new(records.join("fleet-configs"))
            .expect("configs")
            .with_packages(Some(
                PackageOffering::new(records, store_on(root)).expect("deployments"),
            )),
    )
}

/// A Server on the repository in `root`, with records of its own.
async fn spawn_on(root: &Path) -> TestServer {
    let dir = tempfile::tempdir().expect("tempdir");
    let (addr, rest_addr, state) = serve_on(dir.path(), root).await;
    TestServer {
        addr,
        rest_addr,
        state,
        _dir: dir,
    }
}

/// A Server on the records in `records` and the repository in `root`, as one starts on them: a
/// second one on the same records is the first one started again.
async fn serve_on(
    records: &Path,
    root: &Path,
) -> (std::net::SocketAddr, std::net::SocketAddr, Arc<AppState>) {
    opamp::tls::install_ring_provider();
    let state = state_on(records, root);
    let (addr, rest_addr) = support::serve(state.clone()).await;
    (addr, rest_addr, state)
}

async fn exchange(addr: std::net::SocketAddr, msg: &AgentToServer) -> ServerToAgent {
    let response = reqwest::Client::new()
        .post(format!("http://{addr}/v1/opamp"))
        .header("content-type", PROTOBUF)
        .body(msg.encode_to_vec())
        .send()
        .await
        .expect("post");
    assert_eq!(response.status(), 200);
    ServerToAgent::decode(response.bytes().await.expect("body").as_ref()).expect("decode")
}

/// A report of the one test Agent, which accepts packages, with what it says it has installed.
fn agent_report(uid: &InstanceUid, sequence_num: u64, installed: Option<&[u8]>) -> AgentToServer {
    let mut report = full_report(uid, "collector", sequence_num);
    report.capabilities |= AgentCapabilities::AcceptsPackages as u64
        | AgentCapabilities::ReportsPackageStatuses as u64;
    if let Some(hash) = installed {
        report.package_statuses = Some(PackageStatuses {
            packages: [(
                support::AGENT_TYPE.to_string(),
                PackageStatus {
                    name: support::AGENT_TYPE.to_string(),
                    agent_has_version: "1.0.0".to_string(),
                    status: PackageStatusEnum::Installed as i32,
                    ..Default::default()
                },
            )]
            .into(),
            server_provided_all_packages_hash: hash.to_vec(),
            error_message: String::new(),
        });
    }
    report
}

/// The download of the test Package `version` for linux/amd64 on the Agent plane `addr`.
fn download(addr: std::net::SocketAddr, version: &str) -> String {
    format!(
        "http://{addr}/api/v1/packages/{}/{version}/file?os=linux&arch=amd64",
        support::AGENT_TYPE
    )
}

/// Aims the Deployment `stable` at the test fleet's Agent type, puts the test Package `version`
/// into it, and rolls it out through the REST API of `rest_addr`.
async fn roll_out(rest_addr: std::net::SocketAddr, version: &str) {
    let client = reqwest::Client::new();
    let deployment = format!("http://{rest_addr}/api/v1/deployments/stable");
    let aimed = client
        .put(&deployment)
        .json(&serde_json::json!({ "selector": { "service.name": support::AGENT_TYPE } }))
        .send()
        .await
        .expect("put the deployment");
    assert_eq!(aimed.status(), 200);
    let held = client
        .put(format!(
            "{deployment}/packages/{}/{version}",
            support::AGENT_TYPE
        ))
        .send()
        .await
        .expect("put the package");
    assert_eq!(held.status(), 200);
    let rolled = client
        .post(format!("{deployment}/rollout"))
        .send()
        .await
        .expect("roll out");
    assert_eq!(rolled.status(), 200);
}

async fn get_json(url: String) -> serde_json::Value {
    reqwest::get(url)
        .await
        .expect("get")
        .json()
        .await
        .expect("json")
}

/// Every file under `root` with its bytes: what the repository holds.
fn tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).expect("read dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                dirs.push(path);
            } else {
                let key = path.strip_prefix(root).expect("under root");
                files.insert(
                    key.display().to_string(),
                    std::fs::read(&path).expect("read"),
                );
            }
        }
    }
    files
}

/// A signed Package for two platforms is listed with both entries valid and offered, and its
/// download is the Blob of the directory: the Server keeps no artifact of its own.
#[tokio::test]
async fn a_server_on_a_repository_lists_its_packages_and_serves_their_downloads() {
    let root = tempfile::tempdir().expect("repository");
    publish(
        root.path(),
        "1.0.0",
        &[
            ("linux", "amd64", b"linux build"),
            ("windows", "amd64", b"windows build"),
        ],
    );
    let server = spawn_on(root.path()).await;

    let listed = get_json(format!("http://{}/api/v1/packages", server.rest_addr)).await;
    let packages = listed.as_array().expect("a list");
    assert_eq!(packages.len(), 1, "{listed}");
    assert_eq!(packages[0]["version"], "1.0.0", "{listed}");
    let states: Vec<(String, String)> = packages[0]["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .map(|entry| {
            (
                format!(
                    "{}/{}",
                    entry["os"].as_str().expect("os"),
                    entry["arch"].as_str().expect("arch")
                ),
                entry["signature_state"]
                    .as_str()
                    .expect("state")
                    .to_string(),
            )
        })
        .collect();
    assert_eq!(
        states,
        vec![
            ("linux/amd64".to_string(), "valid".to_string()),
            ("windows/amd64".to_string(), "valid".to_string()),
        ]
    );

    let uid = InstanceUid::default();
    let reply = exchange(server.addr, &agent_report(&uid, 1, None)).await;
    assert_ne!(
        reply.capabilities & ServerCapabilities::OffersPackages as u64,
        0,
        "the Server declares OffersPackages"
    );
    roll_out(server.rest_addr, "1.0.0").await;
    let offer = exchange(server.addr, &agent_report(&uid, 2, None))
        .await
        .packages_available
        .expect("an offer");
    assert!(
        offer.packages.contains_key(support::AGENT_TYPE),
        "{offer:?}"
    );
    let downloaded = reqwest::get(download(server.addr, "1.0.0"))
        .await
        .expect("download");
    assert_eq!(downloaded.status(), 200);
    assert_eq!(
        downloaded.bytes().await.expect("bytes").as_ref(),
        b"linux build"
    );
    assert!(
        !server._dir.path().join("blobs").exists(),
        "the Server keeps no artifact of its own"
    );
}

/// The Client archive of this release, written into the repository, is what the install route
/// serves: a host installs the Client from the directory too.
#[tokio::test]
async fn the_install_route_serves_the_client_archive_from_the_repository() {
    let release = classis_core::version::identity(classis_core::version::current())
        .expect("this build's version identifies a release")
        .to_string();
    let root = tempfile::tempdir().expect("repository");
    publish_as(
        root.path(),
        "supervisor",
        &release,
        &[("linux", "amd64", b"the client archive")],
    );
    let dir = tempfile::tempdir().expect("tempdir");
    let state = state_on(dir.path(), root.path());
    let data_dir = dir.path().join("admission");
    classis_server::fs::open_data_dir(&data_dir, true).expect("the data directory");
    let clock: Arc<dyn classis_server::fleet::Clock> = Arc::new(classis_server::clock::SystemClock);
    let enrolment = classis_server::enrolment::Enrolment::on(
        &classis_server::Records::Files(data_dir),
        oauth_token::server::Lifetime::Never,
        clock.clone(),
        Arc::new(classis_server::throttle::Throttle::new(
            classis_server::throttle::Limits::default(),
            clock,
        )),
    )
    .expect("the enrolment");
    let (addr, _) = support::serve_enrolled(state, Arc::new(enrolment), None).await;

    let archive = reqwest::get(format!("http://{addr}/v1/install/linux/amd64"))
        .await
        .expect("install");
    assert_eq!(archive.status(), 200);
    assert_eq!(
        archive.bytes().await.expect("bytes").as_ref(),
        b"the client archive"
    );
}

/// Every REST write to a Package, an entry or a signature is a `409` naming the repository, and
/// the repository is as its writer left it.
#[tokio::test]
async fn every_write_to_a_package_is_refused_naming_the_repository() {
    let root = tempfile::tempdir().expect("repository");
    publish(root.path(), "1.0.0", &[("linux", "amd64", b"linux build")]);
    let before = tree(root.path());
    let server = spawn_on(root.path()).await;
    // A Package an Agent's assignment pins is refused as the repository's too, not as pinned.
    let uid = InstanceUid::default();
    exchange(server.addr, &agent_report(&uid, 1, None)).await;
    roll_out(server.rest_addr, "1.0.0").await;

    let base = format!(
        "http://{}/api/v1/packages/{}",
        server.rest_addr,
        support::AGENT_TYPE
    );
    let signature = serde_json::json!({
        "signature": support::signature_hex(
            support::AGENT_TYPE,
            "1.0.0",
            &Sha256::digest(b"linux build"),
        ),
    });
    let client = reqwest::Client::new();
    let requests = [
        (
            "create a Package",
            client
                .put(format!("{base}/2.0.0"))
                .json(&serde_json::json!({})),
        ),
        (
            "create a Package it holds",
            client
                .put(format!("{base}/1.0.0"))
                .json(&serde_json::json!({})),
        ),
        ("delete a Package", client.delete(format!("{base}/1.0.0"))),
        (
            "delete a Package it does not hold",
            client.delete(format!("{base}/3.0.0")),
        ),
        (
            "upload an entry",
            client
                .put(format!("{base}/1.0.0/entries/linux/arm64"))
                .body("bytes"),
        ),
        (
            "replace an entry",
            client
                .put(format!("{base}/1.0.0/entries/linux/amd64"))
                .body("bytes"),
        ),
        (
            "delete an entry",
            client.delete(format!("{base}/1.0.0/entries/linux/amd64")),
        ),
        (
            "sign an entry",
            client
                .put(format!("{base}/1.0.0/entries/linux/amd64/signature"))
                .json(&signature),
        ),
        (
            "delete a signature",
            client.delete(format!("{base}/1.0.0/entries/linux/amd64/signature")),
        ),
    ];
    let named = root.path().display().to_string();
    for (what, request) in requests {
        let response = request.send().await.expect(what);
        assert_eq!(response.status(), 409, "{what}");
        let body: serde_json::Value = response.json().await.expect("json");
        let refusal = body["error"].as_str().expect("an error");
        assert!(
            refusal.contains("Package Repository") && refusal.contains(&named),
            "{what}: {refusal}"
        );
    }

    assert_eq!(tree(root.path()), before, "the repository does not change");
    let listed = get_json(format!("http://{}/api/v1/packages", server.rest_addr)).await;
    assert_eq!(listed.as_array().expect("a list").len(), 1, "{listed}");
    assert_eq!(
        listed[0]["entries"][0]["signature_state"], "valid",
        "{listed}"
    );
}

/// A Package that a Deployment holds and an Agent's assignment pins, and that the repository no
/// longer holds when the Server starts again on the same records, is missing, not deleted: the
/// list lacks it, the Deployment marks it absent, a rollout is refused naming it, the Agent is
/// offered nothing and so keeps what it runs, and the download is `404`.
#[tokio::test]
async fn a_package_the_repository_no_longer_holds_is_missing_not_deleted() {
    let root = tempfile::tempdir().expect("repository");
    publish(root.path(), "1.0.0", &[("linux", "amd64", b"linux build")]);
    let records = tempfile::tempdir().expect("records");
    let (addr, rest_addr, _first) = serve_on(records.path(), root.path()).await;
    let uid = InstanceUid::default();
    let deployment = |rest_addr| format!("http://{rest_addr}/api/v1/deployments/stable");
    let availability = |rest_addr| async move {
        let view = get_json(deployment(rest_addr)).await;
        view["packages"][0]["availability"]
            .as_str()
            .expect("availability")
            .to_string()
    };

    // The Agent is known, the Deployment holds the Package, the rollout pins it, and the Agent
    // reports it installed.
    exchange(addr, &agent_report(&uid, 1, None)).await;
    roll_out(rest_addr, "1.0.0").await;
    let installed = exchange(addr, &agent_report(&uid, 2, None))
        .await
        .packages_available
        .expect("an offer")
        .all_packages_hash;
    assert!(exchange(addr, &agent_report(&uid, 3, Some(&installed)))
        .await
        .packages_available
        .is_none());
    assert_eq!(availability(rest_addr).await, "present");

    // The repository no longer holds the Package, and the Server starts again on its records.
    std::fs::remove_file(
        root.path()
            .join(format!("packages/{}@1.0.0.json", support::AGENT_TYPE)),
    )
    .expect("remove the manifest");
    let (addr, rest_addr, _second) = serve_on(records.path(), root.path()).await;
    let agents = get_json(format!("http://{rest_addr}/api/v1/agents")).await;
    assert_eq!(
        agents[0]["assigned_package"],
        format!("{}@1.0.0", support::AGENT_TYPE),
        "the assignment still pins the Package: {agents}"
    );
    assert_eq!(
        agents[0]["pending_packages"],
        serde_json::json!([]),
        "{agents}"
    );

    let listed = get_json(format!("http://{rest_addr}/api/v1/packages")).await;
    assert_eq!(listed, serde_json::json!([]), "the list lacks the Package");
    assert_eq!(availability(rest_addr).await, "absent");
    let refused = reqwest::Client::new()
        .post(format!("{}/rollout", deployment(rest_addr)))
        .send()
        .await
        .expect("roll out");
    assert_eq!(refused.status(), 409);
    let why: serde_json::Value = refused.json().await.expect("json");
    let why = why["error"].as_str().expect("an error");
    assert!(
        why.contains("missing from the Package Repository")
            && why.contains(&format!("{} 1.0.0", support::AGENT_TYPE)),
        "{why}"
    );
    let one = reqwest::Client::new()
        .post(format!(
            "http://{rest_addr}/api/v1/agents/{}/rollout",
            agents[0]["instance_uid"].as_str().expect("instance_uid")
        ))
        .send()
        .await
        .expect("roll out to the Agent");
    assert_eq!(one.status(), 409, "the rollout to one Agent is refused too");
    for (n, installed) in [(4, Some(installed.as_slice())), (5, None)] {
        let reply = exchange(addr, &agent_report(&uid, n, installed)).await;
        assert!(
            reply.packages_available.is_none(),
            "the Agent is offered nothing, so it keeps what it runs and uninstalls nothing"
        );
    }
    let downloaded = reqwest::get(download(addr, "1.0.0"))
        .await
        .expect("download");
    assert_eq!(downloaded.status(), 404);
}

/// A rollout refused for an unsigned entry points at the repository: the Packages tab writes
/// nothing there.
#[tokio::test]
async fn an_unsigned_entry_is_refused_with_a_remedy_that_works_on_a_repository() {
    let root = tempfile::tempdir().expect("repository");
    let artifact: &[u8] = b"linux build";
    let hash = Sha256::digest(artifact);
    put(
        root.path(),
        &format!("blobs/{}", hex::encode(hash)),
        artifact,
    );
    let manifest = serde_json::json!({
        "agent_type": support::AGENT_TYPE,
        "version": "1.0.0",
        "entries": [{
            "os": "linux",
            "arch": "amd64",
            "sha256": hex::encode(hash),
            "size": artifact.len(),
        }],
    });
    put(
        root.path(),
        &format!("packages/{}@1.0.0.json", support::AGENT_TYPE),
        &serde_json::to_vec_pretty(&manifest).expect("manifest"),
    );
    let records = tempfile::tempdir().expect("records");
    let (_addr, rest_addr, _server) = serve_on(records.path(), root.path()).await;

    let client = reqwest::Client::new();
    let deployment = format!("http://{rest_addr}/api/v1/deployments/stable");
    let aimed = client
        .put(&deployment)
        .json(&serde_json::json!({ "selector": { "service.name": support::AGENT_TYPE } }))
        .send()
        .await
        .expect("put the deployment");
    assert_eq!(aimed.status(), 200);
    let held = client
        .put(format!(
            "{deployment}/packages/{}/1.0.0",
            support::AGENT_TYPE
        ))
        .send()
        .await
        .expect("put the package");
    assert_eq!(held.status(), 200);
    let refused = client
        .post(format!("{deployment}/rollout"))
        .send()
        .await
        .expect("roll out");
    assert_eq!(refused.status(), 409);
    let why: serde_json::Value = refused.json().await.expect("json");
    let why = why["error"].as_str().expect("an error");
    assert!(
        why.contains("unsigned entries")
            && why.contains("into the Package Repository and restart the Server")
            && !why.contains("Packages tab"),
        "{why}"
    );
}

/// A named pipe where a Blob belongs holds no download: the request is answered at once, and the
/// Server goes on serving.
#[cfg(unix)]
#[tokio::test]
async fn a_named_pipe_where_a_blob_belongs_holds_no_download() {
    let root = tempfile::tempdir().expect("repository");
    publish(root.path(), "1.0.0", &[("linux", "amd64", b"linux build")]);
    let server = spawn_on(root.path()).await;
    let uid = InstanceUid::default();
    exchange(server.addr, &agent_report(&uid, 1, None)).await;
    roll_out(server.rest_addr, "1.0.0").await;

    let blob = root
        .path()
        .join("blobs")
        .join(hex::encode(Sha256::digest(b"linux build")));
    std::fs::remove_file(&blob).expect("remove the blob");
    let made = std::process::Command::new("mkfifo")
        .arg(&blob)
        .status()
        .expect("mkfifo");
    assert!(made.success(), "mkfifo {}", blob.display());

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("client");
    let downloaded = client
        .get(download(server.addr, "1.0.0"))
        .send()
        .await
        .expect("the download is answered, not held");
    assert_eq!(downloaded.status(), 500);
    let listed = client
        .get(format!("http://{}/api/v1/packages", server.rest_addr))
        .send()
        .await
        .expect("the Server goes on serving");
    assert_eq!(listed.status(), 200);
}

/// Uploaded Packages are not hidden: records that hold one stop the startup on a repository,
/// naming the Package and the way to move it.
#[test]
fn records_that_hold_an_uploaded_package_stop_the_startup() {
    let data_dir = tempfile::tempdir().expect("data dir");
    let uploaded = support::open_store(data_dir.path());
    let id = classis_server::packages::PackageId::new(support::AGENT_TYPE, "1.0.0").expect("id");
    uploaded.create(&id).expect("create");
    drop(uploaded);
    let root = tempfile::tempdir().expect("repository");
    let repository = RepositoryConfig {
        path: Some(root.path().to_path_buf()),
    };

    let refused = PackageStore::on_repository(
        &classis_server::Records::Files(data_dir.path().to_path_buf()),
        &repository,
    )
    .err()
    .expect("refused");
    assert!(
        refused.contains(&id.to_string())
            && refused.contains("Moving uploaded Packages into a Package Repository"),
        "{refused}"
    );

    let empty = tempfile::tempdir().expect("data dir");
    let store = PackageStore::on_repository(
        &classis_server::Records::Files(empty.path().to_path_buf()),
        &repository,
    )
    .expect("records without Packages");
    assert!(store.is_empty());
}

/// The Server under test, killed when the test ends.
struct ServerUnderTest(std::process::Child);

impl Drop for ServerUnderTest {
    fn drop(&mut self) {
        // The process may have stopped already, and a drop has no one to tell of a failure.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Two ports free on the loopback: the Agent plane's and the Operator plane's.
fn free_ports() -> (u16, u16) {
    let bind = || std::net::TcpListener::bind("127.0.0.1:0").expect("a free port");
    let (first, second) = (bind(), bind());
    let port = |listener: &std::net::TcpListener| listener.local_addr().expect("addr").port();
    (port(&first), port(&second))
}

/// What became of a Server started on a configuration: it serves, with what it logged until then,
/// or it stopped with this log.
enum Started {
    Serving(ServerUnderTest, String),
    Stopped(String),
}

/// Starts the binary on `config`, trusting the test Package Root in `root_file`, and waits until
/// it serves or stops. Its log is read to the end on a thread of its own, so a Server that serves
/// never waits on a full pipe.
fn start(config: &Path, root_file: &Path) -> Started {
    use std::io::{BufRead as _, BufReader};
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_server"))
        .arg("--config")
        .arg(config)
        .env("RUST_LOG", "info")
        .env(classis_core::package::DEBUG_ROOT_ENV, root_file)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("start the server");
    let stderr = child.stderr.take().expect("stderr");
    let (lines, logged) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            // Once the test has what it waited for, nobody receives the rest of the log.
            let _ = lines.send(line);
        }
    });
    let mut log = Vec::new();
    while let Ok(line) = logged.recv_timeout(Duration::from_secs(30)) {
        let up = line.contains("serving the REST API");
        log.push(line);
        if up {
            return Started::Serving(ServerUnderTest(child), log.join("\n"));
        }
    }
    // A Server that never said it serves is stopped; one that stopped on its own is reaped.
    let _ = child.kill();
    let _ = child.wait();
    Started::Stopped(log.join("\n"))
}

/// [`start`] on a blocking thread, so the test's runtime is never held while it waits.
async fn started(config: &Path, root_file: &Path) -> Started {
    let (config, root_file) = (config.to_path_buf(), root_file.to_path_buf());
    tokio::task::spawn_blocking(move || start(&config, &root_file))
        .await
        .expect("the start of the server runs to its end")
}

/// The binary reads the repository its configuration names and lists its Packages with their
/// signatures checked, keeping no artifact of its own, and starts beside a manifest it sets aside
/// with one warning; it refuses to start beside `[blobs]`, without a `path` or with an empty one,
/// on a directory that does not exist, and beside records that hold an uploaded Package, naming
/// what is in the way.
#[tokio::test]
async fn the_binary_reads_the_repository_its_configuration_names() {
    opamp::tls::install_ring_provider();
    let root = tempfile::tempdir().expect("repository");
    publish(root.path(), "1.0.0", &[("linux", "amd64", b"linux build")]);
    put(root.path(), "packages/garbled@1.0.0.json", b"{ not json");
    let dir = tempfile::tempdir().expect("tempdir");
    let root_file = dir.path().join("test-package-root.der");
    std::fs::write(&root_file, &support::test_root().0.der).expect("write the test Package Root");
    let data_dir = dir.path().join("data");
    let missing = dir.path().join("missing");
    let (agent_port, operator_port) = free_ports();
    let config = dir.path().join("server.toml");
    let quoted = |path: &Path| toml::Value::String(path.display().to_string()).to_string();
    let write = |repository: &str| {
        std::fs::write(
            &config,
            format!(
                "listen = \"127.0.0.1:{agent_port}\"\ndata_dir = {}\nadmin_socket = {}\n\n\
                 [rest]\nlisten = \"127.0.0.1:{operator_port}\"\n\n{repository}",
                quoted(&data_dir),
                quoted(&dir.path().join("admin.sock")),
            ),
        )
        .expect("write server.toml");
    };
    let section = format!("[packages.repository]\npath = {}\n", quoted(root.path()));

    for (repository, named) in [
        (
            format!("{section}\n[blobs]\nstore = \"fs\"\n"),
            vec!["[packages.repository]".to_string(), "[blobs]".to_string()],
        ),
        (
            "[packages.repository]\n".to_string(),
            vec!["[packages.repository] has no path".to_string()],
        ),
        (
            "[packages.repository]\npath = \"\"\n".to_string(),
            vec!["[packages.repository] path is empty".to_string()],
        ),
        (
            format!("[packages.repository]\npath = {}\n", quoted(&missing)),
            vec![
                "[packages.repository] path".to_string(),
                missing.display().to_string(),
            ],
        ),
    ] {
        write(&repository);
        match started(&config, &root_file).await {
            Started::Stopped(log) => {
                for name in named {
                    assert!(log.contains(&name), "{repository}: {log}");
                }
            }
            Started::Serving(..) => panic!("started on {repository}"),
        }
    }

    write(&section);
    let Started::Serving(running, log) = started(&config, &root_file).await else {
        panic!("the server did not start on its repository");
    };
    let set_aside: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("WARN") && line.contains("garbled@1.0.0.json"))
        .collect();
    assert_eq!(set_aside.len(), 1, "one warning names the manifest: {log}");
    assert!(set_aside[0].contains("cannot parse"), "{}", set_aside[0]);
    let listed = get_json(format!("http://127.0.0.1:{operator_port}/api/v1/packages")).await;
    assert_eq!(listed.as_array().map(Vec::len), Some(1), "{listed}");
    assert_eq!(listed[0]["version"], "1.0.0", "{listed}");
    assert_eq!(
        listed[0]["entries"][0]["signature_state"], "valid",
        "{listed}"
    );
    assert!(
        !data_dir.join("blobs").exists(),
        "the Server keeps no artifact of its own"
    );
    drop(running);

    let uploaded = support::open_store(&data_dir);
    let id = classis_server::packages::PackageId::new(support::AGENT_TYPE, "2.0.0").expect("id");
    uploaded.create(&id).expect("create");
    drop(uploaded);
    match started(&config, &root_file).await {
        Started::Stopped(log) => assert!(log.contains(&id.to_string()), "{log}"),
        Started::Serving(..) => panic!("records holding an uploaded Package started"),
    }
}

/// A Space created on a Server with a Package Repository gets a Space Deployment holding the
/// newest Package of each Agent type, by SemVer precedence, that is a release and signed on every
/// entry. A Server started again on a repository with a newer one puts that one into it, and
/// releases nothing.
#[test]
fn a_space_deployment_holds_the_newest_packages_of_the_repository() {
    let records = tempfile::tempdir().expect("records");
    let root = tempfile::tempdir().expect("repository");
    let artifact: &[(&str, &str, &[u8])] = &[("linux", "amd64", b"build")];
    for version in ["1.2.0", "1.10.0", "1.9.9", "1.11.0-rc.1"] {
        publish(root.path(), version, artifact);
    }
    publish_unsigned(root.path(), "1.12.0");
    publish_as(root.path(), "supervisor", "0.5.0", artifact);
    classis_server::fs::open_data_dir(records.path(), true).expect("the data directory");
    let spaces = classis_server::spaces::Spaces::new(
        classis_server::Records::Files(records.path().to_path_buf())
            .spaces()
            .expect("the spaces"),
    );
    let held = |state: &AppState| {
        state
            .deployment_store()
            .expect("deliveries")
            .get("space-lab")
            .expect("the space deployment")
            .packages
            .values()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    };

    let state = state_on(records.path(), root.path());
    classis_server::spaces::create_space(&state, &spaces, "lab").expect("the space");
    assert_eq!(
        held(&state),
        [
            format!("{}@1.10.0", support::AGENT_TYPE),
            "supervisor@0.5.0".to_string()
        ]
    );
    drop(state);

    publish(root.path(), "2.0.0", artifact);
    let state = state_on(records.path(), root.path());
    assert_eq!(held(&state)[0], format!("{}@1.10.0", support::AGENT_TYPE));
    state.refresh_space_deployments().expect("refresh");
    assert_eq!(held(&state)[0], format!("{}@2.0.0", support::AGENT_TYPE));
    let reopened = state_on(records.path(), root.path());
    assert_eq!(
        held(&reopened)[0],
        format!("{}@2.0.0", support::AGENT_TYPE),
        "the refresh is persisted"
    );
}

/// Writes the Package `version` of the test fleet's Agent type for linux/amd64 with no signature.
fn publish_unsigned(root: &Path, version: &str) {
    let artifact: &[u8] = b"unsigned build";
    let hash = Sha256::digest(artifact);
    put(root, &format!("blobs/{}", hex::encode(hash)), artifact);
    let manifest = serde_json::json!({
        "agent_type": support::AGENT_TYPE,
        "version": version,
        "entries": [{
            "os": "linux",
            "arch": "amd64",
            "sha256": hex::encode(hash),
            "size": artifact.len(),
        }],
    });
    put(
        root,
        &format!("packages/{}@{version}.json", support::AGENT_TYPE),
        &serde_json::to_vec_pretty(&manifest).expect("manifest"),
    );
}

/// The per-Agent update of `classis-server-cli` gives an Agent of a Space the Package of its Space
/// Deployment, refuses a Package the repository no longer holds by name, marks the Agent whose
/// Package left the repository, and the refresh puts no unsigned Package in its place.
#[test]
fn an_agent_update_refuses_a_package_that_left_the_repository() {
    use classis_server::fleet::{AgentUpdateError, Host, Transport};
    let records = tempfile::tempdir().expect("records");
    let root = tempfile::tempdir().expect("repository");
    publish(root.path(), "1.0.0", &[("linux", "amd64", b"build")]);
    classis_server::fs::open_data_dir(records.path(), true).expect("the data directory");
    let spaces = classis_server::spaces::Spaces::new(
        classis_server::Records::Files(records.path().to_path_buf())
            .spaces()
            .expect("the spaces"),
    );
    let uid = InstanceUid::default();
    let view = |state: &AppState| {
        state
            .snapshot()
            .into_iter()
            .find(|view| view.instance_uid == uid.to_string())
            .expect("in the view")
    };
    {
        let state = state_on(records.path(), root.path());
        classis_server::spaces::create_space(&state, &spaces, "lab").expect("the space");
        state.process_for_host(
            agent_report(&uid, 1, None),
            Transport::Http,
            None,
            Some(Host {
                id: "h-lab",
                space: "lab",
            }),
        );
        assert_eq!(
            view(&state).pending_packages.len(),
            1,
            "the update is pending"
        );
        state.update_agent(&uid).expect("updated");
        assert_eq!(
            view(&state).assigned_package,
            format!("{}@1.0.0", support::AGENT_TYPE)
        );
        assert!(!view(&state).assigned_package_missing);
        assert_eq!(state.update_agent(&uid), Err(AgentUpdateError::UpToDate));
    }

    std::fs::remove_file(
        root.path()
            .join(format!("packages/{}@1.0.0.json", support::AGENT_TYPE)),
    )
    .expect("take the Package out of the repository");
    publish_unsigned(root.path(), "2.0.0");
    let state = state_on(records.path(), root.path());
    assert!(view(&state).assigned_package_missing, "marked");
    let Err(AgentUpdateError::NotInRepository(missing)) = state.update_agent(&uid) else {
        panic!("not refused for the missing Package");
    };
    assert!(missing[0].contains("1.0.0"), "{missing:?}");

    // A Package with an unsigned entry is no candidate: the refresh takes the missing one out and
    // puts nothing in its place.
    state.refresh_space_deployments().expect("refresh");
    assert!(state
        .deployment_store()
        .expect("deliveries")
        .get("space-lab")
        .expect("the space deployment")
        .packages
        .is_empty());
    // What waits now is the Package's removal, and the update releases exactly that.
    assert_eq!(view(&state).pending_packages[0].change, "kept");
    state.update_agent(&uid).expect("the removal is released");
    assert!(view(&state).pending_packages.is_empty());
    assert_eq!(state.update_agent(&uid), Err(AgentUpdateError::UpToDate));
}

/// An Agent that runs a newer version than the Package of its Space — one installed by hand —
/// is up to date for `agent update`, not refused: the Package is no upgrade for it.
#[test]
fn an_agent_newer_than_its_space_is_up_to_date() {
    use classis_server::fleet::{AgentUpdateError, Host, Transport};
    let records = tempfile::tempdir().expect("records");
    let root = tempfile::tempdir().expect("repository");
    publish(root.path(), "1.0.0", &[("linux", "amd64", b"build")]);
    classis_server::fs::open_data_dir(records.path(), true).expect("the data directory");
    let spaces = classis_server::spaces::Spaces::new(
        classis_server::Records::Files(records.path().to_path_buf())
            .spaces()
            .expect("the spaces"),
    );
    let state = state_on(records.path(), root.path());
    classis_server::spaces::create_space(&state, &spaces, "lab").expect("the space");
    let uid = InstanceUid::default();
    let mut report = agent_report(&uid, 1, None);
    report
        .agent_description
        .as_mut()
        .expect("described")
        .identifying_attributes
        .push(opamp::attributes::string_attr("service.version", "2.0.0"));
    state.process_for_host(
        report,
        Transport::Http,
        None,
        Some(Host {
            id: "h-lab",
            space: "lab",
        }),
    );

    assert_eq!(state.update_agent(&uid), Err(AgentUpdateError::UpToDate));
}
