//! Shared scaffolding for the transport integration tests: the real router on an ephemeral port.

use std::net::SocketAddr;
use std::sync::Arc;

use classis_server::fleet::AppState;
use opamp::proto::{
    any_value, AgentCapabilities, AgentDescription, AgentToServer, AnyValue, KeyValue,
};
use opamp::uid::InstanceUid;

#[allow(dead_code)] // each integration-test binary uses a different subset of this scaffolding
pub struct TestServer {
    /// The Agent plane: `/v1/opamp` and the package download.
    pub addr: SocketAddr,
    /// The Operator plane: the REST API, its docs, and the UI — a second listener, as
    /// in a real deployment, so a test that calls the wrong one finds out.
    pub rest_addr: SocketAddr,
    pub state: Arc<AppState>,
    // Held so the store directories outlive the test. Public so a test binary that wires its own
    // AppState (e.g. package delivery) can hand over the temp dir it kept alive.
    pub _dir: tempfile::TempDir,
}

#[allow(dead_code)] // each integration-test binary uses a different subset of this scaffolding
pub async fn spawn() -> TestServer {
    spawn_with(None).await
}

/// The same real router with a tightened message size limit, for the tests that drive the
/// Baseline's size rules without moving megabytes around.
#[allow(dead_code)] // each integration-test binary uses a different subset of this scaffolding
pub async fn spawn_with_limit(limit: usize) -> TestServer {
    spawn_full(None, limit, DEFAULT_STALE_AFTER).await
}

/// The same real router with a tightened staleness budget, for the tests that need an
/// Agent to fall silent without waiting out the real one.
#[allow(dead_code)] // each integration-test binary uses a different subset of this scaffolding
pub async fn spawn_with_stale_after(stale_after: std::time::Duration) -> TestServer {
    spawn_full(None, opamp::frame::DEFAULT_MAX_MESSAGE_SIZE, stale_after).await
}

/// The Server's own default, restated here so a scaffolded Server behaves like a real one.
const DEFAULT_STALE_AFTER: std::time::Duration = std::time::Duration::from_secs(90);

/// The full shape: an optional connection-settings offer.
#[allow(dead_code)] // each integration-test binary uses a different subset of this scaffolding
pub async fn spawn_with(offer: Option<classis_server::fleet::ConnectionOffer>) -> TestServer {
    spawn_full(
        offer,
        opamp::frame::DEFAULT_MAX_MESSAGE_SIZE,
        DEFAULT_STALE_AFTER,
    )
    .await
}

/// The fleet state on `dir`, wired as the binary wires it: the Configuration store under
/// `fleet-configs`, and an empty package store under `packages`, which arms the Deployments that
/// release Configurations and Packages alike.
#[allow(dead_code)] // each integration-test binary uses a different subset of this scaffolding
pub fn state_on(dir: &std::path::Path) -> AppState {
    let packages = open_store(&dir.join("packages"));
    AppState::new(dir.join("fleet-configs"))
        .expect("open the configuration store")
        .with_packages(Some(
            classis_server::fleet::PackageOffering::new(&dir.join("packages"), packages)
                .expect("deployments"),
        ))
}

async fn spawn_full(
    offer: Option<classis_server::fleet::ConnectionOffer>,
    limit: usize,
    stale_after: std::time::Duration,
) -> TestServer {
    // What main() does at startup: without a process provider, reqwest refuses to build a client.
    opamp::tls::install_ring_provider();
    let dir = tempfile::tempdir().expect("tempdir");
    let state = Arc::new(
        state_on(dir.path())
            .with_connection_offer(offer)
            .with_max_message_size(limit)
            .with_stale_after(stale_after),
    );
    let (addr, rest_addr) = serve(state.clone()).await;
    TestServer {
        addr,
        rest_addr,
        state,
        _dir: dir,
    }
}

/// The host every request on the Agent plane of [`serve`] arrives as.
#[allow(dead_code)] // each integration-test binary uses a different subset of this scaffolding
pub const HOST: &str = "host-under-test";

/// Serves the two planes on ephemeral ports as the binary serves them, except that every request
/// on the Agent plane arrives as [`HOST`] without presenting a token — for the tests that are not
/// about admission. Answers with the address of each plane. The Operator plane is open, as it is
/// without `[rest.auth]`.
#[allow(dead_code)] // each integration-test binary uses a different subset of this scaffolding
pub async fn serve(state: Arc<AppState>) -> (SocketAddr, SocketAddr) {
    serve_guarded(state, None).await
}

/// The same two planes, with the Operator plane's credential check active.
#[allow(dead_code)] // each integration-test binary uses a different subset of this scaffolding
pub async fn serve_guarded(
    state: Arc<AppState>,
    operator_auth: Option<classis_server::api::OperatorAuth>,
) -> (SocketAddr, SocketAddr) {
    let agents = classis_server::agent_app_admitted_as_for_tests(state.clone(), HOST);
    let operators = classis_server::operator_app(state, operator_auth);
    serve_planes(agents, operators).await
}

/// The two planes as the binary builds them: the Agent plane admits by `enrolment` alone.
#[allow(dead_code)] // each integration-test binary uses a different subset of this scaffolding
pub async fn serve_enrolled(
    state: Arc<AppState>,
    enrolment: Arc<classis_server::enrolment::Enrolment>,
    operator_auth: Option<classis_server::api::OperatorAuth>,
) -> (SocketAddr, SocketAddr) {
    let agents = classis_server::agent_app(state.clone(), enrolment);
    let operators = classis_server::operator_app(state, operator_auth);
    serve_planes(agents, operators).await
}

/// The same two planes as [`serve`], with every request on the Agent plane arriving as `host`:
/// what the Agent plane's admission hands the handlers once a token names one.
#[allow(dead_code)] // each integration-test binary uses a different subset of this scaffolding
pub async fn serve_admitted_as(state: Arc<AppState>, host: &str) -> (SocketAddr, SocketAddr) {
    let agents = classis_server::agent_app_admitted_as_for_tests(state.clone(), host);
    let operators = classis_server::operator_app(state, None);
    serve_planes(agents, operators).await
}

/// The same two planes as [`serve`], with the Agent plane's admission layer missing: what a route
/// mounted by mistake would serve.
#[allow(dead_code)] // each integration-test binary uses a different subset of this scaffolding
pub async fn serve_unadmitted(state: Arc<AppState>) -> (SocketAddr, SocketAddr) {
    let agents = classis_server::agent_app_unadmitted_for_tests(state.clone());
    let operators = classis_server::operator_app(state, None);
    serve_planes(agents, operators).await
}

/// Creates the Space `name` in the data directory `data_dir` — laid out as a Server lays it out —
/// and returns its enrolment key: what an operator's tooling does until the CLI exists,
/// for a test that starts the `server` binary on that directory.
#[allow(dead_code)] // each integration-test binary uses a different subset of this scaffolding
pub fn create_space(data_dir: &std::path::Path, name: &str) -> String {
    classis_server::fs::open_data_dir(data_dir, true).expect("the data directory");
    let records = classis_server::Records::Files(data_dir.to_path_buf());
    classis_server::spaces::Spaces::new(records.spaces().expect("the spaces"))
        .create(name)
        .expect("a space")
        .to_string()
}

async fn serve_planes(agents: axum::Router, operators: axum::Router) -> (SocketAddr, SocketAddr) {
    let agent_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the Agent plane");
    let operator_listener =
        std::net::TcpListener::bind("127.0.0.1:0").expect("bind the Operator plane");
    let addr = agent_listener.local_addr().expect("local addr");
    let rest_addr = operator_listener.local_addr().expect("local addr");
    // Through `listen::plane`, as the binary serves them, so the whole suite runs
    // against a Server whose connection setup is bounded the way a real one's is.
    let handle = opamp::server::listen::Handle::new();
    tokio::spawn(classis_server::listen::plane(agent_listener, 1024, handle.clone()).serve(agents));
    tokio::spawn(classis_server::listen::plane(operator_listener, 1024, handle).serve(operators));
    (addr, rest_addr)
}

/// The Agent type every scaffolded Agent reports as `service.name`. It is a constant
/// because a type describes a *kind* of Agent: the test fleet is one kind of thing on many hosts,
/// which is also what makes one package able to reach several of them.
#[allow(dead_code)] // each integration-test binary uses a different subset of this scaffolding
pub const AGENT_TYPE: &str = "io.opentelemetry.collector";

/// A full status report for one Agent, the way a fresh Client sends it. `name` is the operator's
/// name for it — `service.instance.name` — and is what tells two Agents apart; their *type* is the
/// shared [`AGENT_TYPE`].
#[allow(dead_code)] // each integration-test binary uses a different subset of this scaffolding
pub fn full_report(uid: &InstanceUid, name: &str, sequence_num: u64) -> AgentToServer {
    AgentToServer {
        instance_uid: uid.as_bytes().to_vec(),
        sequence_num,
        capabilities: AgentCapabilities::ReportsStatus as u64
            | AgentCapabilities::AcceptsRemoteConfig as u64
            | AgentCapabilities::ReportsEffectiveConfig as u64
            | AgentCapabilities::ReportsRemoteConfig as u64,
        agent_description: Some(AgentDescription {
            identifying_attributes: vec![KeyValue {
                key: "service.name".to_string(),
                value: Some(AnyValue {
                    value: Some(any_value::Value::StringValue(AGENT_TYPE.to_string())),
                }),
            }],
            non_identifying_attributes: vec![
                // The operator's name for this Agent — what distinguishes it from its
                // neighbours, since `service.name` says only what kind of thing it is.
                KeyValue {
                    key: "service.instance.name".to_string(),
                    value: Some(AnyValue {
                        value: Some(any_value::Value::StringValue(name.to_string())),
                    }),
                },
                KeyValue {
                    key: "os.type".to_string(),
                    value: Some(AnyValue {
                        value: Some(any_value::Value::StringValue("linux".to_string())),
                    }),
                },
                // The other half of the Platform a package is fitted against. An Agent
                // reporting no `host.arch` fits no artifact at all, which is its own test.
                KeyValue {
                    key: "host.arch".to_string(),
                    value: Some(AnyValue {
                        value: Some(any_value::Value::StringValue("amd64".to_string())),
                    }),
                },
                KeyValue {
                    key: "os.description".to_string(),
                    value: Some(AnyValue {
                        value: Some(any_value::Value::StringValue("Testix 1.0 LTS".to_string())),
                    }),
                },
            ],
        }),
        ..Default::default()
    }
}

/// A compressed follow-up report: identity and sequence number only.
#[allow(dead_code)] // each integration-test binary uses a different subset of this scaffolding
pub fn compressed_report(uid: &InstanceUid, sequence_num: u64) -> AgentToServer {
    AgentToServer {
        instance_uid: uid.as_bytes().to_vec(),
        sequence_num,
        capabilities: AgentCapabilities::ReportsStatus as u64
            | AgentCapabilities::AcceptsRemoteConfig as u64,
        ..Default::default()
    }
}

/// The Deployment [`distribute`] releases through: it claims every scaffolded Agent, since they all
/// report [`AGENT_TYPE`].
#[allow(dead_code)] // each integration-test binary uses a different subset of this scaffolding
pub const FLEET_DEPLOYMENT: &str = "fleet";

/// Stores **and rolls out** a Configuration through the REST API v1, the way an operator (or
/// portal) does: the Configuration is saved, held by the [`FLEET_DEPLOYMENT`] that
/// claims the whole scaffolded fleet, and that Deployment is rolled out — saving alone distributes
/// nothing.
#[allow(dead_code)] // each integration-test binary uses a different subset of this scaffolding
pub async fn distribute(rest_addr: SocketAddr, name: &str, body: &str) {
    distribute_with_role(rest_addr, name, body, "").await;
}

/// [`distribute`] with the Baseline's `AgentConfigObject.role` set; an empty role is the
/// ordinary top-level configuration and stays out of the request.
#[allow(dead_code)] // each integration-test binary uses a different subset of this scaffolding
pub async fn distribute_with_role(rest_addr: SocketAddr, name: &str, body: &str, role: &str) {
    save_configuration(rest_addr, name, body, role).await;
    deploy(
        rest_addr,
        FLEET_DEPLOYMENT,
        &[("service.name", AGENT_TYPE)],
        &[name],
    )
    .await;
}

/// Saves a Configuration for [`AGENT_TYPE`] through the REST API — content only, distributed to
/// nobody.
#[allow(dead_code)] // each integration-test binary uses a different subset of this scaffolding
pub async fn save_configuration(rest_addr: SocketAddr, name: &str, body: &str, role: &str) {
    let mut spec = serde_json::json!({ "body": body, "service_name": AGENT_TYPE });
    if !role.is_empty() {
        spec["role"] = role.into();
    }
    let response = reqwest::Client::new()
        .put(format!("http://{rest_addr}/api/v1/configurations/{name}"))
        .json(&spec)
        .send()
        .await
        .expect("put the configuration");
    assert_eq!(response.status(), 200, "the configuration is accepted");
}

/// Aims the Deployment `name` at `selector`, puts `configurations` into it beside what it already
/// holds, and rolls it out through the REST API.
#[allow(dead_code)] // each integration-test binary uses a different subset of this scaffolding
pub async fn deploy(
    rest_addr: SocketAddr,
    name: &str,
    selector: &[(&str, &str)],
    configurations: &[&str],
) {
    let client = reqwest::Client::new();
    let selector: std::collections::BTreeMap<&str, &str> = selector.iter().copied().collect();
    let response = client
        .put(format!("http://{rest_addr}/api/v1/deployments/{name}"))
        .json(&serde_json::json!({ "selector": selector }))
        .send()
        .await
        .expect("put the deployment");
    assert_eq!(response.status(), 200, "the deployment is accepted");
    for configuration in configurations {
        let response = client
            .put(format!(
                "http://{rest_addr}/api/v1/deployments/{name}/configurations/{configuration}"
            ))
            .send()
            .await
            .expect("hold the configuration");
        assert_eq!(
            response.status(),
            200,
            "the deployment holds {configuration}"
        );
    }
    let response = client
        .post(format!(
            "http://{rest_addr}/api/v1/deployments/{name}/rollout"
        ))
        .send()
        .await
        .expect("roll out the deployment");
    assert_eq!(response.status(), 200, "the deployment is rolled out");
}

/// A clock a test moves by hand, so a rate limit refills when the test says.
#[allow(dead_code)] // each integration-test binary uses a different subset of this scaffolding
pub struct ManualClock(pub std::sync::atomic::AtomicU64);

impl classis_server::fleet::Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[allow(dead_code)] // each integration-test binary uses a different subset of this scaffolding
impl ManualClock {
    pub fn new() -> Arc<Self> {
        Arc::new(ManualClock(std::sync::atomic::AtomicU64::new(1_000_000)))
    }

    pub fn advance(&self, by: std::time::Duration) {
        self.0.fetch_add(
            u64::try_from(by.as_millis()).expect("millis"),
            std::sync::atomic::Ordering::SeqCst,
        );
    }
}

/// The same real router with the Agent plane's rate limit armed, its buckets on a clock
/// the test moves.
#[allow(dead_code)] // each integration-test binary uses a different subset of this scaffolding
pub async fn spawn_with_agent_rate(
    limits: classis_server::agent_rate::Limits,
) -> (TestServer, Arc<ManualClock>) {
    opamp::tls::install_ring_provider();
    let clock = ManualClock::new();
    let dir = tempfile::tempdir().expect("tempdir");
    let state = Arc::new(state_on(dir.path()).with_agent_rate(Some(Arc::new(
        classis_server::agent_rate::AgentRate::new(limits, clock.clone()),
    ))));
    let (addr, rest_addr) = serve(state.clone()).await;
    (
        TestServer {
            addr,
            rest_addr,
            state,
            _dir: dir,
        },
        clock,
    )
}

/// The same real router with own-telemetry destinations to offer.
#[allow(dead_code)] // each integration-test binary uses a different subset of this scaffolding
pub async fn spawn_with_telemetry(offer: classis_server::fleet::TelemetryOffer) -> TestServer {
    opamp::tls::install_ring_provider();
    let dir = tempfile::tempdir().expect("tempdir");
    let state = Arc::new(state_on(dir.path()).with_telemetry_offer(offer));
    let (addr, rest_addr) = serve(state.clone()).await;
    TestServer {
        addr,
        rest_addr,
        state,
        _dir: dir,
    }
}

/// The test Package Root and its one Package Signer, shared by every test of a binary.
#[allow(dead_code)]
pub fn test_root() -> &'static (
    classis_core::package::testing::TestRoot,
    classis_core::package::testing::TestSigner,
) {
    static ROOT: std::sync::OnceLock<(
        classis_core::package::testing::TestRoot,
        classis_core::package::testing::TestSigner,
    )> = std::sync::OnceLock::new();
    ROOT.get_or_init(|| {
        let root = classis_core::package::testing::TestRoot::new();
        let signer = root.signer();
        (root, signer)
    })
}

/// The package store on `dir`, checking signatures up to the test Root, as the binary does up to
/// the compiled-in ones.
#[allow(dead_code)]
pub fn open_store(dir: &std::path::Path) -> classis_server::packages::PackageStore {
    classis_server::packages::PackageStore::open(dir.to_path_buf())
        .expect("package store")
        .with_verifier(Box::new(classis_server::config::RootsVerifier::new(
            test_root().0.roots(),
        )))
}

/// The test Package Signer's signature, hex as the REST API takes it, over an entry whose SHA-256
/// is `hash`.
#[allow(dead_code)]
pub fn signature_hex(agent_type: &str, version: &str, hash: &[u8]) -> String {
    hex::encode(test_root().1.sign_artifact(agent_type, version, hash))
}
