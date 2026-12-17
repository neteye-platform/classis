//! Support shared by the integration tests that start the Client binary.

use std::path::Path;

/// The Space every host of these tests enrols in.
#[allow(dead_code)] // each integration-test binary uses a different subset of this support
pub const SPACE: &str = "lab";

/// What admits the hosts of a test to the Server under test: a real
/// [`Enrolment`](classis_server::enrolment::Enrolment) over a Space of its own, behind the Agent
/// plane exactly as the binary builds it. A test serves its Agent plane through [`app`](Self::app),
/// and gives the Client a `state.json` with a token this Server issued through
/// [`enrol`](Self::enrol) — the real `enrol`, over the loopback in plaintext.
#[derive(Clone)]
#[allow(dead_code)] // each integration-test binary uses a different subset of this support
pub struct Admission {
    pub enrolment: std::sync::Arc<classis_server::enrolment::Enrolment>,
    /// The Space's enrolment key.
    pub key: String,
}

/// No service is registered for a test's state directory, whatever the machine has.
#[allow(dead_code)] // each integration-test binary uses a different subset of this support
pub struct NoService;

impl classis_agent::enrolment::ServiceHost for NoService {
    fn registered(&self, _: &Path) -> Result<Option<classis_agent::enrolment::Installed>, String> {
        Ok(None)
    }
}

#[allow(dead_code)] // each integration-test binary uses a different subset of this support
impl Admission {
    /// An Enrolment over a data directory made under `dir`, with the Space [`SPACE`] and tokens
    /// that never expire.
    pub fn new(dir: &Path) -> Admission {
        opamp::tls::install_ring_provider();
        let data = dir.join("admission");
        classis_server::fs::open_data_dir(&data, true).expect("the data directory");
        let records = classis_server::Records::Files(data);
        let clock = std::sync::Arc::new(classis_server::clock::SystemClock);
        // No back-off: a test of a refusal is not to be answered with a wait.
        let limits = classis_server::throttle::Limits {
            max_failures: u32::MAX,
            ..classis_server::throttle::Limits::default()
        };
        let enrolment = classis_server::enrolment::Enrolment::on(
            &records,
            oauth_token::server::Lifetime::Never,
            clock.clone(),
            std::sync::Arc::new(classis_server::throttle::Throttle::new(limits, clock)),
        )
        .expect("the enrolment");
        let key = enrolment
            .spaces()
            .create(SPACE)
            .expect("a space")
            .to_string();
        Admission {
            enrolment: std::sync::Arc::new(enrolment),
            key,
        }
    }

    /// The Agent plane over `state`, admitting by this Enrolment alone.
    pub fn app(&self, state: std::sync::Arc<classis_server::fleet::AppState>) -> axum::Router {
        classis_server::agent_app(state, self.enrolment.clone())
    }

    /// Enrols a host at the Agent plane on `addr`, through the real `enrol`: `state.json` is
    /// written in `state_dir`.
    pub async fn enrol(
        &self,
        addr: std::net::SocketAddr,
        state_dir: &Path,
    ) -> classis_agent::enrolment::Enrolled {
        classis_agent::enrolment::enrol(
            &format!("http://{addr}"),
            &self.key,
            state_dir,
            opamp::client::ClientTls::default(),
            &NoService,
        )
        .await
        .expect("enrol the host")
    }
}

/// Writes a `state.json` for a host whose Server is not one of these tests' Servers — a stub that
/// checks no token — with a token nobody issued.
#[allow(dead_code)] // each integration-test binary uses a different subset of this support
pub fn write_state_json(state_dir: &Path, base_url: &str) {
    std::fs::create_dir_all(state_dir).expect("the state directory");
    let state = serde_json::json!({
        "endpoint": base_url,
        "space": SPACE,
        "client_id": "0193a6f0-0000-7000-8000-000000000000",
        "client_secret": "a-client-secret-nobody-issued",
        "access_token": "a-token-nobody-issued",
    });
    std::fs::write(
        state_dir.join("state.json"),
        serde_json::to_vec_pretty(&state).expect("json"),
    )
    .expect("write state.json");
}

/// The fleet state on `dir` with the Deployments armed, as the binary wires it: the Configuration
/// store under `fleet-configs`, and an empty package store under `packages`, which arms the
/// Deployments that release Configurations and Packages alike.
#[allow(dead_code)] // each integration-test binary uses a different subset of this support
pub fn fleet_state(dir: &Path) -> classis_server::fleet::AppState {
    let packages =
        classis_server::packages::PackageStore::open(dir.join("packages")).expect("package store");
    classis_server::fleet::AppState::new(dir.join("fleet-configs"))
        .expect("open the configuration store")
        .with_packages(Some(
            classis_server::fleet::PackageOffering::new(&dir.join("packages"), packages)
                .expect("deployments"),
        ))
}

/// Saves a top-level Configuration for the Agent type `service_name` — content only, distributed
/// to nobody.
#[allow(dead_code)] // each integration-test binary uses a different subset of this support
pub fn save(state: &classis_server::fleet::AppState, name: &str, body: &str, service_name: &str) {
    state
        .save_configuration(
            name,
            classis_server::configs::Revision {
                body: body.to_string(),
                role: String::new(),
                service_name: service_name.to_string(),
            },
        )
        .expect("save the configuration");
}

/// The label [`release_to_every_agent`] puts every Agent it finds into, and the Selector of the
/// Deployment it rolls out.
#[allow(dead_code)] // each integration-test binary uses a different subset of this support
pub const CHANNEL: (&str, &str) = ("channel", "e2e");

/// The Deployment [`release_to_every_agent`] rolls out.
#[allow(dead_code)] // each integration-test binary uses a different subset of this support
pub const FLEET_DEPLOYMENT: &str = "fleet";

/// Aims the Deployment `deployment` at `selector`, puts `configurations` into it beside what it
/// already holds, and rolls it out — answering how many Agents the press moved.
#[allow(dead_code)] // each integration-test binary uses a different subset of this support
pub fn release(
    state: &classis_server::fleet::AppState,
    deployment: &str,
    selector: &[(&str, &str)],
    configurations: &[&str],
) -> usize {
    state
        .deployment_store()
        .expect("deployments are armed")
        .put(
            deployment,
            selector
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        )
        .expect("aim the deployment");
    for configuration in configurations {
        state
            .put_deployment_configuration(deployment, configuration)
            .expect("hold the configuration");
    }
    state
        .rollout_deployment(deployment)
        .expect("roll the deployment out")
}

/// Releases `configurations` to every Agent the Server knows now, the way an operator does since
/// Each Agent is labelled into the [`CHANNEL`] (beside the labels it has), and the
/// [`FLEET_DEPLOYMENT`] aimed at that channel holds the Configurations and is rolled out. An Agent
/// that appears later waits, as it would for any press.
#[allow(dead_code)] // each integration-test binary uses a different subset of this support
pub fn release_to_every_agent(
    state: &classis_server::fleet::AppState,
    configurations: &[&str],
) -> usize {
    for agent in state.snapshot() {
        let uid = opamp::uid::InstanceUid::parse(&agent.instance_uid).expect("a uid");
        let mut labels = agent.labels.clone();
        labels.insert(CHANNEL.0.to_string(), CHANNEL.1.to_string());
        assert!(
            state.set_labels(&uid, labels).is_ok(),
            "label {} into the channel",
            agent.instance_uid
        );
    }
    release(state, FLEET_DEPLOYMENT, &[CHANNEL], configurations)
}

/// The Package Roots of these tests: `ours`, which the Client under test trusts through
/// [`classis_core::package::DEBUG_ROOT_ENV`] — a debug build only — and the Server too, and
/// `theirs`, which only the Server trusts, so a signature it holds can still fail the Client's own
/// check.
#[allow(dead_code)] // each integration-test binary uses a different subset of this scaffolding
pub struct PackageRoots {
    pub ours: classis_core::package::testing::TestRoot,
    pub signer: classis_core::package::testing::TestSigner,
    pub theirs: classis_core::package::testing::TestRoot,
    pub their_signer: classis_core::package::testing::TestSigner,
}

#[allow(dead_code)]
pub fn package_roots() -> &'static PackageRoots {
    static ROOTS: std::sync::OnceLock<PackageRoots> = std::sync::OnceLock::new();
    ROOTS.get_or_init(|| {
        let ours = classis_core::package::testing::TestRoot::new();
        let theirs = classis_core::package::testing::TestRoot::new();
        PackageRoots {
            signer: ours.signer(),
            their_signer: theirs.signer(),
            ours,
            theirs,
        }
    })
}

/// The file the Client under test reads `ours` from through
/// [`classis_core::package::DEBUG_ROOT_ENV`]: in `dir`, a directory the test owns — beside its
/// configuration — so it goes when the test's temporary directory does. Created exclusively; a
/// second Client of the same test finds the same Root there.
#[allow(dead_code)]
pub fn package_root_file(dir: &Path) -> std::path::PathBuf {
    use std::io::Write as _;
    let path = dir.join("test-package-root.der");
    let der = &package_roots().ours.der;
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
    {
        Ok(mut file) => file.write_all(der).expect("write the test Package Root"),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => assert_eq!(
            &std::fs::read(&path).expect("read the test Package Root"),
            der,
            "{} holds another Root",
            path.display()
        ),
        Err(e) => panic!("{}: {e}", path.display()),
    }
    path
}

/// A Server's package store on `dir`, checking signatures up to both test Roots.
#[allow(dead_code)]
pub fn server_store(dir: &Path) -> classis_server::packages::PackageStore {
    classis_server::packages::PackageStore::open(dir.to_path_buf())
        .expect("store")
        .with_verifier(Box::new(server_verifier()))
}

/// The Server's signature check, up to both test Package Roots.
#[allow(dead_code)]
pub fn server_verifier() -> classis_server::config::RootsVerifier {
    let roots = package_roots();
    classis_server::config::RootsVerifier::new(
        classis_core::package::Roots::from_der([
            roots.ours.der.as_slice(),
            roots.theirs.der.as_slice(),
        ])
        .expect("test roots"),
    )
}

/// The version a Client binary reports for itself (baked in at build time). A package of it must
/// be offered under exactly this version, because the staged binary's self-check compares the two.
#[allow(dead_code)] // each integration-test binary uses a different subset of this support
pub fn version_of(binary: &std::path::Path) -> String {
    let output = std::process::Command::new(binary)
        .arg("--version")
        .output()
        .expect("run --version");
    let text = String::from_utf8_lossy(&output.stdout);
    text.split_whitespace()
        .last()
        .expect("a version in the output")
        .to_string()
}

/// A `file://` URL for a local path, spelled the way git wants it on every platform.
///
/// `file://` rather than a plain path, for two reasons that only bite in CI: git ignores `--depth`
/// on a local path, and it refuses the local-clone optimisation against a *shallow* source — which
/// is what `actions/checkout` leaves behind at its default depth of one. Windows then needs the
/// spelling fixed twice over: canonicalisation there yields an extended-length path (`\\?\C:\…`)
/// and native separators, and neither belongs in a URL. Getting this wrong is what `exit code: 128`
/// on the Windows runner looked like, so the shape is pinned by a test that runs everywhere.
#[allow(dead_code)] // each integration-test binary uses a different subset of this support
pub fn file_url(path: &std::path::Path) -> String {
    let text = path.display().to_string();
    let text = text
        .strip_prefix(r"\\?\")
        .unwrap_or(&text)
        .replace('\\', "/");
    // `file://` plus a path that already starts with `/` gives the three slashes a URL needs; a
    // Windows path starts with its drive letter and has to be given the third.
    if text.starts_with('/') {
        format!("file://{text}")
    } else {
        format!("file:///{text}")
    }
}

/// A Client binary built as `version` with the override the build script documents
/// (`OPAMP_PRODUCT_VERSION`), and its version as an operator would type it — another release of the
/// Client than the one under test, which an update needs on one side or the other.
///
/// It is built from a **tagless clone** of this repository rather than from the checkout itself,
/// and that is the whole reason a clone appears in a test: `build.rs` refuses a build whose
/// `OPAMP_PRODUCT_VERSION` disagrees with a release tag on HEAD (the drift rule), so this
/// helper broke on precisely the commits a release is cut from. The clone carries no tags, so the
/// override is the only version statement there is and the build is an ordinary `-dev` one.
///
/// What that costs: the artifact is built from the **committed** state. Uncommitted changes to the
/// Client are in the binary under test but not in the one built here, which for what these tests
/// assert — a program that self-checks at the offered version, comes up, and reports `Installed` —
/// is a difference that does not show. Cheap after the first run: the clone is refreshed to HEAD
/// and both it and its target directory are kept under `CARGO_TARGET_TMPDIR`, without debug info.
#[allow(dead_code)] // each integration-test binary uses a different subset of this support
pub fn client_built_as(version: &str) -> (std::path::PathBuf, String) {
    use std::path::Path;
    use std::process::Command;
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("client-{version}"));
    let checkout = root.join("checkout");
    let target = root.join("target");
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("the workspace root resolves");
    let url = file_url(&workspace);

    let git = |args: &[&str], what: &str| {
        let out = Command::new("git")
            .args(args)
            .output()
            .unwrap_or_else(|e| panic!("cannot run git to {what}: {e}"));
        // stderr, not just the code: this runs on two platforms in CI, where `exit code:
        // 128` on its own says nothing about which of them git objected to.
        assert!(
            out.status.success(),
            "cannot {what}: {}\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    };
    // A clone that did not finish leaves a directory git will not clone into again ("already
    // exists and is not an empty directory") while `Cargo.toml` is still missing, so the two
    // branches below cannot be chosen by the presence of a file the reuse path needs. Ask
    // instead whether there is a repository to fetch into, and clear anything else out of the
    // way -- `target/` survives between CI runs, which is what makes a half-written clone here
    // outlive the run that abandoned it.
    let reusable = checkout.join(".git").exists() && checkout.join("Cargo.toml").exists();
    if !reusable && checkout.exists() {
        std::fs::remove_dir_all(&checkout).expect("clear an unusable checkout");
    }
    if reusable {
        // Kept between runs, so it has to follow HEAD rather than stay where it was cloned.
        let dir = checkout.to_string_lossy().to_string();
        git(
            &[
                "-C",
                &dir,
                "fetch",
                "--no-tags",
                "--depth",
                "1",
                &url,
                "HEAD",
            ],
            "fetch the sources to build another Client from",
        );
        git(
            &["-C", &dir, "reset", "--hard", "FETCH_HEAD"],
            "move the other Client's sources to HEAD",
        );
    } else {
        std::fs::create_dir_all(&root).expect("create the build directory");
        git(
            &[
                "clone",
                "--no-tags",
                "--depth",
                "1",
                &url,
                &checkout.to_string_lossy(),
            ],
            "clone the sources to build another Client from",
        );
    }

    // `--no-tags` is the intent; this is the guarantee. The whole point of the clone is a HEAD
    // no release tag points at, and a tag that arrived anyway — by a git that copies refs
    // on a local optimisation, or by a source whose refs moved — would put the drift rule back
    // in the way with a message nobody would connect to this helper.
    let dir = checkout.to_string_lossy().to_string();
    let listed = Command::new("git")
        .args(["-C", &dir, "tag", "-l"])
        .output()
        .expect("list the clone's tags");
    for tag in String::from_utf8_lossy(&listed.stdout).lines() {
        let tag = tag.trim();
        if !tag.is_empty() {
            git(&["-C", &dir, "tag", "-d", tag], "drop a tag from the clone");
        }
    }

    let release = !cfg!(debug_assertions);
    let mut build = Command::new(env!("CARGO"));
    build
        .current_dir(&checkout)
        .args(["build", "-p", "classis-agent", "--bin", "supervisor"])
        .env("OPAMP_PRODUCT_VERSION", version)
        .env("CARGO_TARGET_DIR", &target)
        // Nothing here is debugged; the binary only has to run and to say what it is.
        .env("CARGO_PROFILE_DEV_DEBUG", "0");
    if release {
        build.arg("--release");
    }
    let status = build.status().expect("run cargo");
    assert!(
        status.success(),
        "building the Client {version} failed: {status}"
    );

    let binary = target
        .join(if release { "release" } else { "debug" })
        .join(classis_agent::service::layout::BINARY_FILENAME);
    let full = version_of(&binary);
    let identity = classis_core::version::identity(&full)
        .unwrap_or_else(|| panic!("{full:?} is not a version"))
        .to_string();
    assert!(
        identity.starts_with(version),
        "the override did not reach the build: {full:?}"
    );
    (binary, identity)
}
