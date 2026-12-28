//! The install an operator runs, end to end: the one-liner `classis-server-cli enrol-command`
//! prints, pasted into an elevated PowerShell or a root shell, against a real Server.
//!
//! Every other test of the install stops short of it. `install_script` runs the scripts, or pieces
//! of them, against stubs, and `service_smoke` registers the service with the Client's own
//! `service install`. Here nothing is stood in for: the Server serves the script and a signed Client
//! archive from its own install routes, the script fetches and unpacks it and has the Client install
//! itself as a service under the SCM or systemd and enrol, and the service, under the account the
//! script gives it, has to reach the Server and report itself in the fleet.
//!
//! Two tests, for the two places a host meets the install routes:
//!
//! - **Windows, over TLS** — the first install, run on every pull request by the `client-windows`
//!   job. The Server speaks plaintext and leaves TLS to a reverse proxy, so its Agent plane is
//!   served behind the TLS 1.3 listener of `opamp`, with a certificate for `127.0.0.1` from a CA of
//!   the test's own. That CA is trusted the way an operator's would be, in the machine's `Root`
//!   store, because the install relaxes no check: the script's fetch under the TLS version its
//!   `Set-Tls` picks, `enrol` and the service all verify against the machine's trust.
//! - **Windows and Linux, an older release and the update** — `-Version`/`--version` installs a
//!   Client numbered as an older release than the Server's (this commit's code, built under that
//!   number: what is tested is the route by version and the update, not compatibility with the
//!   real old release), and the fleet then updates it to the Server's own through a rollout, under the real service manager: the Client stages the new version, exits, and the SCM
//!   or systemd has to start it again for it to report `Installed`. Run weekly by the
//!   `service-smoke` workflow, since it builds a second Client first. Over loopback plaintext, which
//!   both scripts allow for `127.0.0.1`: TLS is the first test's.
//!
//! **Ignored by default**: they register the `classis` service and write its directories, and the
//! first adds a CA to the machine's trust, so they need an Administrator or root and change the
//! machine. Run them only on a host you are willing to have the service installed on, from an
//! elevated shell (`sudo -E` on Linux), in a debug build — the update needs the debug-only test
//! Package Root:
//!
//! ```console
//! cargo test -p classis-agent --test install_e2e -- --ignored --nocapture
//! ```
//!
//! They refuse a host that already has the service, the Client's directories or its `PATH` link,
//! and remove what they add when they end, by failure too: the service, the CA, the test Package
//! Root given to the service, and the Client's directories. A run killed outright leaves them to
//! remove by hand. On Linux the `classis` account `install.sh` creates stays.
#![cfg(any(windows, target_os = "linux"))]

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use classis_agent::service::layout::BINARY_FILENAME;
use classis_agent::service::manager::{
    default_layout_root, default_root, registered_state_dir, service_name, NativeService,
};
use classis_agent::service::{ServiceControl, ServiceLevel, ServiceState};
use classis_server::fleet::{AgentView, AppState, PackageOffering};
use classis_server::packages::{PackageId, PackageStore, Platform};

/// The Agent type the Client's own Agent reports, and the one its Package is stored under.
const CLIENT_AGENT_TYPE: &str = "supervisor";

/// The older release the update test installs first: the oldest the install routes serve.
const OLDER_RELEASE: &str = classis_server::api::OLDEST_INSTALLED_CLIENT;

/// How long the installed service gets to reach the Server and report itself.
const REPORTED_WITHIN: Duration = Duration::from_secs(120);

/// How long the update gets, from the rollout to `Installed`: a download, a self-check and a
/// restart by the service manager after its delay.
const UPDATED_WITHIN: Duration = Duration::from_secs(300);

fn service() -> NativeService {
    NativeService::new(ServiceLevel::System)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The tests of this file, one at a time: each installs the machine's one `classis` service.
fn one_at_a_time() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The Platform of this machine, the one the scripts ask the install routes for.
fn this_host() -> Platform {
    Platform::new(std::env::consts::OS, std::env::consts::ARCH).expect("this host has a platform")
}

/// Runs a PowerShell script file with `env` set, the way the operator's elevated console would run
/// what they paste.
///
/// `PSModulePath` is dropped: run from PowerShell 7, as the CI steps are, it names PowerShell 7's
/// modules, which Windows PowerShell then loads in place of its own and loses the `Cert:` drive.
#[cfg(windows)]
fn powershell_file(script: &Path, env: &[(&str, &Path)]) -> Output {
    let mut command = Command::new("powershell.exe");
    command
        .env_remove("PSModulePath")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(script)
        .stdin(Stdio::null());
    for (name, value) in env {
        command.env(name, value);
    }
    command.output().expect("run powershell.exe")
}

/// Runs the enrol command as the operator pastes it: into PowerShell on Windows, into a shell on
/// Linux.
fn paste(dir: &Path, command: &str) -> Output {
    #[cfg(windows)]
    {
        let pasted = dir.join("pasted.ps1");
        std::fs::write(&pasted, format!("{command}\n")).expect("write the pasted command");
        powershell_file(&pasted, &[])
    }
    #[cfg(target_os = "linux")]
    {
        let _ = dir;
        Command::new("sh")
            .args(["-c", command])
            .stdin(Stdio::null())
            .output()
            .expect("run sh")
    }
}

/// Removes what the install put on the machine, however the test ends: the service, the test
/// Package Root given to it, and the Client's directories (and on Linux its `PATH` link).
struct Installed {
    created: Vec<PathBuf>,
}

impl Installed {
    /// What the install will create, refused if any of it is there already: a host's own
    /// install, or what a killed run left, is not this test's to overwrite or remove.
    fn before() -> Installed {
        let mut paths = vec![default_root(ServiceLevel::System).expect("the data root")];
        let layout = default_layout_root(ServiceLevel::System).expect("the layout root");
        if !paths.contains(&layout) {
            paths.push(layout);
        }
        #[cfg(target_os = "linux")]
        paths.extend([PathBuf::from("/usr/bin/classis"), dropin_dir()]);
        for path in &paths {
            assert!(
                std::fs::symlink_metadata(path).is_err(),
                "{} exists already — remove it before running this",
                path.display()
            );
        }
        Installed { created: paths }
    }
}

impl Drop for Installed {
    fn drop(&mut self) {
        let _ = service().stop();
        // The test's own copy of the Client: the installed one lives under a root removed below.
        let _ = Command::new(env!("CARGO_BIN_EXE_supervisor"))
            .args(["--config", "supervisor.toml", "service", "uninstall"])
            .output();
        for path in &self.created {
            // The stopped service's process may still hold a file for a moment.
            for _ in 0..20 {
                let removed = match std::fs::symlink_metadata(path) {
                    Err(_) => true,
                    Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(path).is_ok(),
                    Ok(_) => std::fs::remove_file(path).is_ok(),
                };
                if removed {
                    break;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        }
        #[cfg(target_os = "linux")]
        let _ = Command::new("systemctl").arg("daemon-reload").status();
    }
}

/// The Client archive the release packs: a `.tar.gz` holding the program alone, under the name
/// the scripts unpack.
fn client_archive(program: &Path) -> Vec<u8> {
    let bytes = std::fs::read(program).expect("read the Client binary");
    let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut builder = tar::Builder::new(encoder);
    let mut header = tar::Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o755);
    builder
        .append_data(&mut header, BINARY_FILENAME, bytes.as_slice())
        .expect("pack the Client");
    builder
        .into_inner()
        .expect("finish the tar")
        .finish()
        .expect("finish the gzip")
}

/// Stores `program` as the Client `version` for this machine, signed by the test Package Signer.
fn store_client(store: &PackageStore, version: &str, program: &Path) -> PackageId {
    let id = PackageId::new(CLIENT_AGENT_TYPE, version).expect("package id");
    store.create(&id).expect("create the Package");
    store
        .put_entry(&id, &this_host(), client_archive(program))
        .expect("store the Client archive");
    let (sha256, _) = store
        .artifact(&id, &this_host())
        .expect("the archive is stored");
    let signature =
        common::package_roots()
            .signer
            .sign_artifact(&id.agent_type, &id.version, &sha256);
    store
        .put_signature(&id, &this_host(), signature)
        .expect("sign the Client archive");
    id
}

/// The fleet state over `store`, with the Deployments armed.
fn state_over(dir: &Path, store: PackageStore) -> AppState {
    AppState::new(dir.join("fleet-configs"))
        .expect("configs")
        .with_packages(Some(PackageOffering::new(dir, store).expect("deployments")))
}

/// This build's Client: the version the install routes serve without `-Version`.
fn own_version() -> &'static str {
    classis_server::api::own_client_version().expect("this build names a version")
}

/// The Client's own Agent, connected, once it satisfies `test`.
fn client_agent(state: &AppState, test: impl Fn(&AgentView) -> bool) -> Option<AgentView> {
    state
        .snapshot()
        .into_iter()
        .find(|a| a.service_name == CLIENT_AGENT_TYPE && a.connected && test(a))
}

/// The version an Agent reports, as a Package is stored under it.
fn identity(agent: &AgentView) -> Option<&str> {
    classis_core::version::identity(&agent.service_version)
}

/// Waits up to `within` for the Client's own Agent to satisfy `test`, and fails with what decides
/// a failed wait.
fn wait_for_client(
    state: &AppState,
    what: &str,
    within: Duration,
    test: impl Fn(&AgentView) -> bool,
) -> AgentView {
    let deadline = Instant::now() + within;
    loop {
        if let Some(agent) = client_agent(state, &test) {
            return agent;
        }
        assert!(
            Instant::now() < deadline,
            "timed out after {within:?} waiting for {what}{}",
            diagnosis(state)
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// What decides a failed wait: the service manager's view, what the fleet sees, and the Client's
/// log.
fn diagnosis(state: &AppState) -> String {
    #[cfg(windows)]
    let manager = Command::new("sc")
        .args(["queryex", service_name()])
        .output();
    #[cfg(target_os = "linux")]
    let manager = Command::new("journalctl")
        .args(["-u", &format!("{}.service", service_name())])
        .args(["-n", "80", "--no-pager"])
        .output();
    let manager = manager.map(|out| text(&out.stdout)).unwrap_or_default();
    let fleet: Vec<String> = state
        .snapshot()
        .iter()
        .map(|a| {
            let packages: Vec<String> = a
                .packages
                .iter()
                .map(|p| format!("{} {} {}", p.name, p.version, p.status))
                .collect();
            format!(
                "{} {} connected={} healthy={} {} packages=[{}] {}",
                a.service_name,
                a.service_version,
                a.connected,
                a.healthy,
                a.health_status,
                packages.join(", "),
                a.package_error
            )
        })
        .collect();
    let log = registered_state_dir(ServiceLevel::System)
        .ok()
        .flatten()
        .and_then(|dir| std::fs::read_dir(dir.join("logs")).ok())
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter_map(|entry| std::fs::read_to_string(entry.path()).ok())
                .collect::<String>()
        })
        .unwrap_or_default();
    format!(
        "\n--- service manager ---\n{manager}\n--- fleet ---\n{}\n--- Client log ---\n{log}",
        fleet.join("\n")
    )
}

/// Fails unless the script ran to its end.
fn assert_installed(out: &Output, command: &str, state: &AppState) {
    assert!(
        out.status.success() && text(&out.stdout).contains("Installed and enrolled"),
        "the enrol command failed ({}):\n--- command ---\n{command}\n--- stdout ---\n{}\n--- stderr ---\n{}{}",
        out.status,
        text(&out.stdout),
        text(&out.stderr),
        diagnosis(state)
    );
}

fn refuse_an_installed_service() {
    assert_eq!(
        service().state().expect("query the service"),
        ServiceState::NotInstalled,
        "a {} service is installed already — remove it before running this",
        service_name()
    );
}

/// The test CA, trusted in `Cert:\LocalMachine\Root` while this lives. Found again by its
/// thumbprint, which `Import-Certificate` answers with, so nothing else in the store is touched.
#[cfg(windows)]
struct TrustedCa {
    thumbprint: String,
    dir: PathBuf,
}

#[cfg(windows)]
impl TrustedCa {
    fn import(dir: &Path, der: &[u8]) -> TrustedCa {
        let certificate = dir.join("test-ca.cer");
        std::fs::write(&certificate, der).expect("write the test CA");
        let script = dir.join("import-ca.ps1");
        std::fs::write(
            &script,
            "$ErrorActionPreference = 'Stop'\n\
             (Import-Certificate -FilePath $env:CLASSIS_TEST_CA \
             -CertStoreLocation Cert:\\LocalMachine\\Root).Thumbprint\n",
        )
        .expect("write the import script");
        let out = powershell_file(&script, &[("CLASSIS_TEST_CA", &certificate)]);
        assert!(
            out.status.success(),
            "cannot trust the test CA:\n{}{}",
            text(&out.stdout),
            text(&out.stderr)
        );
        let thumbprint = text(&out.stdout).trim().to_string();
        assert!(
            !thumbprint.is_empty() && thumbprint.chars().all(|c| c.is_ascii_hexdigit()),
            "Import-Certificate answered no thumbprint: {thumbprint:?}"
        );
        TrustedCa {
            thumbprint,
            dir: dir.to_path_buf(),
        }
    }
}

#[cfg(windows)]
impl Drop for TrustedCa {
    fn drop(&mut self) {
        let script = self.dir.join("remove-ca.ps1");
        let body = format!(
            "$ErrorActionPreference = 'Stop'\n\
             Remove-Item -LiteralPath 'Cert:\\LocalMachine\\Root\\{}'\n",
            self.thumbprint
        );
        let removed = std::fs::write(&script, body)
            .map(|()| powershell_file(&script, &[]))
            .map(|out| out.status.success());
        if !matches!(removed, Ok(true)) {
            eprintln!(
                "warning: the test CA {} is still trusted in Cert:\\LocalMachine\\Root — remove it by hand",
                self.thumbprint
            );
        }
    }
}

/// A CA of the test's own, and a certificate for `127.0.0.1` it issued, with its key.
#[cfg(windows)]
struct Pki {
    ca_der: Vec<u8>,
    identity: opamp::tls::Identity,
}

#[cfg(windows)]
fn pki() -> Pki {
    let ca_key = rcgen::KeyPair::generate().expect("CA key");
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("CA params");
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "classis Windows install test CA");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let ca = ca_params.self_signed(&ca_key).expect("CA certificate");
    let issuer = rcgen::Issuer::from_ca_cert_pem(&ca.pem(), ca_key).expect("issuer");
    let key = rcgen::KeyPair::generate().expect("server key");
    let mut params =
        rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).expect("server params");
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let cert = params.signed_by(&key, &issuer).expect("server certificate");
    Pki {
        ca_der: ca.der().to_vec(),
        identity: opamp::tls::Identity {
            cert_pem: cert.pem().into_bytes(),
            key_pem: key.serialize_pem().into_bytes(),
        },
    }
}

/// The one-liner on a clean Windows host: the service is installed under the SCM, enrolled,
/// running, and its Agent reaches the Server over TLS and reports healthy.
#[cfg(windows)]
#[test]
#[ignore = "installs the classis service and trusts a test CA; run with --ignored in the client-windows job"]
fn on_windows_the_enrol_command_installs_a_service_that_reports_healthy_over_tls() {
    let _serial = one_at_a_time();
    refuse_an_installed_service();
    let dir = tempfile::tempdir().expect("tempdir");
    let pki = pki();
    let _trusted = TrustedCa::import(dir.path(), &pki.ca_der);

    let store = common::server_store(&dir.path().join("store"));
    store_client(
        &store,
        own_version(),
        Path::new(env!("CARGO_BIN_EXE_supervisor")),
    );
    let state = Arc::new(state_over(dir.path(), store));
    let admission = common::Admission::new(dir.path());
    let tls = opamp::server::listen::ServerTls {
        identity: pki.identity,
    }
    .rustls_config()
    .expect("the TLS configuration");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    runtime.spawn(
        opamp::server::listen::Listener::new(listener, opamp::server::listen::Handle::new())
            .with_tls(tls)
            .serve(admission.app(state.clone())),
    );

    let command = classis_admin::render::install_command(
        &format!("https://{addr}"),
        &admission.key,
        classis_admin::render::Os::Windows,
        None,
    );
    let _installed = Installed::before();
    assert_installed(&paste(dir.path(), &command), &command, &state);

    let agent = wait_for_client(
        &state,
        "the installed Client to report healthy",
        REPORTED_WITHIN,
        |a| a.healthy,
    );
    assert_eq!(
        service().state().expect("query the service"),
        ServiceState::Running,
        "the Agent reported, but the SCM does not run the service{}",
        diagnosis(&state)
    );
    println!(
        "installed and healthy: {} {} over https://{addr}",
        agent.service_name, agent.service_version
    );
}

/// Where the update test gives the systemd unit the test Package Root: a drop-in beside the unit,
/// removed with it.
#[cfg(target_os = "linux")]
fn dropin_dir() -> PathBuf {
    PathBuf::from(format!("/etc/systemd/system/{}.service.d", service_name()))
}

/// Has the installed service trust the test Package Root through
/// [`classis_core::package::DEBUG_ROOT_ENV`], as a debug build reads it, and restarts it. The
/// scripts start the service as they enrol it, so the variable is set after and takes effect at
/// the restart: in the service's `Environment` value on Windows, and in a drop-in on Linux, the
/// Root file beside it, where the service's own account can read it.
fn give_the_service_the_test_root(dir: &Path) {
    #[cfg(windows)]
    {
        let root = common::package_root_file(dir);
        let script = dir.join("service-environment.ps1");
        std::fs::write(
            &script,
            format!(
                "$ErrorActionPreference = 'Stop'\n\
                 New-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\{}' \
                 -Name Environment -PropertyType MultiString -Force \
                 -Value @(\"{}=$env:CLASSIS_TEST_ROOT\") | Out-Null\n",
                service_name(),
                classis_core::package::DEBUG_ROOT_ENV
            ),
        )
        .expect("write the environment script");
        let out = powershell_file(&script, &[("CLASSIS_TEST_ROOT", &root)]);
        assert!(
            out.status.success(),
            "cannot give the service the test Root:\n{}{}",
            text(&out.stdout),
            text(&out.stderr)
        );
    }
    #[cfg(target_os = "linux")]
    {
        let _ = dir;
        use std::os::unix::fs::PermissionsExt as _;
        let dropin = dropin_dir();
        std::fs::create_dir_all(&dropin).expect("the drop-in directory");
        let root = common::package_root_file(&dropin);
        // Readable by the service's account whatever the umask of the shell that runs this.
        for (path, mode) in [(&dropin, 0o755), (&root, 0o644)] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
                .expect("make the test Root readable");
        }
        std::fs::write(
            dropin.join("test-package-root.conf"),
            format!(
                "[Service]\nEnvironment={}={}\n",
                classis_core::package::DEBUG_ROOT_ENV,
                root.display()
            ),
        )
        .expect("write the drop-in");
        let reloaded = Command::new("systemctl")
            .arg("daemon-reload")
            .status()
            .expect("run systemctl daemon-reload");
        assert!(reloaded.success(), "systemctl daemon-reload failed");
    }
    service().stop().expect("stop the service");
    service().start().expect("start the service again");
}

/// An older release installed by the enrol command with `-Version`, then updated by the fleet to
/// the Server's own Client through a rollout: the service manager restarts the Client into the new
/// version, which reports it `Installed`.
/// Verifies: G-11
#[test]
#[ignore = "installs the classis service and builds a second Client; run with --ignored in the service-smoke workflow"]
fn an_older_release_installed_by_the_enrol_command_is_updated_by_the_fleet() {
    if !cfg!(debug_assertions) {
        panic!("a release build ignores the test Package Root the update is signed by: run this in a debug build");
    }
    let _serial = one_at_a_time();
    refuse_an_installed_service();
    let dir = tempfile::tempdir().expect("tempdir");
    let (older, older_identity) = common::client_built_as(OLDER_RELEASE);

    // The older build names itself as a `-dev` build; the install routes serve releases alone, so it
    // is stored under the release it stands for.
    let store = common::server_store(&dir.path().join("store"));
    store_client(&store, OLDER_RELEASE, &older);
    let newer = store_client(
        &store,
        own_version(),
        Path::new(env!("CARGO_BIN_EXE_supervisor")),
    );
    let state = Arc::new(state_over(dir.path(), store));
    let admission = common::Admission::new(dir.path());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    runtime.spawn(
        opamp::server::listen::Listener::new(listener, opamp::server::listen::Handle::new())
            .serve(admission.app(state.clone())),
    );

    #[cfg(windows)]
    let os = classis_admin::render::Os::Windows;
    #[cfg(target_os = "linux")]
    let os = classis_admin::render::Os::Linux;
    let command = classis_admin::render::install_command(
        &format!("http://{addr}"),
        &admission.key,
        os,
        Some(OLDER_RELEASE),
    );
    let _installed = Installed::before();
    assert_installed(&paste(dir.path(), &command), &command, &state);
    wait_for_client(&state, "the older Client to report", REPORTED_WITHIN, |a| {
        identity(a) == Some(older_identity.as_str())
    });

    give_the_service_the_test_root(dir.path());
    let deployments = state.deployment_store().expect("deployments are armed");
    let selector = BTreeMap::from([("service.name".to_string(), CLIENT_AGENT_TYPE.to_string())]);
    deployments.put("stable", selector).expect("ring");
    deployments
        .put_package("stable", &newer, true)
        .expect("the Server's Client into the ring");
    // Retried until it reaches the Agent: one restarted a moment ago may not be fitted yet.
    let deadline = Instant::now() + REPORTED_WITHIN;
    loop {
        let rolled = state.rollout_deployment("stable");
        if matches!(rolled, Ok(reached) if reached > 0) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the rollout reached no Agent: {rolled:?}{}",
            diagnosis(&state)
        );
        std::thread::sleep(Duration::from_millis(500));
    }

    wait_for_client(
        &state,
        "the update to be reported Installed",
        UPDATED_WITHIN,
        |a| {
            identity(a) == Some(own_version())
                && a.packages.iter().any(|p| {
                    p.name == CLIENT_AGENT_TYPE
                        && p.version == own_version()
                        && p.status == "Installed"
                })
        },
    );
    assert_eq!(
        service().state().expect("query the service"),
        ServiceState::Running,
        "the update was reported, but the service manager does not run the service{}",
        diagnosis(&state)
    );
}
