//! The Windows install an operator runs, end to end: the one-liner `classis-server-cli
//! enrol-command` prints, pasted into an elevated PowerShell, against a real Server over TLS.
//!
//! Every other Windows test of the install stops short of it. `install_script` runs pieces of
//! `install.ps1` against stub servers, and `service_smoke` registers the service with the Client's
//! own `service install`, enrolled over plaintext. Here nothing is stood in for: the Server serves
//! the script and a signed Client archive from its own install routes, `install.ps1` fetches them
//! under the TLS version its `Set-Tls` picks, unpacks the archive, and has the Client install
//! itself as a service under the SCM and enrol; the service, running as `LocalSystem`, then has to
//! reach the Server over TLS and report itself healthy in the fleet.
//!
//! The Server speaks plaintext and leaves TLS to a reverse proxy, so the Agent plane here is served
//! behind the TLS 1.3 listener of `opamp`, with a certificate for `127.0.0.1` from a CA of the
//! test's own. That CA is trusted the way an operator's would be, in the machine's `Root` store,
//! because the install relaxes no check: the script's fetch and the Client both verify against the
//! machine's trust.
//!
//! **Ignored by default**: it registers the `classis` service, writes `%ProgramData%\classis` and
//! adds a CA to the machine's trust, so it needs an Administrator and changes the machine. The
//! `client-windows` job runs it with `--ignored` on an ephemeral runner; locally, run it only on a
//! Windows host you are willing to have the service installed on, from an elevated shell:
//!
//! ```console
//! cargo test -p classis-agent --test install_e2e -- --ignored --nocapture
//! ```
//!
//! Everything it adds is removed however it ends: the service, the CA, and the data root unless it
//! was there before.
#![cfg(windows)]

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use classis_agent::service::manager::{default_root, registered_state_dir, NativeService};
use classis_agent::service::{ServiceControl, ServiceLevel, ServiceState};
use classis_server::fleet::{AgentView, AppState, PackageOffering};
use classis_server::packages::{PackageId, Platform};

/// The Agent type the Client's own Agent reports, and the one its Package is stored under.
const CLIENT_AGENT_TYPE: &str = "supervisor";

/// How long the installed service gets to reach the Server and report healthy.
const HEALTHY_WITHIN: Duration = Duration::from_secs(120);

fn service() -> NativeService {
    NativeService::new(ServiceLevel::System)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Runs a PowerShell script file with `env` set, the way the operator's elevated console would run
/// what they paste.
fn powershell_file(script: &Path, env: &[(&str, &Path)]) -> Output {
    let mut command = Command::new("powershell.exe");
    command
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

/// The test CA, trusted in `Cert:\LocalMachine\Root` while this lives. Found again by its
/// thumbprint, which `Import-Certificate` answers with, so nothing else in the store is touched.
struct TrustedCa {
    thumbprint: String,
    dir: PathBuf,
}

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

impl Drop for TrustedCa {
    fn drop(&mut self) {
        let script = self.dir.join("remove-ca.ps1");
        let body = format!(
            "Remove-Item -LiteralPath 'Cert:\\LocalMachine\\Root\\{}'\n",
            self.thumbprint
        );
        if std::fs::write(&script, body).is_ok() {
            let _ = powershell_file(&script, &[]);
        }
    }
}

/// Removes what the install put on the machine, however the test ends: the service, and the data
/// root when this test is what created it.
struct Installed {
    root: PathBuf,
    root_was_there: bool,
}

impl Drop for Installed {
    fn drop(&mut self) {
        let _ = service().stop();
        // The test's own copy of the Client: the installed one lives under the root removed below.
        let _ = Command::new(env!("CARGO_BIN_EXE_supervisor"))
            .args(["--config", "supervisor.toml", "service", "uninstall"])
            .output();
        if self.root_was_there {
            return;
        }
        // The stopped service's process may still hold a file for a moment.
        for _ in 0..20 {
            if std::fs::remove_dir_all(&self.root).is_ok() || !self.root.exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }
}

/// The Client archive the release packs for Windows: a `.tar.gz` holding `supervisor.exe` alone.
fn client_archive(program: &Path) -> Vec<u8> {
    let bytes = std::fs::read(program).expect("read the Client binary");
    let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut builder = tar::Builder::new(encoder);
    let mut header = tar::Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o755);
    header.set_cksum();
    builder
        .append_data(&mut header, "supervisor.exe", bytes.as_slice())
        .expect("pack the Client");
    builder
        .into_inner()
        .expect("finish the tar")
        .finish()
        .expect("finish the gzip")
}

/// A CA of the test's own, and a certificate for `127.0.0.1` it issued, with its key.
struct Pki {
    ca_der: Vec<u8>,
    identity: opamp::tls::Identity,
}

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

/// The fleet state with a package store that holds this build's Client for `windows/amd64`,
/// signed by the test Package Signer: what the install routes serve.
fn state_offering_this_client(dir: &Path) -> AppState {
    let version = classis_server::api::own_client_version().expect("this build names a version");
    let store = common::server_store(&dir.join("store"));
    let id = PackageId::new(CLIENT_AGENT_TYPE, version).expect("package id");
    let windows = Platform::new("windows", "amd64").expect("platform");
    store.create(&id).expect("create the Package");
    store
        .put_entry(
            &id,
            &windows,
            client_archive(Path::new(env!("CARGO_BIN_EXE_supervisor"))),
        )
        .expect("store the Client archive");
    let (sha256, _) = store
        .artifact(&id, &windows)
        .expect("the archive is stored");
    let signature =
        common::package_roots()
            .signer
            .sign_artifact(&id.agent_type, &id.version, &sha256);
    store
        .put_signature(&id, &windows, signature)
        .expect("sign the Client archive");
    AppState::new(dir.join("fleet-configs"))
        .expect("configs")
        .with_packages(Some(PackageOffering::new(dir, store).expect("deployments")))
}

/// The Client's own Agent once it is connected and healthy.
fn healthy_client(state: &AppState) -> Option<AgentView> {
    state
        .snapshot()
        .into_iter()
        .find(|a| a.service_name == CLIENT_AGENT_TYPE && a.connected && a.healthy)
}

/// What decides a failed wait: the service's state, what the fleet sees, and the Client's log.
fn diagnosis(state: &AppState) -> String {
    let scm = Command::new("sc")
        .args(["queryex", classis_agent::service::manager::service_name()])
        .output()
        .map(|out| text(&out.stdout))
        .unwrap_or_default();
    let fleet: Vec<String> = state
        .snapshot()
        .iter()
        .map(|a| {
            format!(
                "{} {} connected={} healthy={} {}",
                a.service_name, a.service_version, a.connected, a.healthy, a.health_status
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
        "\n--- sc queryex ---\n{scm}\n--- fleet ---\n{}\n--- Client log ---\n{log}",
        fleet.join("\n")
    )
}

/// The one-liner on a clean host: the service is installed under the SCM, enrolled, running, and
/// its Agent reaches the Server over TLS and reports healthy.
#[test]
#[ignore = "installs the classis service and trusts a test CA; run with --ignored in the client-windows job"]
fn the_enrol_command_installs_a_service_that_reports_healthy_over_tls() {
    assert_eq!(
        service().state().expect("query the service"),
        ServiceState::NotInstalled,
        "a {} service is installed already — remove it before running this",
        classis_agent::service::manager::service_name()
    );
    let root = default_root(ServiceLevel::System).expect("the data root");
    let root_was_there = root.exists();

    let dir = tempfile::tempdir().expect("tempdir");
    let pki = pki();
    let _trusted = TrustedCa::import(dir.path(), &pki.ca_der);

    let state = Arc::new(state_offering_this_client(dir.path()));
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
    let pasted = dir.path().join("pasted.ps1");
    std::fs::write(&pasted, format!("{command}\n")).expect("write the pasted command");
    let _installed = Installed {
        root,
        root_was_there,
    };
    let out = powershell_file(&pasted, &[]);
    assert!(
        out.status.success(),
        "the enrol command failed:\n--- command ---\n{command}\n--- stdout ---\n{}\n--- stderr ---\n{}{}",
        text(&out.stdout),
        text(&out.stderr),
        diagnosis(&state)
    );
    assert!(
        text(&out.stdout).contains("Installed and enrolled"),
        "the script did not finish:\n{}",
        text(&out.stdout)
    );

    let deadline = Instant::now() + HEALTHY_WITHIN;
    let agent = loop {
        if let Some(agent) = healthy_client(&state) {
            break agent;
        }
        assert!(
            Instant::now() < deadline,
            "the installed Client did not report healthy within {HEALTHY_WITHIN:?}{}",
            diagnosis(&state)
        );
        std::thread::sleep(Duration::from_millis(500));
    };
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
