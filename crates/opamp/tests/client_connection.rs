//! One upstream connection built from its description: the client's TLS, credential and
//! transport against the server's listener, through the probe and through a full run.

use std::sync::Arc;
use std::time::Duration;

use axum::http::{header, StatusCode};
use axum::routing::post;
use opamp::client::{AfterReply, ClientTls, Connection, Ended, ReportSink, Session, StopSignal};
use opamp::proto::{AgentToServer, ServerToAgent};
use opamp::server::listen::{Handle, Listener, ServerTls};
use opamp::server::{Handler, NoOutbound, Rejection, Reply, RequestInfo, Settings};
use opamp::tls::Identity;
use rcgen::{CertificateParams, IsCa, Issuer, KeyPair};

struct Pki {
    ca_pem: String,
    ca_key_pem: String,
}

impl Pki {
    fn new() -> Self {
        let key = KeyPair::generate().expect("ca key");
        let mut params = CertificateParams::new(vec!["opamp-test-ca".to_string()]).expect("params");
        params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).expect("ca");
        Pki {
            ca_pem: cert.pem(),
            ca_key_pem: key.serialize_pem(),
        }
    }

    fn issue(&self, name: &str) -> Identity {
        let ca_key = KeyPair::from_pem(&self.ca_key_pem).expect("ca key");
        let issuer = Issuer::from_ca_cert_pem(&self.ca_pem, ca_key).expect("issuer");
        let key = KeyPair::generate().expect("key");
        let params = CertificateParams::new(vec![name.to_string()]).expect("params");
        let cert = params.signed_by(&key, &issuer).expect("signed");
        Identity {
            cert_pem: cert.pem().into_bytes(),
            key_pem: key.serialize_pem().into_bytes(),
        }
    }
}

/// What the refusal of a connection without the credential says in `WWW-Authenticate`.
const CHALLENGE: &str = "Bearer error=\"invalid_token\"";

/// Admits a connection that brings the credential, and answers every report with its own
/// `instance_uid`.
struct Gate;

impl Handler for Gate {
    type Connection = ();
    type Outbound = NoOutbound;

    fn on_connecting(
        &self,
        request: &RequestInfo<'_>,
    ) -> Result<((), Option<NoOutbound>), Rejection> {
        let credential = request
            .headers
            .get(header::AUTHORIZATION)
            .is_some_and(|value| value == "Bearer secret");
        if credential {
            Ok(((), None))
        } else {
            Err(Rejection {
                status: StatusCode::UNAUTHORIZED,
                headers: vec![(
                    header::WWW_AUTHENTICATE,
                    header::HeaderValue::from_static(CHALLENGE),
                )],
                message: "refused".to_string(),
            })
        }
    }

    async fn on_message(&self, _: &mut (), message: AgentToServer) -> Reply {
        Reply::Send(ServerToAgent {
            instance_uid: message.instance_uid,
            ..Default::default()
        })
    }

    fn on_outbound(&self, _: &mut (), item: std::convert::Infallible) -> Vec<ServerToAgent> {
        match item {}
    }
}

/// The endpoint over TLS, plus a route that redirects.
fn serve(pki: &Pki) -> u16 {
    opamp::tls::install_ring_provider();
    let tls = ServerTls {
        identity: pki.issue("localhost"),
    }
    .rustls_config()
    .expect("server config");
    let router = opamp::server::router(Arc::new(Gate), Settings::new(4096)).route(
        "/moved",
        post(|| async {
            (
                StatusCode::TEMPORARY_REDIRECT,
                [(header::LOCATION, "/v1/opamp")],
            )
        }),
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(
        Listener::new(listener, Handle::new())
            .with_tls(tls)
            .serve(router),
    );
    port
}

fn connection(endpoint: String, pki: &Pki) -> Connection {
    Connection {
        endpoint,
        authorization: Some("Bearer secret".to_string()),
        tls: ClientTls {
            ca_pem: Some(pki.ca_pem.clone().into_bytes()),
        },
        max_message_size: 4096,
        heartbeat: None,
        poll: Duration::from_millis(50),
    }
}

fn report() -> Option<AgentToServer> {
    Some(AgentToServer {
        instance_uid: vec![7; 16],
        sequence_num: 1,
        ..Default::default()
    })
}

/// The probe proves a connection over either transport with the trust and the credential the
/// description names — and fails without the credential the server asks for.
#[tokio::test]
async fn the_probe_connects_with_the_described_material_on_both_transports() {
    let pki = Pki::new();
    let port = serve(&pki);
    for scheme in ["wss", "https"] {
        let endpoint = format!("{scheme}://localhost:{port}/v1/opamp");
        let with = connection(endpoint.clone(), &pki);
        opamp::client::connection::probe(&with, report)
            .await
            .unwrap_or_else(|e| panic!("{scheme}: {e}"));
        let without = Connection {
            authorization: None,
            ..connection(endpoint, &pki)
        };
        assert!(
            opamp::client::connection::probe(&without, report)
                .await
                .is_err(),
            "{scheme}: a connection without the credential was admitted"
        );
    }
}

/// With no CA named, a server whose CA the system's trust store does not hold is refused on
/// both transports: the built-in web roots are not a fallback, and the configured CA is the only
/// other way to trust one.
#[tokio::test]
async fn without_a_ca_a_server_the_system_does_not_trust_is_refused() {
    let pki = Pki::new();
    let port = serve(&pki);
    for scheme in ["wss", "https"] {
        let unknown = Connection {
            tls: ClientTls::default(),
            ..connection(format!("{scheme}://localhost:{port}/v1/opamp"), &pki)
        };
        let error = opamp::client::connection::probe(&unknown, report)
            .await
            .expect_err("a CA the system does not hold");
        assert!(!error.contains("secret"), "{scheme}: {error}");
    }
}

/// The name of the variable that makes the test below run its body instead of spawning itself.
const SYSTEM_STORE_CA: &str = "OPAMP_TEST_SYSTEM_STORE_CA";

/// With no CA named, a CA the operating system's trust store holds is trusted on both transports —
/// `wss://` as `https://`, which is what lets `enrol` and the connection that follows it agree.
/// The store is made to hold the test CA through `SSL_CERT_FILE`, which the process reads when it
/// builds its first verifier, so the body runs in a process of its own.
#[cfg(target_os = "linux")]
#[test]
fn without_a_ca_both_transports_trust_what_the_system_store_holds() {
    let pki = Pki::new();
    let dir = std::env::temp_dir().join(format!("opamp-system-store-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let bundle = dir.join("ca.pem");
    std::fs::write(&bundle, &pki.ca_pem).expect("bundle");
    let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args([
            "--exact",
            "the_system_store_is_trusted_by_both_transports",
            "--ignored",
            "--nocapture",
        ])
        .env("SSL_CERT_FILE", &bundle)
        .env_remove("SSL_CERT_DIR")
        .env(
            SYSTEM_STORE_CA,
            format!("{}\n{}", pki.ca_key_pem, pki.ca_pem),
        )
        .output()
        .expect("run the body");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    // A body renamed away would run no test and still succeed.
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "the body did not run"
    );
}

/// The body of the test above; it runs only there, in a process whose system store holds the CA.
#[tokio::test]
#[ignore = "runs in a process of its own, spawned by without_a_ca_both_transports_trust_what_the_system_store_holds"]
async fn the_system_store_is_trusted_by_both_transports() {
    let given = std::env::var(SYSTEM_STORE_CA).expect("spawned by its parent test");
    let (key, ca) = given
        .split_once("-----BEGIN CERTIFICATE-----")
        .expect("a key and a certificate");
    let pki = Pki {
        ca_pem: format!("-----BEGIN CERTIFICATE-----{ca}"),
        ca_key_pem: key.to_string(),
    };
    let port = serve(&pki);
    for scheme in ["wss", "https"] {
        let trusted = Connection {
            tls: ClientTls::default(),
            ..connection(format!("{scheme}://localhost:{port}/v1/opamp"), &pki)
        };
        opamp::client::connection::probe(&trusted, report)
            .await
            .unwrap_or_else(|e| panic!("{scheme}: {e}"));
    }
}

/// An OpAMP endpoint never legitimately redirects, so the client does not follow one.
#[tokio::test]
async fn a_redirect_is_not_followed() {
    let pki = Pki::new();
    let port = serve(&pki);
    let moved = connection(format!("https://localhost:{port}/moved"), &pki);
    let error = opamp::client::connection::probe(&moved, report)
        .await
        .expect_err("a redirect is a failure");
    assert!(error.contains("307"), "{error}");
}

/// One report, then the session ends the run.
#[derive(Default)]
struct Once {
    replies: usize,
}

impl Session for Once {
    fn connected(&mut self) -> Vec<AgentToServer> {
        report().into_iter().collect()
    }
    fn routine(&mut self) -> Vec<AgentToServer> {
        Vec::new()
    }
    fn owed(&mut self) -> Vec<AgentToServer> {
        Vec::new()
    }
    fn on_reply(&mut self, _: &ServerToAgent) -> Option<Duration> {
        self.replies += 1;
        None
    }
    async fn after_reply<S: ReportSink>(&mut self, _: &mut S) -> AfterReply {
        AfterReply::End
    }
    async fn changed(&mut self) {
        std::future::pending::<()>().await;
    }
    fn exchange_failed(&mut self) {}
    async fn stop(&mut self) {}
    fn goodbyes(&mut self) -> Vec<AgentToServer> {
        Vec::new()
    }
}

struct Never;

impl StopSignal for Never {
    fn requested(&mut self) -> impl std::future::Future<Output = ()> + Send {
        std::future::pending()
    }
}

/// `run` picks the transport by scheme and carries a session over it.
#[tokio::test]
async fn a_run_carries_the_session_over_the_transport_the_scheme_names() {
    let pki = Pki::new();
    let port = serve(&pki);
    for scheme in ["wss", "https"] {
        let described = connection(format!("{scheme}://localhost:{port}/v1/opamp"), &pki);
        let mut session = Once::default();
        let ended = tokio::time::timeout(
            Duration::from_secs(10),
            opamp::client::connection::run(&described, &mut session, &mut Never),
        )
        .await
        .expect("within the bound")
        .expect("run");
        assert_eq!(ended, Ended::End, "{scheme}");
        assert!(
            session.replies >= 1,
            "{scheme}: no reply reached the session"
        );
    }
}

/// A server that speaks TLS 1.2 alone never completes the handshake with this client, on either
/// transport: the client offers TLS 1.3 and nothing older. The server is built from the full ring
/// provider, so the refusal is the client's.
/// Verifies: Q-3
#[tokio::test]
async fn a_tls12_only_server_fails_the_handshake() {
    opamp::tls::install_ring_provider();
    let pki = Pki::new();
    let identity = pki.issue("localhost");
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS12])
    .expect("tls 1.2")
    .with_no_client_auth()
    .with_single_cert(
        opamp::tls::certificates(&identity.cert_pem).expect("cert"),
        opamp::tls::private_key(&identity.key_pem).expect("key"),
    )
    .expect("server config");
    let router = opamp::server::router(Arc::new(Gate), Settings::new(4096));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(
        Listener::new(listener, Handle::new())
            .with_tls(Arc::new(tls))
            .serve(router),
    );
    for scheme in ["wss", "https"] {
        let described = connection(format!("{scheme}://localhost:{port}/v1/opamp"), &pki);
        let error = opamp::client::connection::probe(&described, report)
            .await
            .expect_err("a TLS 1.2 server was reached");
        assert!(error.starts_with("cannot reach"), "{scheme}: {error}");
    }
}

/// A session that is refused, notes what it was told of the refusal, and answers as it was made to
/// whether the run ends on it.
struct Refused {
    ends_on_refusal: bool,
    told: Vec<Vec<String>>,
    lost: usize,
}

impl Refused {
    fn new(ends_on_refusal: bool) -> Self {
        Refused {
            ends_on_refusal,
            told: Vec::new(),
            lost: 0,
        }
    }
}

impl Session for Refused {
    fn connected(&mut self) -> Vec<AgentToServer> {
        report().into_iter().collect()
    }
    fn routine(&mut self) -> Vec<AgentToServer> {
        Vec::new()
    }
    fn owed(&mut self) -> Vec<AgentToServer> {
        Vec::new()
    }
    fn on_reply(&mut self, _: &ServerToAgent) -> Option<Duration> {
        None
    }
    async fn after_reply<S: ReportSink>(&mut self, _: &mut S) -> AfterReply {
        AfterReply::Continue
    }
    async fn changed(&mut self) {
        std::future::pending::<()>().await;
    }
    fn exchange_failed(&mut self) {
        self.lost += 1;
    }
    async fn stop(&mut self) {}
    fn goodbyes(&mut self) -> Vec<AgentToServer> {
        Vec::new()
    }
    fn unauthorized(&mut self, challenges: &[String]) -> bool {
        self.told.push(challenges.to_vec());
        self.ends_on_refusal
    }
}

/// Stops the run once the time given has passed since it was made.
struct After(tokio::time::Instant);

impl After {
    fn new(after: Duration) -> Self {
        After(tokio::time::Instant::now() + after)
    }
}

impl StopSignal for After {
    fn requested(&mut self) -> impl std::future::Future<Output = ()> + Send {
        tokio::time::sleep_until(self.0)
    }
}

/// A `401` that refuses a connection, and the `WWW-Authenticate` header it came with, reach the
/// caller on both transports: the run ends with them, and the session is told of them first.
#[tokio::test]
async fn a_401_and_its_challenge_reach_the_caller_on_both_transports() {
    let pki = Pki::new();
    let port = serve(&pki);
    for scheme in ["wss", "https"] {
        let without = Connection {
            authorization: None,
            ..connection(format!("{scheme}://localhost:{port}/v1/opamp"), &pki)
        };
        let mut session = Refused::new(true);
        let ended = tokio::time::timeout(
            Duration::from_secs(10),
            opamp::client::connection::run(&without, &mut session, &mut Never),
        )
        .await
        .expect("within the bound")
        .expect("run");
        assert_eq!(
            ended,
            Ended::Unauthorized {
                challenges: vec![CHALLENGE.to_string()]
            },
            "{scheme}"
        );
        assert_eq!(session.told, [[CHALLENGE.to_string()]], "{scheme}");
    }
}

/// A session that does not end the run on a `401` keeps the driver's behaviour for it: the refusal
/// is not the end of the run, a lost exchange on plain HTTP and a retry after a back-off on a
/// WebSocket (Only an invalid token asks for a new one).
#[tokio::test]
async fn a_session_that_does_not_end_on_a_401_keeps_the_drivers_behaviour() {
    let pki = Pki::new();
    let port = serve(&pki);
    for scheme in ["wss", "https"] {
        let without = Connection {
            authorization: None,
            ..connection(format!("{scheme}://localhost:{port}/v1/opamp"), &pki)
        };
        let mut session = Refused::new(false);
        let ended = tokio::time::timeout(
            Duration::from_secs(10),
            opamp::client::connection::run(
                &without,
                &mut session,
                &mut After::new(Duration::from_millis(300)),
            ),
        )
        .await
        .expect("within the bound")
        .expect("run");
        assert_eq!(ended, Ended::Stopped, "{scheme}");
        assert_eq!(session.told, [[CHALLENGE.to_string()]], "{scheme}");
        assert_eq!(
            session.lost,
            usize::from(scheme == "https"),
            "{scheme}: a refused exchange is a lost one on plain HTTP alone"
        );
    }
}
