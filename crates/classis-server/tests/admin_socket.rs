//! `classis-server-cli` against the Server's own Spaces: the real command tree, over the real
//! socket of `classis_server::admin::bind`, answered through the `Enrolment` the running Server
//! would hold, on the filesystem records.
#![cfg(unix)]

mod support;

use std::os::unix::fs::{symlink, PermissionsExt as _};
use std::path::Path;
use std::sync::Arc;

use classis_server::admin::{bind, AdminAgents, AdminSpaces};
use classis_server::clock::SystemClock;
use classis_server::enrolment::Enrolment;
use classis_server::fleet::{AppState, PackageOffering};
use classis_server::throttle::{Limits, Throttle};
use classis_server::Records;

const NO_ENDPOINT: &str =
    "classis-server-cli: the public endpoint hosts reach the Server at is not configured yet — \
     give it with --url\n";

/// What `public_url` holds in a Server configured with one, path prefix and all.
const PUBLIC_URL: &str = "https://neteye.example/neteye/classis";

/// The URL of another proxy, such as the one of a satellite, under the same path.
const OTHER_URL: &str = "https://satellite.example/neteye/classis";

struct Outcome {
    code: u8,
    out: String,
    err: String,
}

/// A Server's enrolment and fleet on a temporary data directory, with the operator's socket served
/// beside them.
struct Rig {
    enrolment: Arc<Enrolment>,
    state: Arc<AppState>,
    socket: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

fn rig() -> Rig {
    rig_at_endpoint(None)
}

/// The same, with the public URL its configuration was loaded with — `None` being a Server whose
/// operator wrote no `public_url`.
fn rig_at_endpoint(public_url: Option<&str>) -> Rig {
    rig_under(public_url, "")
}

/// The same, for a Server that answers under `base_path`.
fn rig_under(public_url: Option<&str>, base_path: &str) -> Rig {
    let dir = tempfile::tempdir().expect("tempdir");
    let data = dir.path().join("data");
    classis_server::fs::open_data_dir(&data, true).expect("the data directory");
    let records = Records::Files(data.clone());
    let clock = Arc::new(SystemClock);
    let enrolment = Arc::new(
        Enrolment::on(
            &records,
            oauth_token::server::Lifetime::Never,
            clock.clone(),
            Arc::new(Throttle::new(
                Limits {
                    max_failures: 10,
                    window_secs: 60,
                    backoff_secs: 300,
                },
                clock,
            )),
        )
        .expect("the enrolment"),
    );
    let store = support::open_store(&data.join("packages"));
    let state = Arc::new(
        AppState::new(data.join("fleet-configs"))
            .expect("the fleet")
            .with_packages(Some(
                PackageOffering::on(&records, store).expect("the deployments"),
            )),
    );
    let socket = dir.path().join("admin.sock");
    let listener = bind(&socket).expect("the operator's socket");
    tokio::spawn(classis_admin::server::serve(
        listener,
        classis_admin::server::Ports {
            spaces: Arc::new(AdminSpaces::new(
                enrolment.clone(),
                state.clone(),
                public_url.map(str::to_string),
                base_path.to_owned(),
            )),
            agents: Arc::new(AdminAgents::new(enrolment.clone(), state.clone())),
        },
    ));
    Rig {
        enrolment,
        state,
        socket,
        _dir: dir,
    }
}

impl Rig {
    /// Runs `classis-server-cli --socket <socket> <args…>` off the async runtime, so the socket server
    /// can answer it.
    async fn cli(&self, args: &[&str]) -> Outcome {
        let mut argv = vec![
            "classis-server-cli".to_owned(),
            "--socket".to_owned(),
            self.socket.to_str().expect("utf-8").to_owned(),
        ];
        argv.extend(args.iter().map(|arg| (*arg).to_owned()));
        tokio::task::spawn_blocking(move || {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = classis_admin::cli::run(argv, &mut out, &mut err);
            Outcome {
                code,
                out: String::from_utf8(out).expect("utf-8"),
                err: String::from_utf8(err).expect("utf-8"),
            }
        })
        .await
        .expect("the command ran")
    }

    /// What `agent list --json` shows in the update column of `agent`.
    async fn update_column(&self, agent: &str) -> Vec<String> {
        let listed = self.cli(&["agent", "list", "--json"]).await;
        assert_eq!(listed.code, 0, "{}", listed.err);
        let rows: Vec<serde_json::Value> = serde_json::from_str(&listed.out).expect("json");
        let row = rows
            .into_iter()
            .find(|row| row["agent"] == agent)
            .expect("listed");
        serde_json::from_value(row["update"].clone()).expect("strings")
    }

    fn key_of(&self, name: &str) -> String {
        self.enrolment
            .spaces()
            .key(name)
            .expect("the space exists")
            .to_string()
    }

    /// Enrols the host `client_id` into the Space `space`, as `/v1/enrol` does with its key.
    fn enrol_host(&self, client_id: &str, space: &str) {
        use oauth_registration::server::{Metadata, NewClient, RegistrationStore as _};
        let grant = self
            .enrolment
            .authorise(&self.key_of(space))
            .expect("the spaces")
            .expect("the key is current");
        self.enrolment
            .register(
                &grant,
                NewClient {
                    client_id: client_id.to_owned(),
                    client_secret_hash: [7; 32],
                    client_id_issued_at: 1_790_000_000,
                    metadata: Metadata::REGISTERED,
                },
            )
            .expect("stored")
            .expect("registered");
    }
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777
}

#[tokio::test(flavor = "multi_thread")]
async fn space_create_prints_the_key_the_servers_own_spaces_holds() {
    let rig = rig();

    let outcome = rig.cli(&["space", "create", "acme"]).await;

    assert_eq!(outcome.code, 0, "{}", outcome.err);
    assert_eq!(outcome.err, "");
    assert!(outcome.out.starts_with("cle1_acme_"), "{}", outcome.out);
    assert_eq!(outcome.out, format!("{}\n", rig.key_of("acme")));
}

/// `space create` creates the Space's Deployment with it, which the Server keeps and an Agent of
/// the Space matches; a second Space of that name, ignoring case, creates neither.
#[tokio::test(flavor = "multi_thread")]
async fn space_create_creates_the_space_deployment_with_the_space() {
    let rig = rig();

    assert_eq!(rig.cli(&["space", "create", "Prod_EU"]).await.code, 0);

    let deployments = rig.state.deployment_store().expect("deliveries");
    let created = deployments
        .get("space-prod-eu")
        .expect("the space deployment");
    assert!(created.managed);
    assert_eq!(
        created.selector,
        std::collections::BTreeMap::from([("fleet.space".to_string(), "Prod_EU".to_string())])
    );
    assert!(created.packages.is_empty(), "uploads put nothing into it");

    let again = rig.cli(&["space", "create", "prod_eu"]).await;
    assert_eq!(again.code, 1);
    assert_eq!(
        again.err,
        "classis-server-cli: a space of that name exists, ignoring case\n"
    );
    assert_eq!(deployments.list().len(), 1);
    assert_eq!(rig.cli(&["space", "list"]).await.out, "Prod_EU\n");

    // A Windows device name is a fine Space name, and `space-con` a fine Deployment name.
    let con = rig.cli(&["space", "create", "con"]).await;
    assert_eq!(con.code, 0, "{}", con.err);
    assert!(deployments.get("space-con").is_some_and(|d| d.managed));
}

/// `space delete` deletes the Space, its key and its Space Deployment, on disk too, and its old
/// key enrols nothing; a Space in which a host is enrolled is refused, and kept whole, until that
/// host is revoked; an unknown Space is refused.
#[tokio::test(flavor = "multi_thread")]
async fn space_delete_deletes_the_space_and_its_space_deployment_once_no_host_is_enrolled() {
    use oauth_registration::server::RegistrationStore as _;
    let rig = rig();
    for space in ["Prod_EU", "lab"] {
        assert_eq!(rig.cli(&["space", "create", space]).await.code, 0);
    }
    let host = "0192f0c4-7b1e-7d2a-9c3b-4a5d6e7f8091";
    rig.enrol_host(host, "lab");
    let uid = opamp::uid::InstanceUid::default();
    report_client_agent(&rig.state, &uid, host, "lab");
    let deployments = rig.state.deployment_store().expect("deliveries");
    let data = rig._dir.path().join("data");

    let refused = rig.cli(&["space", "delete", "lab"]).await;
    assert_eq!(refused.code, 1);
    assert_eq!(
        refused.err,
        "classis-server-cli: hosts are still enrolled in the space — delete it with \
         --revoke-hosts to revoke them too\n"
    );
    assert!(deployments.get("space-lab").is_some());
    assert_eq!(rig.cli(&["space", "list"]).await.out, "Prod_EU\nlab\n");

    let old_key = rig.key_of("Prod_EU");
    let deleted = rig.cli(&["space", "delete", "Prod_EU"]).await;
    assert_eq!(deleted.code, 0, "{}", deleted.err);
    assert_eq!(deleted.out, "Prod_EU: deleted\n");
    assert!(deployments.get("space-prod-eu").is_none());
    assert!(!data.join("deployments/space-prod-eu.json").exists());
    assert!(!data.join("spaces/prod_eu.json").exists());
    assert!(
        rig.enrolment
            .authorise(&old_key)
            .expect("the spaces")
            .is_none(),
        "the key of a deleted Space enrols nothing"
    );
    assert_eq!(rig.cli(&["space", "list"]).await.out, "lab\n");
    // The name is free again, Space Deployment and all.
    assert_eq!(rig.cli(&["space", "create", "prod_eu"]).await.code, 0);
    assert!(deployments.get("space-prod-eu").is_some());

    let revoked = rig.cli(&["agent", "revoke", &uid.to_string()]).await;
    assert_eq!(revoked.code, 0, "{}", revoked.err);
    let now = rig.cli(&["space", "delete", "lab"]).await;
    assert_eq!(now.code, 0, "{}", now.err);
    assert!(deployments.get("space-lab").is_none());

    let ghost = rig.cli(&["space", "delete", "ghost"]).await;
    assert_eq!(ghost.code, 1);
    assert_eq!(ghost.err, "classis-server-cli: no such space\n");
}

/// `space delete --revoke-hosts` revokes every host enrolled in the Space, one whose Agents never
/// reported included, forgets every Agent of it, the pinned ones and one whose client was gone
/// already among them, and deletes it. A host of another Space goes on.
#[tokio::test(flavor = "multi_thread")]
async fn space_delete_revoke_hosts_revokes_every_host_of_the_space_and_forgets_its_agents() {
    let rig = rig();
    for space in ["lab", "prod"] {
        assert_eq!(rig.cli(&["space", "create", space]).await.code, 0);
    }
    let (reporting, silent, elsewhere) = (
        "0192f0c4-7b1e-7d2a-9c3b-4a5d6e7f8091",
        "0192f0c4-7b1e-7d2a-9c3b-4a5d6e7f8092",
        "0192f0c4-7b1e-7d2a-9c3b-4a5d6e7f8093",
    );
    rig.enrol_host(reporting, "lab");
    rig.enrol_host(silent, "lab");
    rig.enrol_host(elsewhere, "prod");
    let (pinned, orphan, bystander) = (
        opamp::uid::InstanceUid::default(),
        opamp::uid::InstanceUid::default(),
        opamp::uid::InstanceUid::default(),
    );
    report_client_agent(&rig.state, &pinned, reporting, "lab");
    report_client_agent(&rig.state, &orphan, "h-gone", "lab");
    report_client_agent(&rig.state, &bystander, elsewhere, "prod");
    rig.state
        .save_configuration(
            "base",
            classis_server::configs::Revision {
                body: "receivers: {}\n".to_string(),
                role: String::new(),
                service_name: support::AGENT_TYPE.to_string(),
            },
        )
        .expect("save");
    rig.state
        .put_deployment_configuration("space-lab", "base")
        .expect("its Configurations are the operator's");
    let updated = rig.cli(&["agent", "update", "--space", "lab"]).await;
    assert_eq!(updated.code, 0, "{}", updated.err);

    let refused = rig.cli(&["space", "delete", "lab"]).await;
    assert_eq!(refused.code, 1);
    assert_eq!(rig.enrolment.enrolled_in("lab").expect("read").len(), 2);

    let deleted = rig.cli(&["space", "delete", "lab", "--revoke-hosts"]).await;

    assert_eq!(deleted.code, 0, "{}", deleted.err);
    assert_eq!(
        deleted.out,
        format!("{reporting}: revoked\n{silent}: revoked\nlab: deleted\n")
    );
    assert_eq!(rig.state.host_of(&pinned), None);
    assert_eq!(rig.state.host_of(&orphan), None);
    assert_eq!(
        rig.state.host_of(&bystander),
        Some(Some(elsewhere.to_owned()))
    );
    assert!(rig.enrolment.enrolled_in("lab").expect("read").is_empty());
    assert_eq!(
        rig.enrolment.enrolled_in("prod").expect("read"),
        [elsewhere]
    );
    let deployments = rig.state.deployment_store().expect("deliveries");
    assert!(deployments.get("space-lab").is_none());
    assert_eq!(rig.cli(&["space", "list"]).await.out, "prod\n");
}

/// `space delete` of a Space no host is enrolled in forgets what is left of its Agents, such as a
/// report that landed after its host was revoked, so a Space created again with that name finds
/// none of them.
#[tokio::test(flavor = "multi_thread")]
async fn space_delete_forgets_the_agents_left_in_the_space() {
    let rig = rig();
    assert_eq!(rig.cli(&["space", "create", "lab"]).await.code, 0);
    let left = opamp::uid::InstanceUid::default();
    report_client_agent(&rig.state, &left, "h-gone", "lab");

    let deleted = rig.cli(&["space", "delete", "lab"]).await;

    assert_eq!(deleted.code, 0, "{}", deleted.err);
    assert_eq!(deleted.out, "lab: deleted\n");
    assert_eq!(rig.state.host_of(&left), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn space_list_prints_the_names_in_order() {
    let rig = rig();
    assert_eq!(rig.cli(&["space", "create", "beta"]).await.code, 0);
    assert_eq!(rig.cli(&["space", "create", "acme"]).await.code, 0);

    let outcome = rig.cli(&["space", "list"]).await;

    assert_eq!(outcome.code, 0, "{}", outcome.err);
    assert_eq!(outcome.out, "acme\nbeta\n");
    assert_eq!(outcome.err, "");
}

#[tokio::test(flavor = "multi_thread")]
async fn space_rotate_key_replaces_the_key_the_servers_own_spaces_holds() {
    let rig = rig();
    let first = rig.cli(&["space", "create", "acme"]).await.out;

    let rotated = rig.cli(&["space", "rotate-key", "acme"]).await;

    assert_eq!(rotated.code, 0, "{}", rotated.err);
    assert_eq!(rotated.err, "");
    assert!(rotated.out.starts_with("cle1_acme_"), "{}", rotated.out);
    assert_ne!(rotated.out, first);
    assert_eq!(rotated.out, format!("{}\n", rig.key_of("acme")));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_of_the_spaces_reaches_the_cli_as_exit_1() {
    let rig = rig();
    assert_eq!(rig.cli(&["space", "create", "acme"]).await.code, 0);

    let existing = rig.cli(&["space", "create", "acme"]).await;
    assert_eq!(existing.code, 1);
    assert_eq!(existing.out, "");
    assert_eq!(
        existing.err,
        "classis-server-cli: a space of that name exists, ignoring case\n"
    );

    let unknown = rig.cli(&["space", "rotate-key", "ghost"]).await;
    assert_eq!(unknown.code, 1);
    assert_eq!(unknown.out, "");
    assert_eq!(unknown.err, "classis-server-cli: no such space\n");
}

#[tokio::test(flavor = "multi_thread")]
async fn enrol_command_refuses_while_the_public_endpoint_is_not_configured() {
    let rig = rig();
    assert_eq!(rig.cli(&["space", "create", "acme"]).await.code, 0);

    let outcome = rig
        .cli(&["enrol-command", "--space", "acme", "--os", "linux"])
        .await;

    assert_eq!(outcome.code, 1);
    assert_eq!(outcome.out, "");
    assert_eq!(outcome.err, NO_ENDPOINT);
}

/// `enrol-command --version` prints the command that installs that release once the store holds
/// it signed for every build of the host's operating system, and refuses one the Server does not
/// install; without it, the command installs the Server's own release.
#[tokio::test(flavor = "multi_thread")]
async fn enrol_command_installs_the_release_it_is_given() {
    use sha2::Digest as _;
    let rig = rig_at_endpoint(Some(PUBLIC_URL));
    assert_eq!(rig.cli(&["space", "create", "acme"]).await.code, 0);
    let store = rig.state.packages().expect("a package store");
    let id = classis_server::packages::PackageId::new("supervisor", "0.5.0").expect("an identity");
    store.create(&id).expect("the set");
    for arch in ["amd64", "arm64"] {
        let platform = classis_server::packages::Platform::new("linux", arch).expect("a platform");
        let bytes = format!("the client for {arch}").into_bytes();
        let signature =
            support::signature_hex("supervisor", "0.5.0", &sha2::Sha256::digest(&bytes));
        store.put_entry(&id, &platform, bytes).expect("the entry");
        store
            .put_signature(&id, &platform, hex::decode(signature).expect("hex"))
            .expect("the signature");
    }
    let own = classis_server::api::own_client_version().expect("this build's release");
    let enrol = |os: &'static str, version: Option<&'static str>| {
        let mut args = vec!["enrol-command", "--space", "acme", "--os", os];
        args.extend(
            version
                .map(|version| ["--version", version])
                .into_iter()
                .flatten(),
        );
        let rig = &rig;
        async move { rig.cli(&args).await }
    };

    let default = enrol("linux", None).await;
    assert_eq!(default.code, 0, "{}", default.err);
    assert!(
        !default.out.contains("--version"),
        "the host installs the Server's own: {}",
        default.out
    );
    let older = enrol("linux", Some("0.5.0")).await;
    assert_eq!(older.code, 0, "{}", older.err);
    assert!(older.out.ends_with(" --version '0.5.0'\n"), "{}", older.out);

    for (os, version, why) in [
        (
            "windows",
            "0.5.0",
            "0.5.0: no signed supervisor 0.5.0 for windows/amd64 in the package store".to_owned(),
        ),
        (
            "linux",
            "0.5.1",
            "0.5.1: no signed supervisor 0.5.1 for linux/amd64 in the package store".to_owned(),
        ),
        (
            "linux",
            "0.4.0",
            "0.4.0: older than 0.5.0, the oldest Client this Server installs".to_owned(),
        ),
        (
            "linux",
            "9.9.9",
            format!("9.9.9: newer than this Server ({own})"),
        ),
        (
            "linux",
            "v0.5.0",
            format!("v0.5.0: not a release, such as {own}"),
        ),
    ] {
        let refused = enrol(os, Some(version)).await;
        assert_eq!(refused.code, 1, "{version}");
        assert_eq!(refused.out, "", "{version}");
        assert_eq!(refused.err, format!("classis-server-cli: {why}\n"));
    }
}

/// The configured `public_url`, prefix and all, reaches the printed command of the Server's own
/// adapter over the real socket. The wording of the line is `classis-admin`'s to pin; what this
/// pins is whose URL it carries.
#[tokio::test(flavor = "multi_thread")]
async fn enrol_command_prints_the_command_of_the_configured_public_url() {
    let rig = rig_at_endpoint(Some(PUBLIC_URL));
    assert_eq!(rig.cli(&["space", "create", "acme"]).await.code, 0);

    let outcome = rig
        .cli(&["enrol-command", "--space", "acme", "--os", "linux"])
        .await;

    assert_eq!(outcome.code, 0, "{}", outcome.err);
    assert_eq!(outcome.err, "");
    assert!(
        outcome.out.contains(PUBLIC_URL),
        "the base an operator wrote, prefix and all: {}",
        outcome.out
    );
    assert!(outcome.out.contains(&rig.key_of("acme")), "{}", outcome.out);
}

/// A URL given with `--url` serves a Server without `public_url`: in NetEye the Server cannot know
/// which proxy a host reaches it through.
#[tokio::test(flavor = "multi_thread")]
async fn enrol_command_prints_the_command_of_the_given_url_without_a_public_url() {
    let rig = rig();
    assert_eq!(rig.cli(&["space", "create", "acme"]).await.code, 0);

    let outcome = rig
        .cli(&[
            "enrol-command",
            "--space",
            "acme",
            "--os",
            "linux",
            "--url",
            OTHER_URL,
        ])
        .await;

    assert_eq!(outcome.code, 0, "{}", outcome.err);
    assert_eq!(outcome.err, "");
    assert!(outcome.out.contains(OTHER_URL), "{}", outcome.out);
    assert!(outcome.out.contains(&rig.key_of("acme")), "{}", outcome.out);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_given_url_wins_over_the_public_url() {
    let rig = rig_at_endpoint(Some(PUBLIC_URL));
    assert_eq!(rig.cli(&["space", "create", "acme"]).await.code, 0);

    let outcome = rig
        .cli(&[
            "enrol-command",
            "--space",
            "acme",
            "--os",
            "linux",
            "--url",
            OTHER_URL,
        ])
        .await;

    assert_eq!(outcome.code, 0, "{}", outcome.err);
    assert!(outcome.out.contains(OTHER_URL), "{}", outcome.out);
    assert!(!outcome.out.contains(PUBLIC_URL), "{}", outcome.out);
}

/// A given URL goes into the same install command as `public_url`, so it is held to the same
/// rules, and the refusal names `--url`.
#[tokio::test(flavor = "multi_thread")]
async fn a_given_url_is_held_to_the_rules_of_the_public_url() {
    let rig = rig_under(None, "/neteye/classis");
    assert_eq!(rig.cli(&["space", "create", "acme"]).await.code, 0);

    for (url, says) in [
        ("http://satellite.example/neteye/classis", "plaintext"),
        ("https://satellite.example/neteye/classis?x=1", "holds '?'"),
        ("https://satellite.example/other", "base_path"),
    ] {
        let outcome = rig
            .cli(&[
                "enrol-command",
                "--space",
                "acme",
                "--os",
                "linux",
                "--url",
                url,
            ])
            .await;

        assert_eq!(outcome.code, 1, "{url}");
        assert_eq!(outcome.out, "", "{url}");
        assert!(outcome.err.contains("--url"), "{url}: {}", outcome.err);
        assert!(outcome.err.contains(says), "{url}: {}", outcome.err);
    }
    let fit = rig
        .cli(&[
            "enrol-command",
            "--space",
            "acme",
            "--os",
            "linux",
            "--url",
            OTHER_URL,
        ])
        .await;
    assert_eq!(fit.code, 0, "{}", fit.err);
}

#[tokio::test(flavor = "multi_thread")]
async fn bind_creates_a_missing_parent_directory_owner_only() {
    let dir = tempfile::tempdir().expect("tempdir");
    let parent = dir.path().join("run").join("classis");
    let socket = parent.join("admin.sock");

    let _listener = bind(&socket).expect("binds");

    assert_eq!(mode(&parent), 0o700);
    assert_eq!(mode(&socket), 0o600);
}

#[tokio::test(flavor = "multi_thread")]
async fn bind_leaves_an_existing_directory_as_it_is() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).expect("chmod");

    let _listener = bind(&dir.path().join("admin.sock")).expect("binds");

    assert_eq!(mode(dir.path()), 0o755);
}

/// An `emptyDir` is created 0777 and a PVC with `fsGroup` is group-writable: the Server runs in a
/// pod of its own there, so a directory other accounts can write to is not refused.
#[tokio::test(flavor = "multi_thread")]
async fn bind_accepts_a_directory_writable_by_other_accounts() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).expect("chmod");
    let socket = dir.path().join("admin.sock");

    let _listener = bind(&socket).expect("binds");

    assert!(socket.exists());
    assert_eq!(mode(&socket), 0o600);
}

#[tokio::test(flavor = "multi_thread")]
async fn bind_refuses_a_socket_owned_by_a_running_server() {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("admin.sock");
    let _listener = bind(&socket).expect("first Server binds");

    let error = bind(&socket).expect_err("a live socket must not be replaced");

    assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
    std::os::unix::net::UnixStream::connect(&socket).expect("first Server remains reachable");
}

#[tokio::test(flavor = "multi_thread")]
async fn bind_replaces_a_socket_an_earlier_run_left_behind() {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("admin.sock");
    drop(bind(&socket).expect("binds"));
    assert!(socket.exists(), "the earlier run left its socket");

    let _listener = bind(&socket).expect("binds over the leftover");

    assert_eq!(mode(&socket), 0o600);
}

#[tokio::test(flavor = "multi_thread")]
async fn bind_refuses_what_is_not_a_socket_and_removes_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");

    let file = dir.path().join("file.sock");
    std::fs::write(&file, "mine").expect("write");
    let directory = dir.path().join("directory.sock");
    std::fs::create_dir(&directory).expect("mkdir");
    let link = dir.path().join("link.sock");
    symlink(&file, &link).expect("symlink");

    for path in [&file, &directory, &link] {
        let error = bind(path).expect_err("not the Server's to remove");
        assert!(
            error.to_string().contains(&path.display().to_string()),
            "{error}"
        );
        assert!(
            std::fs::symlink_metadata(path).is_ok(),
            "{}",
            path.display()
        );
    }
    assert_eq!(std::fs::read_to_string(&file).expect("read"), "mine");
}

/// A Client Agent of the Space `space`, arriving over the host `host`, as its first report gives
/// it: the Client's own Agent reports `supervisor.kind.*`, its version, and `host.name`, which is
/// `host` in upper case so that it is told apart from the `client_id`.
fn report_client_agent(state: &AppState, uid: &opamp::uid::InstanceUid, host: &str, space: &str) {
    let mut report = support::full_report(uid, host, 1);
    let description = report.agent_description.as_mut().expect("described");
    description.non_identifying_attributes.extend([
        opamp::attributes::string_attr("supervisor.kind.collector", "true"),
        opamp::attributes::string_attr("host.name", &host.to_uppercase()),
    ]);
    description
        .identifying_attributes
        .push(opamp::attributes::string_attr("service.version", "1.0.0"));
    state.process_for_host(
        report,
        classis_server::fleet::Transport::Http,
        None,
        Some(classis_server::fleet::Host { id: host, space }),
    );
}

/// `agent list` prints every Agent of the Server's fleet with its type, its Space, the
/// `client_id` of its host and the host name it reports — an Agent the Client runs is in the Space
/// of its host, and one that reports no host name has none; `--space` keeps one Space's, and names
/// a Space that does not exist.
#[tokio::test(flavor = "multi_thread")]
async fn agent_list_prints_every_agent_and_its_space() {
    let rig = rig();
    for space in ["lab", "prod"] {
        assert_eq!(rig.cli(&["space", "create", space]).await.code, 0);
    }
    let (lab, prod) = (
        opamp::uid::InstanceUid::default(),
        opamp::uid::InstanceUid::default(),
    );
    report_client_agent(&rig.state, &lab, "h-lab", "lab");
    report_client_agent(&rig.state, &prod, "h-prod", "prod");
    // Another Agent of the host `h-lab`, which the Client runs: it is in the Space of its host.
    let collector = opamp::uid::InstanceUid::default();
    rig.state.process_for_host(
        support::full_report(&collector, "collector", 1),
        classis_server::fleet::Transport::Http,
        None,
        Some(classis_server::fleet::Host {
            id: "h-lab",
            space: "lab",
        }),
    );

    let all = rig.cli(&["agent", "list", "--json"]).await;
    assert_eq!(all.code, 0, "{}", all.err);
    let rows: serde_json::Value = serde_json::from_str(&all.out).expect("json");
    let rows = rows.as_array().expect("array");
    assert_eq!(rows.len(), 3, "every Agent: {rows:?}");
    let of = |uid: &opamp::uid::InstanceUid| {
        rows.iter()
            .find(|row| row["agent"] == uid.to_string())
            .expect("listed")
            .clone()
    };
    assert_eq!(of(&lab)["space"], "lab");
    assert_eq!(of(&lab)["client_id"], "h-lab");
    assert_eq!(of(&lab)["hostname"], "H-LAB");
    assert_eq!(of(&collector)["client_id"], "h-lab");
    assert_eq!(of(&collector)["hostname"], serde_json::Value::Null);
    assert_eq!(of(&lab)["version"], "1.0.0");
    assert_eq!(of(&lab)["connected"], true);
    assert_eq!(of(&lab)["agent_type"], support::AGENT_TYPE);
    assert_eq!(of(&prod)["space"], "prod");
    assert_eq!(of(&collector)["space"], "lab");

    let one = rig.cli(&["agent", "list", "--space", "prod"]).await;
    assert_eq!(one.code, 0, "{}", one.err);
    assert!(one.out.contains(&prod.to_string()), "{}", one.out);
    assert!(
        one.out.contains("  H-PROD  h-prod  "),
        "the host name, then its client_id: {}",
        one.out
    );
    assert!(!one.out.contains(&lab.to_string()), "{}", one.out);

    let ghost = rig.cli(&["agent", "list", "--space", "ghost"]).await;
    assert_eq!(ghost.code, 1);
    assert_eq!(ghost.err, "classis-server-cli: no such space\n");
}

/// `agent update` releases its Space Deployment to one Agent: what the Space holds for it is
/// given once, and a second update finds it up to date; a Deployment of the REST API that claims
/// it as well is refused in the words of Spaces and Agents, and so is an Agent nobody knows.
#[tokio::test(flavor = "multi_thread")]
async fn agent_update_releases_the_space_to_the_agent() {
    let rig = rig();
    assert_eq!(rig.cli(&["space", "create", "lab"]).await.code, 0);
    let uid = opamp::uid::InstanceUid::default();
    report_client_agent(&rig.state, &uid, "h-lab", "lab");
    let agent = uid.to_string();

    assert!(
        rig.update_column(&agent).await.is_empty(),
        "nothing to give"
    );
    // A Space that holds nothing gives nothing, and clears nothing, as the REST API's act.
    let nothing = rig.cli(&["agent", "update", &agent]).await;
    assert_eq!(nothing.code, 1);
    assert_eq!(
        nothing.err,
        format!(
            "classis-server-cli: {agent}: its Space has nothing to give: no Package and no \
             Configuration\n"
        )
    );

    rig.state
        .save_configuration(
            "base",
            classis_server::configs::Revision {
                body: "receivers: {}\n".to_string(),
                role: String::new(),
                service_name: support::AGENT_TYPE.to_string(),
            },
        )
        .expect("save");
    rig.state
        .put_deployment_configuration("space-lab", "base")
        .expect("its Configurations are the operator's");
    assert_eq!(
        rig.update_column(&agent).await,
        ["configuration base"],
        "the list shows what the update releases"
    );
    let updated = rig.cli(&["agent", "update", &agent]).await;
    assert_eq!(updated.code, 0, "{}", updated.err);
    assert_eq!(updated.out, format!("{agent}: updated\n"));
    assert!(rig.update_column(&agent).await.is_empty(), "up to date");
    let again = rig.cli(&["agent", "update", "--space", "lab"]).await;
    assert_eq!(again.code, 0, "{}", again.err);
    assert_eq!(again.out, format!("{agent}: already up to date\n"));

    rig.state
        .deployment_store()
        .expect("deliveries")
        .put(
            "canary",
            std::collections::BTreeMap::from([(
                "service.name".to_string(),
                support::AGENT_TYPE.to_string(),
            )]),
        )
        .expect("a channel of the REST API");
    let conflict = rig.cli(&["agent", "update", &agent]).await;
    assert_eq!(conflict.code, 1);
    assert!(
        conflict.err.contains("also claimed outside its Space"),
        "{}",
        conflict.err
    );
    assert!(!conflict.err.contains("eployment"), "{}", conflict.err);

    let unknown = opamp::uid::InstanceUid::default().to_string();
    let nobody = rig.cli(&["agent", "update", &unknown]).await;
    assert_eq!(
        nobody.err,
        format!("classis-server-cli: {unknown}: no such Agent\n")
    );
    let garbled = rig.cli(&["agent", "update", "x"]).await;
    assert_eq!(garbled.code, 1);
    assert!(
        garbled.err == "classis-server-cli: x: not an Agent ID\n",
        "{}",
        garbled.err
    );
}

/// An Agent whose Space has no Space Deployment, and which a Deployment of the REST API alone
/// claims, is not updated by the CLI, and its update column shows nothing it would not do.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_claimed_only_by_the_rest_api_shows_no_update() {
    let rig = rig();
    let uid = opamp::uid::InstanceUid::default();
    // A Space the store does not know, so no Space Deployment aims at it.
    report_client_agent(&rig.state, &uid, "h-old", "old");
    rig.state
        .save_configuration(
            "base",
            classis_server::configs::Revision {
                body: "receivers: {}\n".to_string(),
                role: String::new(),
                service_name: support::AGENT_TYPE.to_string(),
            },
        )
        .expect("save");
    rig.state
        .deployment_store()
        .expect("deliveries")
        .put(
            "canary",
            std::collections::BTreeMap::from([(
                "service.name".to_string(),
                support::AGENT_TYPE.to_string(),
            )]),
        )
        .expect("a channel of the REST API");
    rig.state
        .put_deployment_configuration("canary", "base")
        .expect("held");
    let agent = uid.to_string();

    assert!(rig.update_column(&agent).await.is_empty());
    let refused = rig.cli(&["agent", "update", &agent]).await;
    assert_eq!(
        refused.err,
        format!("classis-server-cli: {agent}: not in a Space Deployment\n")
    );
}

/// What an update takes from an Agent is listed as such: a Configuration its Space stops holding,
/// while the Space holds something else, is no longer tracked, and the Agent keeps running it.
#[tokio::test(flavor = "multi_thread")]
async fn agent_list_shows_what_an_update_stops_tracking() {
    let rig = rig();
    assert_eq!(rig.cli(&["space", "create", "lab"]).await.code, 0);
    let uid = opamp::uid::InstanceUid::default();
    report_client_agent(&rig.state, &uid, "h-lab", "lab");
    let agent = uid.to_string();
    for (name, agent_type) in [("base", support::AGENT_TYPE), ("other", "another.type")] {
        rig.state
            .save_configuration(
                name,
                classis_server::configs::Revision {
                    body: "receivers: {}\n".to_string(),
                    role: String::new(),
                    service_name: agent_type.to_string(),
                },
            )
            .expect("save");
        rig.state
            .put_deployment_configuration("space-lab", name)
            .expect("held");
    }
    assert_eq!(rig.cli(&["agent", "update", &agent]).await.code, 0);

    rig.state
        .remove_deployment_configuration("space-lab", "base")
        .expect("dropped");

    assert_eq!(
        rig.update_column(&agent).await,
        ["stops tracking configuration base (keeps running it)"]
    );
    let updated = rig.cli(&["agent", "update", &agent]).await;
    assert_eq!(updated.out, format!("{agent}: updated\n"));
}

/// `agent revoke` of an Agent whose host has no client any more — a report that landed after an
/// earlier revocation — forgets what is left of that host and no other.
#[tokio::test(flavor = "multi_thread")]
async fn agent_revoke_forgets_what_is_left_of_a_host_whose_client_is_gone() {
    let rig = rig();
    assert_eq!(rig.cli(&["space", "create", "lab"]).await.code, 0);
    let (left, other) = (
        opamp::uid::InstanceUid::default(),
        opamp::uid::InstanceUid::default(),
    );
    report_client_agent(&rig.state, &left, "h-gone", "lab");
    report_client_agent(&rig.state, &other, "h-other", "lab");

    let revoked = rig.cli(&["agent", "revoke", &left.to_string()]).await;

    assert_eq!(revoked.code, 0, "{}", revoked.err);
    assert_eq!(revoked.out, format!("{left}: revoked\n"));
    assert_eq!(rig.state.host_of(&left), None);
    assert_eq!(rig.state.host_of(&other), Some(Some("h-other".to_owned())));
}
