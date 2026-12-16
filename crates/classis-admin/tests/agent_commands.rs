//! `classis-server-cli agent list`, `agent update` and `agent revoke` end to end, over a Unix
//! socket in a temporary directory, against an in-memory `Agents`.

#![cfg(unix)]

mod common;
use std::sync::Arc;

use classis_admin::protocol::UpdateOutcome;
use common::{row, run_cli, start_with, FakeAgents};

/// The CLI against `agents`, on a socket in a directory the returned guard keeps.
fn serve(agents: Arc<FakeAgents>) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("admin.sock");
    start_with(&socket, agents);
    (dir, socket)
}

fn fleet() -> Arc<FakeAgents> {
    let agents = FakeAgents::default();
    let mut waiting = row("0192a", "lab");
    waiting.update = vec!["supervisor 1.2.0".to_owned()];
    let mut gone = row("0192b", "lab");
    gone.connected = false;
    gone.package_missing = true;
    let mut sick = row("0192c", "Prod_EU");
    sick.healthy = false;
    sick.agent_type = "otelcol".to_owned();
    sick.hostname = None;
    *agents.rows.lock().unwrap() = vec![waiting, gone, sick];
    Arc::new(agents)
}

/// The HOST column is the host name each Agent reports, and `-` for one that reports none; the
/// CLIENT column is the `client_id` of its host.
#[tokio::test(flavor = "multi_thread")]
async fn agent_list_prints_a_table_of_the_agents() {
    let (_dir, socket) = serve(fleet());

    let outcome = run_cli(&socket, &["agent", "list"]).await;

    assert_eq!(outcome.code, 0, "{}", outcome.err);
    assert_eq!(outcome.err, "");
    assert_eq!(
        outcome.out,
        "\
AGENT  TYPE        HOST        CLIENT        SPACE    VERSION  HEALTH        UPDATE                       NOTE
0192a  supervisor  host-0192a  client-0192a  lab      1.0.0    healthy       available: supervisor 1.2.0
0192b  supervisor  host-0192b  client-0192b  lab      1.0.0    disconnected  -                            its Package is not in the repository
0192c  otelcol     -           client-0192c  Prod_EU  1.0.0    unhealthy     -
"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_list_of_a_space_prints_its_agents_alone_and_json_on_request() {
    let (_dir, socket) = serve(fleet());

    let outcome = run_cli(&socket, &["agent", "list", "--space", "Prod_EU", "--json"]).await;

    assert_eq!(outcome.code, 0, "{}", outcome.err);
    let rows: serde_json::Value = serde_json::from_str(&outcome.out).expect("json");
    assert_eq!(
        rows,
        serde_json::json!([{
            "agent": "0192c",
            "agent_type": "otelcol",
            "client_id": "client-0192c",
            "hostname": null,
            "space": "Prod_EU",
            "version": "1.0.0",
            "connected": true,
            "healthy": false,
            "update": [],
            "package_missing": false,
        }])
    );

    let unknown = run_cli(&socket, &["agent", "list", "--space", "ghost"]).await;
    assert_eq!(unknown.code, 1);
    assert_eq!(unknown.err, "classis-server-cli: no such space\n");
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_update_of_one_agent_prints_what_it_did() {
    let agents = fleet();
    agents
        .updates
        .lock()
        .unwrap()
        .insert("0192b".to_owned(), Ok(UpdateOutcome::UpToDate));
    agents
        .updates
        .lock()
        .unwrap()
        .insert("0192c".to_owned(), Err("Package not signed".to_owned()));
    let (_dir, socket) = serve(agents);

    let updated = run_cli(&socket, &["agent", "update", "0192a"]).await;
    assert_eq!(
        (updated.code, updated.out.as_str()),
        (0, "0192a: updated\n")
    );
    let current = run_cli(&socket, &["agent", "update", "0192b"]).await;
    assert_eq!(
        (current.code, current.out.as_str()),
        (0, "0192b: already up to date\n")
    );
    let refused = run_cli(&socket, &["agent", "update", "0192c"]).await;
    assert_eq!(refused.code, 1);
    assert_eq!(refused.out, "");
    assert_eq!(
        refused.err,
        "classis-server-cli: 0192c: Package not signed\n"
    );
}

/// `--space` updates each Agent of the Space alone, one at a time: an Agent already up to date is
/// no failure, and a refused one does not stop the others but fails the command.
#[tokio::test(flavor = "multi_thread")]
async fn agent_update_of_a_space_updates_each_of_its_agents() {
    let agents = fleet();
    agents.rows.lock().unwrap().push(row("0192d", "lab"));
    agents.updates.lock().unwrap().insert(
        "0192a".to_owned(),
        Err("Package not in repository".to_owned()),
    );
    agents
        .updates
        .lock()
        .unwrap()
        .insert("0192b".to_owned(), Ok(UpdateOutcome::UpToDate));
    let (_dir, socket) = serve(agents.clone());

    let outcome = run_cli(&socket, &["agent", "update", "--space", "lab"]).await;

    assert_eq!(outcome.code, 1);
    assert_eq!(outcome.out, "0192b: already up to date\n0192d: updated\n");
    assert_eq!(
        outcome.err,
        "classis-server-cli: 0192a: Package not in repository\n"
    );
    assert_eq!(*agents.asked.lock().unwrap(), ["0192a", "0192b", "0192d"]);

    agents.updates.lock().unwrap().clear();
    let fine = run_cli(&socket, &["agent", "update", "--space", "lab"]).await;
    assert_eq!(fine.code, 0, "{}", fine.err);

    let empty = run_cli(&socket, &["agent", "update", "--space", "nobody"]).await;
    assert_eq!(empty.code, 0);
    assert_eq!(empty.out, "");
    assert_eq!(
        empty.err,
        "classis-server-cli: no Agent is in the Space nobody\n"
    );
}

/// `agent revoke` prints every Agent the revocation of its host forgot, one line each — the
/// Agent named and the others of its host, not those of another host — and a refusal names the
/// Agent.
#[tokio::test(flavor = "multi_thread")]
async fn agent_revoke_prints_every_agent_of_the_host_it_forgot() {
    let agents = fleet();
    let mut collector = row("0192d", "lab");
    collector.client_id = "client-0192a".to_owned();
    agents.rows.lock().unwrap().push(collector);
    let (_dir, socket) = serve(agents.clone());

    let revoked = run_cli(&socket, &["agent", "revoke", "0192a"]).await;

    assert_eq!(revoked.code, 0, "{}", revoked.err);
    assert_eq!(revoked.err, "");
    assert_eq!(revoked.out, "0192a: revoked\n0192d: revoked\n");
    let left: Vec<String> = agents
        .rows
        .lock()
        .unwrap()
        .iter()
        .map(|row| row.agent.clone())
        .collect();
    assert_eq!(left, ["0192b", "0192c"]);

    let again = run_cli(&socket, &["agent", "revoke", "0192a"]).await;
    assert_eq!(again.code, 1);
    assert_eq!(again.out, "");
    assert_eq!(again.err, "classis-server-cli: 0192a: no such Agent\n");

    let bare = run_cli(&socket, &["agent", "revoke"]).await;
    assert_eq!(bare.code, 2, "an Agent ID is required");
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_update_takes_an_agent_or_a_space_and_not_both() {
    let (_dir, socket) = serve(fleet());

    for args in [
        &["agent", "update"][..],
        &["agent", "update", "0192a", "--space", "lab"][..],
    ] {
        let outcome = run_cli(&socket, args).await;
        assert_eq!(outcome.code, 2, "{args:?}");
        assert_eq!(outcome.out, "");
    }
}
