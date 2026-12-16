//! `classis-server-cli space list`, `space rotate-key` and `space delete` end to end, over a Unix
//! socket in a temporary directory, against an in-memory `Spaces`.

#![cfg(unix)]

mod common;
use common::{run_cli, start};

#[tokio::test(flavor = "multi_thread")]
async fn space_list_prints_each_name_on_its_own_line() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("admin.sock");
    start(&socket);
    assert_eq!(run_cli(&socket, &["space", "create", "beta"]).await.code, 0);
    assert_eq!(run_cli(&socket, &["space", "create", "acme"]).await.code, 0);

    let outcome = run_cli(&socket, &["space", "list"]).await;

    assert_eq!(outcome.code, 0);
    assert_eq!(outcome.out, "acme\nbeta\n");
    assert_eq!(outcome.err, "");
}

#[tokio::test(flavor = "multi_thread")]
async fn space_list_with_no_spaces_prints_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("admin.sock");
    start(&socket);

    let outcome = run_cli(&socket, &["space", "list"]).await;

    assert_eq!(outcome.code, 0);
    assert_eq!(outcome.out, "");
    assert_eq!(outcome.err, "");
}

#[tokio::test(flavor = "multi_thread")]
async fn space_rotate_key_prints_a_new_key_alone() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("admin.sock");
    let fake = start(&socket);
    let created = run_cli(&socket, &["space", "create", "acme"]).await;

    let outcome = run_cli(&socket, &["space", "rotate-key", "acme"]).await;

    let new_key = format!("cle1_acme_{}", "B".repeat(43));
    assert_eq!(outcome.code, 0);
    assert_eq!(outcome.out, format!("{new_key}\n"));
    assert_ne!(outcome.out, created.out);
    assert_eq!(outcome.err, "");
    assert_eq!(fake.0.lock().unwrap().get("acme"), Some(&new_key));
}

/// `space delete` prints the Space it deleted, which `space list` then lacks; an unknown Space is
/// a refusal.
#[tokio::test(flavor = "multi_thread")]
async fn space_delete_prints_the_space_it_deleted() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("admin.sock");
    start(&socket);
    assert_eq!(run_cli(&socket, &["space", "create", "acme"]).await.code, 0);
    assert_eq!(run_cli(&socket, &["space", "create", "beta"]).await.code, 0);

    let deleted = run_cli(&socket, &["space", "delete", "acme"]).await;

    assert_eq!(deleted.code, 0, "{}", deleted.err);
    assert_eq!(deleted.out, "acme: deleted\n");
    assert_eq!(deleted.err, "");
    assert_eq!(run_cli(&socket, &["space", "list"]).await.out, "beta\n");

    let again = run_cli(&socket, &["space", "delete", "acme"]).await;
    assert_eq!(again.code, 1);
    assert_eq!(again.out, "");
    assert_eq!(
        again.err,
        "classis-server-cli: the space acme does not exist\n"
    );
}

/// `space delete --revoke-hosts` prints each host it revoked, then the Space it deleted.
#[tokio::test(flavor = "multi_thread")]
async fn space_delete_revoke_hosts_prints_every_host_it_revoked() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("admin.sock");
    start(&socket);
    assert_eq!(run_cli(&socket, &["space", "create", "acme"]).await.code, 0);

    let deleted = run_cli(&socket, &["space", "delete", "acme", "--revoke-hosts"]).await;

    assert_eq!(deleted.code, 0, "{}", deleted.err);
    assert_eq!(
        deleted.out,
        "acme-h1: revoked\nacme-h2: revoked\nacme: deleted\n"
    );
    assert_eq!(deleted.err, "");
}

#[tokio::test(flavor = "multi_thread")]
async fn space_rotate_key_of_an_unknown_space_is_a_refusal() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("admin.sock");
    start(&socket);

    let outcome = run_cli(&socket, &["space", "rotate-key", "ghost"]).await;

    assert_eq!(outcome.code, 1);
    assert_eq!(outcome.out, "");
    assert_eq!(
        outcome.err,
        "classis-server-cli: the space ghost does not exist\n"
    );
}
