//! The Server's side of the socket: binds a Unix domain socket and
//! answers one request per connection through `Spaces` and `Agents`. Nothing here logs a key.

use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

use crate::agents::Agents;
use crate::protocol::{Request, Response, MAX_MESSAGE_BYTES};
use crate::spaces::Spaces;

/// What the socket answers through.
#[derive(Clone)]
pub struct Ports {
    pub spaces: Arc<dyn Spaces>,
    pub agents: Arc<dyn Agents>,
}

/// A bound socket and the uid of the account that owns it: every peer is admitted against that uid,
/// recorded at the bind, and never against the path.
#[derive(Debug)]
pub struct Listener {
    listener: UnixListener,
    owner: u32,
}

/// Returns the effective user ID of this process.
///
/// # Errors
/// Returns the operating system's error if peer credentials cannot be read.
pub fn effective_uid() -> io::Result<u32> {
    let (stream, _peer) = UnixStream::pair()?;
    Ok(stream.peer_cred()?.uid())
}

/// Binds the socket at `path` and restricts it to its owner.
pub fn bind(path: &Path) -> io::Result<Listener> {
    let owner = effective_uid()?;
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(Listener { listener, owner })
}

/// Answers connections on the socket, one task per connection. A failed accept is logged and
/// retried: it must not leave the operator without a socket while both planes run on.
pub async fn serve(listener: Listener, ports: Ports) -> io::Result<()> {
    let Listener { listener, owner } = listener;
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let ports = ports.clone();
                tokio::spawn(async move {
                    // A connection that breaks has no one left to tell.
                    let _ = answer(stream, ports, owner).await;
                });
            }
            Err(e) => {
                tracing::warn!(error = %e, "cannot accept a connection on the operator's socket");
                // Out of descriptors, typically: do not spin on it.
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// Whether a peer's account is served: the socket's owner, or root, whose `sudo classis-server-cli` is how
/// an operator who is not the Server's account reaches it.
///
/// # Errors
/// Returns why the peer is refused.
pub fn admit(peer_uid: u32, owner: u32) -> Result<(), String> {
    if peer_uid == owner || peer_uid == 0 {
        Ok(())
    } else {
        Err(format!(
            "uid {peer_uid} is neither the socket's owner nor root"
        ))
    }
}

async fn answer(mut stream: UnixStream, ports: Ports, owner: u32) -> io::Result<()> {
    // Security: the peer's account decides before a byte of its request is read.
    let peer = stream
        .peer_cred()
        .map(|cred| cred.uid())
        .map_err(|e| format!("cannot read the peer's credentials: {e}"));
    let admission = peer.clone().and_then(|uid| admit(uid, owner));
    let response = match admission {
        Err(reason) => {
            tracing::warn!(reason = %reason, "refused a connection to the operator's socket");
            refused("the operator's socket serves its owner and root only")
        }
        Ok(()) => {
            let uid = peer.unwrap_or_default();
            let mut bytes = Vec::new();
            (&mut stream)
                .take(MAX_MESSAGE_BYTES + 1)
                .read_to_end(&mut bytes)
                .await?;
            if bytes.len() as u64 > MAX_MESSAGE_BYTES {
                refused("the request is too large")
            } else {
                match serde_json::from_slice::<Request>(&bytes) {
                    Ok(request) => handle(request, ports, uid).await,
                    Err(_) => refused("the request is not understood"),
                }
            }
        }
    };
    let json = serde_json::to_vec(&response).map_err(io::Error::other)?;
    stream.write_all(&json).await?;
    stream.shutdown().await
}

/// Carries out one request and logs it, which is every request, whether it gives a key out or not:
/// who asked (the peer's uid), for what, about which Space or Agent, and whether it was done. Never
/// the key, and never the refusal's text.
async fn handle(request: Request, ports: Ports, uid: u32) -> Response {
    let (event, space, agent) = describe(&request);
    let response = carry_out(request, ports).await;
    let done = !matches!(response, Response::Refused { .. });
    if done {
        tracing::info!(
            event,
            uid,
            space,
            agent,
            outcome = "done",
            "the operator's socket answered"
        );
    } else {
        tracing::warn!(
            event,
            uid,
            space,
            agent,
            outcome = "refused",
            "the operator's socket refused"
        );
    }
    response
}

/// The event name of a request, and the Space and the Agent it names, if any.
fn describe(request: &Request) -> (&'static str, Option<String>, Option<String>) {
    match request {
        Request::SpaceCreate { name } => ("admin.space_create", Some(name.clone()), None),
        Request::SpaceList => ("admin.space_list", None, None),
        Request::SpaceRotateKey { name } => ("admin.space_rotate_key", Some(name.clone()), None),
        Request::SpaceDelete { name, .. } => ("admin.space_delete", Some(name.clone()), None),
        Request::EnrolCommand { space, .. } => ("admin.enrol_command", Some(space.clone()), None),
        Request::AgentList { space } => ("admin.agent_list", space.clone(), None),
        Request::AgentUpdate { agent } => ("admin.agent_update", None, Some(agent.clone())),
        Request::AgentRevoke { agent } => ("admin.agent_revoke", None, Some(agent.clone())),
    }
}

async fn carry_out(request: Request, ports: Ports) -> Response {
    let Ports { spaces, agents } = ports;
    let outcome = tokio::task::spawn_blocking(move || match request {
        Request::SpaceCreate { name } => spaces.create(&name).map(|key| Response::Key { key }),
        Request::SpaceList => spaces.list().map(|names| Response::Names { names }),
        Request::SpaceRotateKey { name } => {
            spaces.rotate_key(&name).map(|key| Response::Key { key })
        }
        Request::SpaceDelete { name, revoke_hosts } => spaces
            .delete(&name, revoke_hosts)
            .map(|revoked| Response::Deleted { revoked }),
        Request::EnrolCommand {
            space,
            os,
            url,
            version,
        } => spaces.endpoint(url.as_deref()).and_then(|endpoint| {
            let key = spaces.key(&space)?;
            let version = spaces.client_version(os, version.as_deref())?;
            Ok(Response::Enrol {
                endpoint,
                key,
                version,
            })
        }),
        Request::AgentList { space } => agents
            .list(space.as_deref())
            .map(|agents| Response::Agents { agents }),
        Request::AgentUpdate { agent } => agents
            .update(&agent)
            .map(|outcome| Response::Update { outcome }),
        Request::AgentRevoke { agent } => agents
            .revoke(&agent)
            .map(|agents| Response::Revoked { agents }),
    })
    .await;
    match outcome {
        Ok(Ok(response)) => response,
        Ok(Err(refusal)) => Response::Refused {
            message: refusal.to_string(),
        },
        Err(_) => refused("the Server failed to carry out the request"),
    }
}

fn refused(message: &str) -> Response {
    Response::Refused {
        message: message.to_owned(),
    }
}
