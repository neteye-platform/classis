//! The Server's answer to `classis-server-cli`: the adapters that let the socket server of
//! `classis-admin` reach the Spaces and the Agents, and the binding of the socket itself.
//!
//! The adapter holds the running Server's [`Enrolment`] and asks it for its [`Spaces`] on every
//! request, so every rotation goes through the one instance whose lock orders it against the
//! registrations in flight. It never builds a `Spaces` of its own.
//!
//! [`Spaces`]: crate::spaces::Spaces

use std::io;
use std::os::unix::fs::{DirBuilderExt as _, FileTypeExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use classis_admin::agents::Agents;
use classis_admin::protocol::{AgentRow, UpdateOutcome};
use classis_admin::render::Os;
use classis_admin::spaces::{Refusal, Spaces};

use crate::enrolment::Enrolment;
use crate::fleet::{AgentUpdateError, AppState};
use crate::spaces::SpaceError;

/// The operator's view of the Server's Spaces.
pub struct AdminSpaces {
    enrolment: Arc<Enrolment>,
    state: Arc<AppState>,
    public_url: Option<String>,
    base_path: String,
}

impl AdminSpaces {
    /// The Spaces of `enrolment`, the one the running Server holds, the fleet `state` that keeps
    /// their Space Deployments, and the `public_url` and
    /// `base_path` its configuration was loaded with: `enrol-command` prints its command against
    /// that URL unless given one, and a given one is held to the same rules.
    #[must_use]
    pub fn new(
        enrolment: Arc<Enrolment>,
        state: Arc<AppState>,
        public_url: Option<String>,
        base_path: String,
    ) -> Self {
        AdminSpaces {
            enrolment,
            state,
            public_url,
            base_path,
        }
    }
}

/// A Space's refusal in the words of `classis-server-cli`, which names the flag that lifts it.
fn refusal(error: SpaceError) -> Refusal {
    match error {
        SpaceError::Enrolled => Refusal(format!(
            "{error} — delete it with --revoke-hosts to revoke them too"
        )),
        error => Refusal(error.to_string()),
    }
}

impl Spaces for AdminSpaces {
    fn create(&self, name: &str) -> Result<String, Refusal> {
        crate::spaces::create_space(&self.state, self.enrolment.spaces(), name)
            .map(|key| key.to_string())
            .map_err(refusal)
    }

    fn list(&self) -> Result<Vec<String>, Refusal> {
        self.enrolment.spaces().list().map_err(refusal)
    }

    fn rotate_key(&self, name: &str) -> Result<String, Refusal> {
        self.enrolment
            .spaces()
            .rotate(name)
            .map(|key| key.to_string())
            .map_err(refusal)
    }

    fn key(&self, name: &str) -> Result<String, Refusal> {
        self.enrolment
            .spaces()
            .key(name)
            .map(|key| key.to_string())
            .map_err(refusal)
    }

    fn delete(&self, name: &str, revoke_hosts: bool) -> Result<Vec<String>, Refusal> {
        crate::spaces::delete_space(&self.state, &self.enrolment, name, revoke_hosts)
            .map_err(refusal)
    }

    fn endpoint(&self, url: Option<&str>) -> Result<String, Refusal> {
        if let Some(url) = url {
            crate::config::check_url_for_hosts("--url", url, &self.base_path).map_err(Refusal)?;
            return Ok(url.to_owned());
        }
        let Some(url) = self.public_url.clone() else {
            return Err(Refusal(
                "the public endpoint hosts reach the Server at is not configured yet — give it \
                 with --url"
                    .into(),
            ));
        };
        Ok(url)
    }

    /// The Server's own release is not looked up: `--with-key` reads a key for a host enrolled by
    /// hand, before any Client is uploaded, and a host that fetches a Client not uploaded yet is
    /// answered `404` there. A version the operator names is checked here, before any host
    /// fetches it.
    fn client_version(
        &self,
        os: Option<Os>,
        version: Option<&str>,
    ) -> Result<Option<String>, Refusal> {
        let Some(version) = version else {
            return Ok(None);
        };
        if let Some(why) = crate::api::unfit_client_version(version) {
            return Err(Refusal(why));
        }
        let systems: &[&str] = match os {
            Some(Os::Linux) => &["linux"],
            Some(Os::Windows) => &["windows"],
            None => &["linux", "windows"],
        };
        for os in systems {
            for arch in crate::api::client_architectures(os) {
                if !crate::api::client_offered(&self.state, version, os, arch) {
                    return Err(Refusal(format!(
                        "{version}: no signed supervisor {version} for {os}/{arch} in the package \
                         store"
                    )));
                }
            }
        }
        Ok(Some(version.to_owned()))
    }
}

/// The operator's view of the Server's Agents: every Agent and its Space, the per-Agent
/// update through its Space Deployment, and the revocation of the host an Agent runs on. Every
/// refusal names Spaces and Agents, and no Deployment but a Space Deployment.
pub struct AdminAgents {
    enrolment: Arc<Enrolment>,
    state: Arc<AppState>,
}

impl AdminAgents {
    /// The Agents of `state`, the running Server's fleet, and the Spaces of its `enrolment`.
    #[must_use]
    pub fn new(enrolment: Arc<Enrolment>, state: Arc<AppState>) -> Self {
        AdminAgents { enrolment, state }
    }
}

impl Agents for AdminAgents {
    fn list(&self, space: Option<&str>) -> Result<Vec<AgentRow>, Refusal> {
        if let Some(space) = space {
            let names = self.enrolment.spaces().list().map_err(refusal)?;
            if !names.iter().any(|name| name == space) {
                return Err(Refusal(crate::spaces::SpaceError::NotFound.to_string()));
            }
        }
        // `agent update` releases only through a Space Deployment that holds something; the
        // column shows nothing where it would refuse.
        let releasing: std::collections::BTreeSet<String> = self
            .state
            .deployment_store()
            .map(|store| {
                store
                    .list()
                    .into_iter()
                    .filter(|deployment| deployment.managed && !deployment.holds_nothing())
                    .map(|deployment| deployment.name)
                    .collect()
            })
            .unwrap_or_default();
        Ok(self
            .state
            .snapshot()
            .into_iter()
            .filter(|agent| space.is_none_or(|space| agent.space == space))
            .map(|agent| AgentRow {
                update: if releasing.contains(&agent.deployment) {
                    pending(&agent)
                } else {
                    Vec::new()
                },
                hostname: host_name(&agent),
                agent: agent.instance_uid,
                agent_type: agent.service_name,
                client_id: agent.host,
                space: agent.space,
                version: agent.service_version,
                // An Agent over plain HTTP stays connected after its last report; one gone
                // silent past its heartbeat is as good as gone.
                connected: agent.connected && !agent.stale,
                healthy: agent.healthy,
                package_missing: agent.assigned_package_missing,
            })
            .collect())
    }

    fn update(&self, agent: &str) -> Result<UpdateOutcome, Refusal> {
        let uid = opamp::uid::InstanceUid::parse(agent)
            .ok_or_else(|| Refusal("not an Agent ID".to_owned()))?;
        match self.state.update_agent(&uid) {
            Ok(()) => Ok(UpdateOutcome::Updated),
            Err(AgentUpdateError::UpToDate) => Ok(UpdateOutcome::UpToDate),
            Err(e) => Err(Refusal(update_refusal(e))),
        }
    }

    /// The client is deleted before the Agents are forgotten, so that none of them is admitted
    /// again in between. A host whose client is gone already, from a revocation that could not
    /// forget its Agents, is no refusal: what is left of it is forgotten.
    fn revoke(&self, agent: &str) -> Result<Vec<String>, Refusal> {
        let uid = opamp::uid::InstanceUid::parse(agent)
            .ok_or_else(|| Refusal("not an Agent ID".to_owned()))?;
        let host = match self.state.host_of(&uid) {
            None => return Err(Refusal("no such Agent".to_owned())),
            Some(None) => {
                return Err(Refusal(
                    "the Agent arrived over no enrolled host: there is nothing to revoke"
                        .to_owned(),
                ))
            }
            Some(Some(host)) => host,
        };
        self.enrolment
            .revoke(&host)
            .map_err(|e| Refusal(format!("the host cannot be revoked: {e}")))?;
        let mut forgotten: Vec<String> = self
            .state
            .forget_host(&host)
            .iter()
            .map(ToString::to_string)
            .collect();
        forgotten.sort();
        Ok(forgotten)
    }
}

/// What `agent update` would release to the Agent of `view`, one item each: a Package version
/// it gains, a Configuration it gains or whose revision changes, a Configuration it loses, and
/// what its assignment stops tracking while the Agent keeps running it. Empty exactly
/// when the update finds it up to date, since both read the one comparison of what its Space
/// releases now with what it was given.
fn pending(view: &crate::fleet::AgentView) -> Vec<String> {
    let gains = |change: &str| matches!(change, "new" | "update");
    let mut items: Vec<String> = view
        .pending_packages
        .iter()
        .map(|package| {
            if gains(&package.change) {
                package.display_name.clone()
            } else {
                // Nothing is uninstalled: the Agent keeps the Package, its assignment does not.
                format!("stops tracking {} (keeps running it)", package.display_name)
            }
        })
        .chain(view.pending_configurations.iter().map(|configuration| {
            match configuration.change.as_str() {
                "new" | "update" => format!("configuration {}", configuration.name),
                // The smaller set is applied.
                "remove" => format!("removes configuration {}", configuration.name),
                // No assignment is left, and no set is applied: it keeps what it runs.
                _ => format!(
                    "stops tracking configuration {} (keeps running it)",
                    configuration.name
                ),
            }
        }))
        .collect();
    if items.is_empty() && !view.pending_deployment.is_empty() {
        // The same content, released through its Space this time.
        items.push("release through its Space".to_owned());
    }
    items
}

/// The `host.name` the Agent of `view` reports, read from the identifying attributes first as a
/// Selector reads it; `None` when it reports none, or an empty one.
fn host_name(view: &crate::fleet::AgentView) -> Option<String> {
    view.identifying_attributes
        .get("host.name")
        .or_else(|| view.non_identifying_attributes.get("host.name"))
        .filter(|name| !name.is_empty())
        .cloned()
}

/// An update's refusal in the words of `classis-server-cli`, which knows Spaces and Agents.
fn update_refusal(e: AgentUpdateError) -> String {
    match e {
        AgentUpdateError::UnknownAgent => "no such Agent".to_owned(),
        AgentUpdateError::NoSpaceDeployment => "not in a Space Deployment".to_owned(),
        AgentUpdateError::Conflict(_) => "the Agent is also claimed outside its Space, through \
            the REST API — remove that claim before you update it"
            .to_owned(),
        AgentUpdateError::UpToDate => "already up to date".to_owned(),
        AgentUpdateError::NothingToGive => {
            "its Space has nothing to give: no Package and no Configuration".to_owned()
        }
        AgentUpdateError::Unsigned(packages) => {
            format!("Package not signed: {}", packages.join("; "))
        }
        AgentUpdateError::NotInRepository(packages) => {
            format!("Package not in repository: {}", packages.join("; "))
        }
        AgentUpdateError::Other(why) => why,
        AgentUpdateError::Storage(why) => format!("the update cannot be stored: {why}"),
    }
}

fn prepare_parent(parent: &Path) -> io::Result<PathBuf> {
    let mut existing = if parent.is_absolute() {
        parent.to_path_buf()
    } else {
        std::env::current_dir()?.join(parent)
    };
    let mut missing = Vec::new();
    let canonical = loop {
        match std::fs::canonicalize(&existing) {
            Ok(path) => break path,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let name = existing.file_name().ok_or(e)?.to_os_string();
                missing.push(name);
                existing.pop();
            }
            Err(e) => return Err(e),
        }
    };
    let mut directory = canonical;
    for name in missing.into_iter().rev() {
        directory.push(name);
        std::fs::DirBuilder::new().mode(0o700).create(&directory)?;
    }
    Ok(directory)
}

/// Binds the operator's socket at `path`.
///
/// A missing parent and its ancestors are created owner-only. Existing directories are left as
/// they are. A stale socket is replaced; a live socket and anything else at the path are left
/// untouched.
///
/// The directory is **not** checked for who else can write to it, because the Server targets a pod
/// of its own, where the only account that could replace the socket is the Server's own, and the
/// socket's owner-only mode and the peer check of `classis-admin` still hold. Outside Kubernetes,
/// on a host with other local accounts, that is unsafe: an account that can write the directory
/// can replace the socket and answer the CLI in the Server's place, so there the directory must be
/// closed to other accounts.
///
/// # Errors
/// Returns an error when a missing directory cannot be created or the socket cannot be bound.
pub fn bind(path: &Path) -> io::Result<classis_admin::server::Listener> {
    let name = path.file_name().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "the socket needs a file name")
    })?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = prepare_parent(parent)?;
    let socket = parent.join(name);
    match std::fs::symlink_metadata(&socket) {
        Ok(found) if found.file_type().is_socket() => {
            match std::os::unix::net::UnixStream::connect(&socket) {
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!("{} is already in use", path.display()),
                    ));
                }
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                    std::fs::remove_file(&socket)?;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} exists and is not a socket", path.display()),
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    classis_admin::server::bind(&socket)
}
