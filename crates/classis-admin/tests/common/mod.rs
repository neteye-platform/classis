//! What the end-to-end tests share: an in-memory `Spaces` and `Agents`, the socket server around
//! them, and the real command tree run against it.

// Each test binary uses a part of this module.
#![allow(dead_code)]

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use classis_admin::agents::Agents;
use classis_admin::protocol::{AgentRow, UpdateOutcome};
use classis_admin::render::Os;
use classis_admin::spaces::{Refusal, Spaces};
use classis_admin::{cli, server};

pub const ENDPOINT: &str = "https://neteye.example/neteye/classis/";

/// The one release the in-memory `Spaces` refuses to install.
pub const REFUSED_VERSION: &str = "0.0.1";

#[derive(Default)]
pub struct Fake(pub Mutex<HashMap<String, String>>);

/// The Agents a test gives the Server, and what an update of each answers: a refusal's text, or
/// the outcome. An Agent absent from `updates` is updated.
#[derive(Default)]
pub struct FakeAgents {
    pub rows: Mutex<Vec<AgentRow>>,
    pub updates: Mutex<HashMap<String, Result<UpdateOutcome, String>>>,
    /// Every Agent an update was asked for, in order.
    pub asked: Mutex<Vec<String>>,
}

impl Agents for FakeAgents {
    fn list(&self, space: Option<&str>) -> Result<Vec<AgentRow>, Refusal> {
        if space == Some("ghost") {
            return Err(Refusal("no such space".to_owned()));
        }
        Ok(self
            .rows
            .lock()
            .unwrap()
            .iter()
            .filter(|row| space.is_none_or(|space| row.space == space))
            .cloned()
            .collect())
    }

    fn update(&self, agent: &str) -> Result<UpdateOutcome, Refusal> {
        self.asked.lock().unwrap().push(agent.to_owned());
        self.updates
            .lock()
            .unwrap()
            .get(agent)
            .cloned()
            .unwrap_or(Ok(UpdateOutcome::Updated))
            .map_err(Refusal)
    }

    /// Every Agent of the host of `agent`, which is its `client_id`, leaves the rows.
    fn revoke(&self, agent: &str) -> Result<Vec<String>, Refusal> {
        let mut rows = self.rows.lock().unwrap();
        let host = rows
            .iter()
            .find(|row| row.agent == agent)
            .map(|row| row.client_id.clone())
            .ok_or_else(|| Refusal("no such Agent".to_owned()))?;
        let (revoked, kept): (Vec<AgentRow>, Vec<AgentRow>) =
            rows.drain(..).partition(|row| row.client_id == host);
        *rows = kept;
        Ok(revoked.into_iter().map(|row| row.agent).collect())
    }
}

/// An Agent row of `space`, its ID `agent`.
pub fn row(agent: &str, space: &str) -> AgentRow {
    AgentRow {
        agent: agent.to_owned(),
        agent_type: "supervisor".to_owned(),
        client_id: format!("client-{agent}"),
        hostname: Some(format!("host-{agent}")),
        space: space.to_owned(),
        version: "1.0.0".to_owned(),
        connected: true,
        healthy: true,
        update: Vec::new(),
        package_missing: false,
    }
}

fn missing(name: &str) -> Refusal {
    Refusal(format!("the space {name} does not exist"))
}

impl Spaces for Fake {
    fn create(&self, name: &str) -> Result<String, Refusal> {
        let mut spaces = self.0.lock().unwrap();
        if spaces.contains_key(name) {
            return Err(Refusal(format!("the space {name} exists already")));
        }
        let key = format!("cle1_{name}_{}", "A".repeat(43));
        spaces.insert(name.to_owned(), key.clone());
        Ok(key)
    }

    fn list(&self) -> Result<Vec<String>, Refusal> {
        let mut names: Vec<String> = self.0.lock().unwrap().keys().cloned().collect();
        names.sort();
        Ok(names)
    }

    fn rotate_key(&self, name: &str) -> Result<String, Refusal> {
        let mut spaces = self.0.lock().unwrap();
        let slot = spaces.get_mut(name).ok_or_else(|| missing(name))?;
        *slot = format!("cle1_{name}_{}", "B".repeat(43));
        Ok(slot.clone())
    }

    fn key(&self, name: &str) -> Result<String, Refusal> {
        self.0
            .lock()
            .unwrap()
            .get(name)
            .cloned()
            .ok_or_else(|| missing(name))
    }

    /// Every Space has two hosts, `<name>-h1` and `<name>-h2`, which `revoke_hosts` revokes.
    fn delete(&self, name: &str, revoke_hosts: bool) -> Result<Vec<String>, Refusal> {
        self.0
            .lock()
            .unwrap()
            .remove(name)
            .ok_or_else(|| missing(name))?;
        Ok(if revoke_hosts {
            vec![format!("{name}-h1"), format!("{name}-h2")]
        } else {
            Vec::new()
        })
    }

    fn endpoint(&self, url: Option<&str>) -> Result<String, Refusal> {
        Ok(url.unwrap_or(ENDPOINT).to_owned())
    }

    fn client_version(
        &self,
        _os: Option<Os>,
        version: Option<&str>,
    ) -> Result<Option<String>, Refusal> {
        match version {
            Some(REFUSED_VERSION) => Err(Refusal(format!("{REFUSED_VERSION}: older than 0.5.0"))),
            version => Ok(version.map(str::to_owned)),
        }
    }
}

pub struct Outcome {
    pub code: u8,
    pub out: String,
    pub err: String,
}

pub fn start(socket: &Path) -> Arc<Fake> {
    start_with(socket, Arc::new(FakeAgents::default()))
}

/// [`start`], answering the Agent commands through `agents`.
pub fn start_with(socket: &Path, agents: Arc<FakeAgents>) -> Arc<Fake> {
    let fake = Arc::new(Fake::default());
    let listener = server::bind(socket).unwrap();
    tokio::spawn(server::serve(
        listener,
        server::Ports {
            spaces: fake.clone(),
            agents,
        },
    ));
    fake
}

/// Runs `classis-server-cli --socket <socket> <args…>` off the async runtime, so the socket server can
/// answer it.
pub async fn run_cli(socket: &Path, args: &[&str]) -> Outcome {
    let mut argv = vec!["classis-server-cli".to_owned()];
    argv.push("--socket".to_owned());
    argv.push(socket.to_str().unwrap().to_owned());
    argv.extend(args.iter().map(|arg| (*arg).to_owned()));
    tokio::task::spawn_blocking(move || {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = cli::run(argv, &mut out, &mut err);
        Outcome {
            code,
            out: String::from_utf8(out).unwrap(),
            err: String::from_utf8(err).unwrap(),
        }
    })
    .await
    .unwrap()
}
