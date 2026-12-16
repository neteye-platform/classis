//! The wire: one JSON object each way per connection. The types only; the
//! encoding is done at the edges.

use serde::{Deserialize, Serialize};

use crate::render::Os;

/// The most bytes a request may hold. A reader stops one byte past it.
pub const MAX_MESSAGE_BYTES: u64 = 64 * 1024;

/// The most bytes an answer may hold: a list of the Agents of a large fleet is longer than any
/// request. 64 MiB holds the Server's default ceiling of 100 000 Agents at about 650 bytes a row.
/// A reader stops one byte past it.
pub const MAX_ANSWER_BYTES: u64 = 64 * 1024 * 1024;

/// Where `classis-server-cli` looks for the Server's socket unless told otherwise.
pub const DEFAULT_SOCKET: &str = "/run/classis/admin.sock";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "request", rename_all = "kebab-case")]
pub enum Request {
    SpaceCreate {
        name: String,
    },
    SpaceList,
    SpaceRotateKey {
        name: String,
    },
    /// Deletes a Space in which no host is enrolled, or, with `revoke_hosts`, revokes the hosts
    /// enrolled in it first.
    SpaceDelete {
        name: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        revoke_hosts: bool,
    },
    EnrolCommand {
        space: String,
        /// The operating system of the host the command is for. Absent in a request from a CLI
        /// that predates it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        os: Option<Os>,
        /// The base URL hosts reach the Server at, in place of its `public_url`. Absent in a
        /// request from a CLI that predates it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        url: Option<String>,
        /// The Client release to install, in place of the Server's own.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        version: Option<String>,
    },
    /// The Agents, of one Space or of all of them.
    AgentList {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        space: Option<String>,
    },
    /// Releases to one Agent what its Space has for it.
    AgentUpdate {
        agent: String,
    },
    /// Revokes the host one Agent arrived over, and forgets every Agent of that host.
    AgentRevoke {
        agent: String,
    },
}

/// One Agent as `agent list` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRow {
    /// The Agent's `instance_uid`, which `agent update` takes.
    pub agent: String,
    /// The `service.name` it reports: the Client's own Agent, or an Agent the Client runs.
    pub agent_type: String,
    /// The `client_id` of the host it arrived over.
    pub client_id: String,
    /// The `host.name` it reports; `None` when it reports none.
    pub hostname: Option<String>,
    pub space: String,
    /// The version it reports.
    pub version: String,
    pub connected: bool,
    pub healthy: bool,
    /// What `agent update` would release to it — a Package as `<agent type> <version>`, a
    /// Configuration as `configuration <name>`, what it loses as `removes …`; empty when it is up
    /// to date.
    pub update: Vec<String>,
    /// Whether the Package it was last given is no longer in the Package Repository.
    pub package_missing: bool,
}

/// What `agent update` did to one Agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UpdateOutcome {
    /// The Agent was given what its Space has for it.
    Updated,
    /// It had that already; nothing was released.
    UpToDate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "response", rename_all = "kebab-case")]
pub enum Response {
    Key {
        key: String,
    },
    Names {
        names: Vec<String>,
    },
    Enrol {
        endpoint: String,
        key: String,
        /// The Client release the command installs; absent for the Server's own, which the
        /// scripts then fetch, whatever release the Server is at when they run.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        version: Option<String>,
    },
    Agents {
        agents: Vec<AgentRow>,
    },
    Update {
        outcome: UpdateOutcome,
    },
    Revoked {
        agents: Vec<String>,
    },
    Deleted {
        revoked: Vec<String>,
    },
    Refused {
        message: String,
    },
}
