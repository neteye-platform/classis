//! The port the socket server answers the Agent commands through.

use crate::protocol::{AgentRow, UpdateOutcome};
use crate::spaces::Refusal;

/// What `classis-server-cli` can ask of the Server's Agents. Every refusal is in words for an
/// operator who knows Spaces and Agents, and names no Deployment but a Space Deployment.
///
/// Like [`Spaces`](crate::spaces::Spaces), this trait is the CLI's own port, and its methods are
/// blocking: the server calls them off the async runtime.
pub trait Agents: Send + Sync + 'static {
    /// The Agents of the Space `space`, or of every Space, in `instance_uid` order.
    fn list(&self, space: Option<&str>) -> Result<Vec<AgentRow>, Refusal>;

    /// Releases to the Agent `agent` what its Space has for it.
    fn update(&self, agent: &str) -> Result<UpdateOutcome, Refusal>;

    /// Revokes the host the Agent `agent` arrived over — its credentials admit it no more — and
    /// forgets every Agent of that host. Returns those Agents, in `instance_uid` order.
    fn revoke(&self, agent: &str) -> Result<Vec<String>, Refusal>;
}
