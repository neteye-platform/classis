//! The port the socket server answers through.

use crate::render::Os;
use std::fmt;

/// Why the Server will not do what was asked, in words for the operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal(pub String);

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What `classis-server-cli` can ask of the Server's Spaces.
///
/// This trait is the CLI's own port. The enrolment store may implement it through an adapter, but
/// it is not the storage interface of the enrolment key and must not become it. The methods are
/// blocking: the server calls them off the async runtime.
pub trait Spaces: Send + Sync + 'static {
    /// Creates the Space `name` and returns its enrolment key.
    fn create(&self, name: &str) -> Result<String, Refusal>;

    /// The names of the Spaces.
    fn list(&self) -> Result<Vec<String>, Refusal>;

    /// Replaces the key of the Space `name` and returns the new one.
    fn rotate_key(&self, name: &str) -> Result<String, Refusal>;

    /// The current key of the Space `name`.
    fn key(&self, name: &str) -> Result<String, Refusal>;

    /// Deletes the Space `name`, its key and its Space Deployment, and returns the `client_id` of
    /// each host it revoked first, in order. Refused while a host is enrolled in it, unless
    /// `revoke_hosts`: every host enrolled in it is then revoked, and every Agent of it forgotten.
    fn delete(&self, name: &str, revoke_hosts: bool) -> Result<Vec<String>, Refusal>;

    /// The public endpoint hosts reach the Server at: `url` when the operator gave one, the
    /// Server's own `public_url` otherwise. Refused when the given URL is unfit, or when neither
    /// is there.
    fn endpoint(&self, url: Option<&str>) -> Result<String, Refusal>;

    /// The Client release a host of `os` installs when the operator named `version`: `None` when
    /// they named none, and the host then installs the Server's own. Refused when the Server does
    /// not install the given version, or its store holds no signed Client of it for every build of
    /// `os` (of every operating system when `os` is `None`).
    fn client_version(
        &self,
        os: Option<Os>,
        version: Option<&str>,
    ) -> Result<Option<String>, Refusal>;
}
