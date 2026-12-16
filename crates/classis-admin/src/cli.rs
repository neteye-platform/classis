//! The command tree of `classis-server-cli` and what each command prints. Results go
//! to `out` and everything else to `err`.

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

use crate::client;
use crate::protocol::{AgentRow, Request, Response, UpdateOutcome, DEFAULT_SOCKET};
use crate::render::{self, Os};

#[derive(Parser)]
#[command(
    name = "classis-server-cli",
    about = "Administer the Spaces and the Agents of a running Classis Server",
    // Never clap's default, which reports the static crate version.
    version = classis_core::version::current()
)]
struct Cli {
    /// The Server's admin socket.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET)]
    socket: PathBuf,
    #[command(subcommand)]
    tree: Tree,
}

#[derive(Subcommand)]
enum Tree {
    /// Commands on Spaces.
    #[command(subcommand)]
    Space(SpaceCommand),
    /// Commands on Agents.
    #[command(subcommand)]
    Agent(AgentCommand),
    /// Print the command that installs the Client on a host and enrols it into a Space.
    EnrolCommand {
        /// The Space the host joins.
        #[arg(long, value_name = "NAME")]
        space: String,
        /// The operating system of the host.
        #[arg(long)]
        os: OsArg,
        /// Print the Space's key alone on the line before the command.
        #[arg(long)]
        with_key: bool,
        /// The base URL hosts reach the Server at, in place of the Server's `public_url`.
        #[arg(long, value_name = "BASE")]
        url: Option<String>,
        /// The Client release to install, such as 0.5.0, in place of the Server's own: one the
        /// Server's store holds signed, from the oldest it installs up to its own.
        #[arg(long, value_name = "VERSION")]
        version: Option<String>,
    },
}

#[derive(Subcommand)]
enum SpaceCommand {
    /// Create a Space and print its enrolment key.
    Create {
        /// The Space's name.
        name: String,
    },
    /// Print the names of the Spaces.
    List,
    /// Replace a Space's enrolment key and print the new one.
    RotateKey {
        /// The Space's name.
        name: String,
    },
    /// Delete a Space, its enrolment key and its Space Deployment. Refused while a host is
    /// enrolled in it, unless `--revoke-hosts` is given.
    Delete {
        /// The Space's name.
        name: String,
        /// Revoke every host enrolled in the Space first, and forget every Agent of it.
        #[arg(long)]
        revoke_hosts: bool,
    },
}

#[derive(Subcommand)]
enum AgentCommand {
    /// Print the Agents: their type, Space, version, health, and whether an update is available.
    List {
        /// Only the Agents of this Space.
        #[arg(long, value_name = "NAME")]
        space: Option<String>,
        /// Print JSON instead of a table.
        #[arg(long)]
        json: bool,
    },
    /// Give an Agent, or each Agent of a Space, the update its Space has for it.
    Update {
        /// The Agent's ID, as `agent list` prints it.
        #[arg(
            value_name = "AGENT_ID",
            required_unless_present = "space",
            conflicts_with = "space"
        )]
        agent: Option<String>,
        /// Update each Agent of this Space, one after the other.
        #[arg(long, value_name = "NAME")]
        space: Option<String>,
    },
    /// Revoke the host an Agent runs on: its credentials stop admitting it, and every Agent of
    /// that host is forgotten. Nothing is stopped or uninstalled on the host.
    Revoke {
        /// The Agent's ID, as `agent list` prints it.
        #[arg(value_name = "AGENT_ID")]
        agent: String,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum OsArg {
    Linux,
    Windows,
}

impl From<OsArg> for Os {
    fn from(os: OsArg) -> Self {
        match os {
            OsArg::Linux => Os::Linux,
            OsArg::Windows => Os::Windows,
        }
    }
}

/// Runs the command `args` name, as `std::env::args_os()` would give them, and returns the exit
/// code.
pub fn run<I, T>(args: I, out: &mut dyn Write, err: &mut dyn Write) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(e) => {
            if e.use_stderr() {
                let _ = write!(err, "{e}");
                return 2;
            }
            let _ = write!(out, "{e}");
            return 0;
        }
    };
    let server = Server {
        socket: &cli.socket,
    };
    let shown = match cli.tree {
        Tree::Space(SpaceCommand::Create { name }) => {
            server.key(&Request::SpaceCreate { name }, out, err)
        }
        Tree::Space(SpaceCommand::List) => match server.ask(&Request::SpaceList, err) {
            Ok(Response::Names { names }) => {
                Ok(names.iter().try_for_each(|name| writeln!(out, "{name}")))
            }
            other => unexpected(other, err),
        },
        Tree::Space(SpaceCommand::RotateKey { name }) => {
            server.key(&Request::SpaceRotateKey { name }, out, err)
        }
        Tree::Space(SpaceCommand::Delete { name, revoke_hosts }) => {
            let request = Request::SpaceDelete {
                name: name.clone(),
                revoke_hosts,
            };
            match server.ask(&request, err) {
                Ok(Response::Deleted { revoked }) => Ok(revoked
                    .iter()
                    .try_for_each(|host| writeln!(out, "{host}: revoked"))
                    .and_then(|()| writeln!(out, "{name}: deleted"))),
                other => unexpected(other, err),
            }
        }
        Tree::EnrolCommand {
            space,
            os,
            with_key,
            url,
            version,
        } => match server.ask(
            &Request::EnrolCommand {
                space,
                os: Some(os.into()),
                url,
                version,
            },
            err,
        ) {
            Ok(Response::Enrol {
                endpoint,
                key,
                version,
            }) => {
                let command =
                    render::install_command(&endpoint, &key, os.into(), version.as_deref());
                Ok(if with_key {
                    writeln!(out, "{key}").and_then(|()| writeln!(out, "{command}"))
                } else {
                    writeln!(out, "{command}")
                })
            }
            other => unexpected(other, err),
        },
        Tree::Agent(AgentCommand::List { space, json }) => {
            server.agents(space, err).map(|agents| {
                if json {
                    serde_json::to_string_pretty(&agents)
                        .map_err(io::Error::other)
                        .and_then(|text| writeln!(out, "{text}"))
                } else {
                    write!(out, "{}", render::agent_table(&agents))
                }
            })
        }
        Tree::Agent(AgentCommand::Update {
            agent: Some(agent), ..
        }) => match server.update(&agent, err) {
            Ok(Ok(outcome)) => Ok(writeln!(out, "{}", render::updated(&agent, outcome))),
            Ok(Err(message)) => {
                let _ = writeln!(err, "classis-server-cli: {agent}: {message}");
                Err(1)
            }
            Err(code) => Err(code),
        },
        Tree::Agent(AgentCommand::Update { space, .. }) => {
            // `required_unless_present` leaves no other case.
            let space = space.unwrap_or_default();
            update_space(&server, space, out, err)
        }
        Tree::Agent(AgentCommand::Revoke { agent }) => {
            let request = Request::AgentRevoke {
                agent: agent.clone(),
            };
            match server.ask(&request, err) {
                Ok(Response::Revoked { agents }) => Ok(agents
                    .iter()
                    .try_for_each(|revoked| writeln!(out, "{revoked}: revoked"))),
                Ok(Response::Refused { message }) => {
                    let _ = writeln!(err, "classis-server-cli: {agent}: {message}");
                    Err(1)
                }
                other => unexpected(other, err),
            }
        }
    };
    match shown {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => {
            let _ = writeln!(err, "classis-server-cli: cannot write the result: {e}");
            1
        }
        Err(code) => code,
    }
}

/// `agent update --space`: `agent update` for each Agent of the Space, in the order `agent list`
/// prints them. One that is refused does not stop the others, and fails the command.
fn update_space(
    server: &Server<'_>,
    space: String,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<io::Result<()>, u8> {
    let agents = server.agents(Some(space.clone()), err)?;
    if agents.is_empty() {
        let _ = writeln!(err, "classis-server-cli: no Agent is in the Space {space}");
        return Ok(Ok(()));
    }
    let mut failed = false;
    for row in agents {
        match server.update(&row.agent, err)? {
            Ok(outcome) => {
                if let Err(e) = writeln!(out, "{}", render::updated(&row.agent, outcome)) {
                    return Ok(Err(e));
                }
            }
            Err(message) => {
                failed = true;
                let _ = writeln!(err, "classis-server-cli: {}: {message}", row.agent);
            }
        }
    }
    if failed {
        Err(1)
    } else {
        Ok(Ok(()))
    }
}

/// The Server behind the socket. Each method sends one request; a failure to reach the Server or
/// to read its answer, and a refusal where none is expected, is told on `err` and becomes the exit
/// code.
struct Server<'a> {
    socket: &'a std::path::Path,
}

impl Server<'_> {
    fn ask(&self, request: &Request, err: &mut dyn Write) -> Result<Response, u8> {
        match client::request(self.socket, request) {
            Ok(response) => Ok(response),
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                let _ = writeln!(
                    err,
                    "classis-server-cli: the Server's answer is not understood: {e}"
                );
                Err(1)
            }
            Err(e) => {
                let _ = writeln!(
                    err,
                    "classis-server-cli: cannot reach the Server at {}: {e}",
                    self.socket.display()
                );
                Err(1)
            }
        }
    }

    /// A request answered with a key, which is printed.
    fn key(
        &self,
        request: &Request,
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> Result<io::Result<()>, u8> {
        match self.ask(request, err) {
            Ok(Response::Key { key }) => Ok(writeln!(out, "{key}")),
            other => unexpected(other, err),
        }
    }

    fn agents(&self, space: Option<String>, err: &mut dyn Write) -> Result<Vec<AgentRow>, u8> {
        match self.ask(&Request::AgentList { space }, err) {
            Ok(Response::Agents { agents }) => Ok(agents),
            other => unexpected(other, err),
        }
    }

    /// Updates one Agent: the outcome, or the Server's refusal, which is about this Agent alone.
    fn update(
        &self,
        agent: &str,
        err: &mut dyn Write,
    ) -> Result<Result<UpdateOutcome, String>, u8> {
        let request = Request::AgentUpdate {
            agent: agent.to_owned(),
        };
        match self.ask(&request, err) {
            Ok(Response::Update { outcome }) => Ok(Ok(outcome)),
            Ok(Response::Refused { message }) => Ok(Err(message)),
            other => unexpected(other, err),
        }
    }
}

/// What every answer but the expected one comes to: the Server's refusal, or an answer this
/// command does not take.
fn unexpected<T>(answer: Result<Response, u8>, err: &mut dyn Write) -> Result<T, u8> {
    match answer {
        Err(code) => Err(code),
        Ok(Response::Refused { message }) => {
            let _ = writeln!(err, "classis-server-cli: {message}");
            Err(1)
        }
        Ok(_) => {
            let _ = writeln!(
                err,
                "classis-server-cli: the Server gave an unexpected answer"
            );
            Err(1)
        }
    }
}
