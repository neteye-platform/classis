//! What `classis-server-cli` prints: the install command the operator pastes on a host — the
//! scripts take the endpoint and the key and never a Space, since the key names it — and the
//! Agents.

use crate::protocol::{AgentRow, UpdateOutcome};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Os {
    Linux,
    Windows,
}

/// The one-liner that fetches the install script from `endpoint` and passes it `key` and, when
/// there is one, the `version` of the Client to install; without it the host installs the
/// Server's own.
///
/// All three come from the Server: `endpoint` from its `public_url`, which it admits at startup
/// only as letters, digits and `: / . _ ~ % [ ] -` (an HTTPS or a loopback HTTP origin, possibly
/// behind a reverse-proxy path prefix), `key` from the characters its keys are generated from, and
/// `version` as a release it installs, digits, letters, `.` and `-`. Nothing in any of them ends a
/// single-quoted argument, in a shell or in PowerShell, so every URL and argument is single-quoted.
pub fn install_command(endpoint: &str, key: &str, os: Os, version: Option<&str>) -> String {
    let endpoint = endpoint.trim_end_matches('/');
    match os {
        Os::Linux => {
            let proto = if endpoint.starts_with("https://") {
                "--proto '=https' --tlsv1.3"
            } else {
                "--proto '=http'"
            };
            format!(
                "curl {proto} -fsS '{endpoint}/v1/install.sh' | sudo sh -s -- --url '{endpoint}' --key '{key}'{version}",
                version = version
                    .map(|version| format!(" --version '{version}'"))
                    .unwrap_or_default()
            )
        }
        Os::Windows => {
            let tls = if endpoint.starts_with("https://") {
                "[Net.ServicePointManager]::SecurityProtocol = if ([Environment]::OSVersion.Version.Build -lt 20348) { [Net.SecurityProtocolType]::Tls12 } else { [Net.SecurityProtocolType]::Tls13 }; "
            } else {
                ""
            };
            format!(
                "{tls}& ([scriptblock]::Create((Invoke-RestMethod -Uri '{endpoint}/v1/install.ps1' -MaximumRedirection 0))) -Url '{endpoint}' -Key '{key}'{version}",
                version = version
                    .map(|version| format!(" -Version '{version}'"))
                    .unwrap_or_default()
            )
        }
    }
}

/// The Agents as a table: one header line, then one line per Agent, the columns padded to their
/// widest cell and parted by two spaces.
pub fn agent_table(agents: &[AgentRow]) -> String {
    let mut rows: Vec<[String; 9]> = vec![[
        "AGENT".to_owned(),
        "TYPE".to_owned(),
        "HOST".to_owned(),
        "CLIENT".to_owned(),
        "SPACE".to_owned(),
        "VERSION".to_owned(),
        "HEALTH".to_owned(),
        "UPDATE".to_owned(),
        "NOTE".to_owned(),
    ]];
    rows.extend(agents.iter().map(|agent| {
        [
            agent.agent.clone(),
            agent.agent_type.clone(),
            agent.hostname.clone().unwrap_or_else(|| "-".to_owned()),
            agent.client_id.clone(),
            agent.space.clone(),
            agent.version.clone(),
            health(agent).to_owned(),
            if agent.update.is_empty() {
                "-".to_owned()
            } else {
                format!("available: {}", agent.update.join(", "))
            },
            if agent.package_missing {
                "its Package is not in the repository".to_owned()
            } else {
                String::new()
            },
        ]
    }));
    let mut widths = [0; 9];
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let mut table = String::new();
    for row in rows {
        let line = row
            .iter()
            .zip(widths)
            .map(|(cell, width)| format!("{cell:width$}"))
            .collect::<Vec<_>>()
            .join("  ");
        table.push_str(line.trim_end());
        table.push('\n');
    }
    table
}

fn health(agent: &AgentRow) -> &'static str {
    match (agent.connected, agent.healthy) {
        (false, _) => "disconnected",
        (true, true) => "healthy",
        (true, false) => "unhealthy",
    }
}

/// The line `agent update` prints for one Agent.
pub fn updated(agent: &str, outcome: UpdateOutcome) -> String {
    match outcome {
        UpdateOutcome::Updated => format!("{agent}: updated"),
        UpdateOutcome::UpToDate => format!("{agent}: already up to date"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "https://neteye.example/neteye/classis";
    const LOOPBACK: &str = "http://127.0.0.1:8443/neteye/classis";
    const KEY: &str = "cle1_acme_secret";

    #[test]
    fn linux_command_fetches_the_script_and_passes_the_key() {
        assert_eq!(
            install_command(BASE, KEY, Os::Linux, None),
            "curl --proto '=https' --tlsv1.3 -fsS 'https://neteye.example/neteye/classis/v1/install.sh' | sudo sh -s -- --url 'https://neteye.example/neteye/classis' --key 'cle1_acme_secret'"
        );
    }

    #[test]
    fn windows_command_fetches_the_script_and_passes_the_key() {
        assert_eq!(
            install_command(BASE, KEY, Os::Windows, None),
            "[Net.ServicePointManager]::SecurityProtocol = if ([Environment]::OSVersion.Version.Build -lt 20348) { [Net.SecurityProtocolType]::Tls12 } else { [Net.SecurityProtocolType]::Tls13 }; & ([scriptblock]::Create((Invoke-RestMethod -Uri 'https://neteye.example/neteye/classis/v1/install.ps1' -MaximumRedirection 0))) -Url 'https://neteye.example/neteye/classis' -Key 'cle1_acme_secret'"
        );
    }

    #[test]
    fn trailing_slashes_of_the_endpoint_are_stripped() {
        for os in [Os::Linux, Os::Windows] {
            assert_eq!(
                install_command("https://neteye.example/neteye/classis//", KEY, os, None),
                install_command(BASE, KEY, os, None)
            );
        }
    }

    #[test]
    fn a_server_at_the_origin_of_a_domain_keeps_one_path_segment() {
        assert_eq!(
            install_command("https://neteye.example/", KEY, Os::Linux, None),
            "curl --proto '=https' --tlsv1.3 -fsS 'https://neteye.example/v1/install.sh' | sudo sh -s -- --url 'https://neteye.example' --key 'cle1_acme_secret'"
        );
    }

    #[test]
    fn a_reverse_proxy_path_prefix_stays_in_the_script_url_and_the_endpoint() {
        for os in [Os::Linux, Os::Windows] {
            let command = install_command("https://neteye.example/neteye/classis//", KEY, os, None);
            assert!(
                command.contains("'https://neteye.example/neteye/classis/v1/install."),
                "{command}"
            );
            assert!(
                command.contains("'https://neteye.example/neteye/classis'"),
                "{command}"
            );
        }
    }

    #[test]
    fn a_loopback_http_endpoint_fetches_over_http_without_a_tls_floor() {
        assert_eq!(
            install_command(LOOPBACK, KEY, Os::Linux, None),
            "curl --proto '=http' -fsS 'http://127.0.0.1:8443/neteye/classis/v1/install.sh' | sudo sh -s -- --url 'http://127.0.0.1:8443/neteye/classis' --key 'cle1_acme_secret'"
        );
        assert_eq!(
            install_command(LOOPBACK, KEY, Os::Windows, None),
            "& ([scriptblock]::Create((Invoke-RestMethod -Uri 'http://127.0.0.1:8443/neteye/classis/v1/install.ps1' -MaximumRedirection 0))) -Url 'http://127.0.0.1:8443/neteye/classis' -Key 'cle1_acme_secret'"
        );
    }

    #[test]
    fn the_key_is_an_argument_never_part_of_a_url() {
        for endpoint in [BASE, LOOPBACK] {
            for os in [Os::Linux, Os::Windows] {
                let command = install_command(endpoint, KEY, os, None);
                let script_url = command
                    .split_whitespace()
                    .find(|word| word.contains("/v1/install."))
                    .expect("the script URL");
                assert!(!script_url.contains(KEY), "{script_url}");
                assert_eq!(command.matches(KEY).count(), 1, "{command}");
            }
        }
    }

    #[test]
    fn a_given_version_is_the_last_argument_of_the_script() {
        assert!(install_command(BASE, KEY, Os::Linux, Some("0.5.0"))
            .ends_with("--key 'cle1_acme_secret' --version '0.5.0'"));
        assert!(install_command(BASE, KEY, Os::Windows, Some("0.5.0"))
            .ends_with("-Key 'cle1_acme_secret' -Version '0.5.0'"));
    }
}
