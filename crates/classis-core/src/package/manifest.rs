//! The manifest of a Package on the filesystem: `packages/<agent_type>@<version>.json`, its entries
//! inline, each naming its artifact by SHA-256 — the file a Server keeps under its data directory
//! and the file a Package Repository holds. The Server reads and writes it, and `classisctl`
//! writes it when a release builds a repository, so the format and the layout around it have this
//! one definition.

use serde::{Deserialize, Serialize};

/// The directory of a Package Repository that holds the manifests, one per Package.
pub const MANIFESTS_DIR: &str = "packages";

/// The directory of a Package Repository that holds the Blobs, each named by its SHA-256.
pub const BLOBS_DIR: &str = "blobs";

/// A Package as persisted.
///
/// Unknown fields are refused, so a file an older Server wrote — an entry that references a source,
/// or a `content_hash_hex` beside an artifact file — fails naming the file rather than loading as
/// something it is not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub agent_type: String,
    pub version: String,
    #[serde(default)]
    pub entries: Vec<ManifestEntry>,
}

/// One entry as persisted: its platform, the blob that holds its bytes, named by hash only, their
/// size, and the signature of its release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestEntry {
    pub os: String,
    pub arch: String,
    /// The SHA-256 of the artifact, lowercase hex: the blob's name, and what the Agent verifies.
    pub sha256: String,
    pub size: u64,
    /// The `PackageSignature` over this entry, hex, as a release's `.sig` holds it; absent while
    /// unsigned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_hex: Option<String>,
}

impl Manifest {
    /// The file name of a Package's manifest, `<agent_type>@<version>.json`.
    #[must_use]
    pub fn file_name(agent_type: &str, version: &str) -> String {
        format!("{agent_type}@{version}.json")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_manifest_round_trips_and_refuses_a_field_it_does_not_name() {
        let manifest = Manifest {
            agent_type: "supervisor".into(),
            version: "1.0.0".into(),
            entries: vec![ManifestEntry {
                os: "linux".into(),
                arch: "amd64".into(),
                sha256: "ab".repeat(32),
                size: 7,
                signature_hex: None,
            }],
        };
        let json = serde_json::to_string(&manifest).unwrap();
        assert!(
            !json.contains("signature_hex"),
            "an unsigned entry names none"
        );
        assert_eq!(serde_json::from_str::<Manifest>(&json).unwrap(), manifest);
        let extra = json.replace("\"size\":7", "\"size\":7,\"source\":\"s3\"");
        assert!(serde_json::from_str::<Manifest>(&extra).is_err());
    }

    #[test]
    fn the_file_name_is_the_identity() {
        assert_eq!(
            Manifest::file_name("supervisor", "1.0.0"),
            "supervisor@1.0.0.json"
        );
    }
}
