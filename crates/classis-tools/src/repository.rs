//! `classisctl package repository` — lays out a Package Repository from the archives and the `.sig`
//! files of one or more releases: `packages/<agent_type>@<version>.json`, one manifest per Package,
//! and `blobs/<sha256>`, one Blob per artifact. It is what the release runs to fill the
//! `classis-packages` image, and what a Server reads with `[packages.repository]`.
//!
//! The manifest is `classis_core::package::manifest`, the type the Server reads, so the format has
//! one definition. Nothing here uploads or updates a repository: it writes a directory once, into
//! a place that holds nothing, and refuses to write anything it has not checked. An archive whose
//! `.sig` is missing, is no signature, or does not verify up to the Package Roots compiled into
//! this binary builds nothing, and the message names the asset.

use std::path::{Path, PathBuf};

use classis_core::package::chain;
use classis_core::package::manifest::{Manifest, ManifestEntry, BLOBS_DIR, MANIFESTS_DIR};
use classis_core::package::{statement, Roots};

/// The arguments of `classisctl package repository`.
#[derive(clap::Args)]
pub struct Args {
    /// Where to write the repository. A directory that does not exist yet, or one that is empty.
    #[arg(long)]
    pub out: PathBuf,
    /// One Package, as `<agent_type>@<version>=<directory>`: the directory holds the release's
    /// `<agent_type>_<version>_<os>_<arch>.tar.gz` archives, each with its `.sig` beside it. Give
    /// the flag once for each Package.
    #[arg(long = "package", value_name = "AGENT_TYPE@VERSION=DIR", required = true, value_parser = parse_source)]
    pub packages: Vec<Source>,
    /// A Package, as `<agent_type>@<version>`, to write without signatures: its archives need no
    /// `.sig`, and its entries are listed and offered to nobody. For a dry run of a release, which
    /// signs nothing; a repository built with it is never published.
    #[arg(long, value_name = "AGENT_TYPE@VERSION")]
    pub unsigned: Vec<String>,
}

/// One Package to lay out, and where its archives are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    agent_type: String,
    version: String,
    dir: PathBuf,
    unsigned: bool,
}

/// The Server's rule for the Agent type of a Package identity (`validate_identity_token`): a
/// Package it would set aside is not one this command may lay out.
fn is_agent_type(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

fn parse_source(text: &str) -> Result<Source, String> {
    let (identity, dir) = text
        .split_once('=')
        .ok_or_else(|| format!("{text:?} is not <agent_type>@<version>=<directory>"))?;
    let (agent_type, version) = identity
        .split_once('@')
        .ok_or_else(|| format!("{identity:?} is not <agent_type>@<version>"))?;
    if !is_agent_type(agent_type) {
        return Err(format!(
            "{agent_type:?} is not an Agent type: 1–64 letters, digits, '.', '_', '+' or '-'"
        ));
    }
    if !classis_core::version::is_semver(version) {
        return Err(format!("the version {version:?} is not SemVer"));
    }
    Ok(Source {
        agent_type: agent_type.to_string(),
        version: version.to_string(),
        dir: PathBuf::from(dir),
        unsigned: false,
    })
}

/// Runs the command against the Package Roots compiled into this binary.
///
/// # Errors
/// The message to print when nothing could be built.
pub fn run(args: Args) -> Result<(), String> {
    let roots = chain::compiled()?;
    let mut sources = args.packages;
    for id in &args.unsigned {
        let source = sources
            .iter_mut()
            .find(|s| format!("{}@{}", s.agent_type, s.version) == *id)
            .ok_or_else(|| format!("--unsigned {id}: no --package names it"))?;
        source.unsigned = true;
    }
    let built = build(&args.out, &sources, &roots)?;
    for (id, entries) in built {
        eprintln!("{id}: {entries} entries");
    }
    Ok(())
}

/// Writes the repository into `out`. Everything is read and verified before the first byte is
/// written, so an archive that does not verify leaves `out` as it was; an I/O error while writing
/// can leave it written in part. Returns each Package's identity and its entry count.
fn build(out: &Path, sources: &[Source], roots: &Roots) -> Result<Vec<(String, usize)>, String> {
    require_empty(out)?;
    let mut seen = std::collections::BTreeSet::new();
    let mut planned = Vec::new();
    for source in sources {
        let id = format!("{}@{}", source.agent_type, source.version);
        if !seen.insert(id.clone()) {
            return Err(format!("{id} is given twice"));
        }
        planned.push((id, plan(source, roots)?));
    }

    let packages = out.join(MANIFESTS_DIR);
    let blobs = out.join(BLOBS_DIR);
    for dir in [&packages, &blobs] {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    let mut built = Vec::new();
    for (id, (manifest, files)) in planned {
        for (path, sha256) in files {
            let blob = blobs.join(&sha256);
            if !blob.exists() {
                stage(&path, &blob, &sha256)?;
            }
        }
        let name = Manifest::file_name(&manifest.agent_type, &manifest.version);
        let json = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
        std::fs::write(packages.join(&name), json)
            .map_err(|e| format!("cannot write {name}: {e}"))?;
        built.push((id, manifest.entries.len()));
    }
    Ok(built)
}

/// Copies `path` to `blob`, which is named by `sha256`, and answers only once the bytes that
/// landed hash to it: the archive was verified earlier, by its path, and may have changed since.
/// The bytes are checked where they were copied to, under a name no reader takes for a Blob.
fn stage(path: &Path, blob: &Path, sha256: &str) -> Result<(), String> {
    let staged = blob.with_extension("staging");
    std::fs::copy(path, &staged).map_err(|e| {
        format!(
            "cannot copy {} to {}: {e}",
            path.display(),
            staged.display()
        )
    })?;
    let landed = crate::package::sha256_file(&staged).map(hex::encode);
    if landed.as_deref() != Ok(sha256) {
        let _ = std::fs::remove_file(&staged);
        return Err(format!(
            "{} changed while it was copied: the bytes written do not hash to {sha256}",
            path.display()
        ));
    }
    std::fs::rename(&staged, blob)
        .map_err(|e| format!("cannot move {} into place: {e}", staged.display()))
}

fn require_empty(out: &Path) -> Result<(), String> {
    match std::fs::read_dir(out) {
        Ok(dir) => {
            if dir.count() == 0 {
                return Ok(());
            }
            Err(format!(
                "{} is not empty: a repository is written once, into a directory that holds nothing",
                out.display()
            ))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("cannot read {}: {e}", out.display())),
    }
}

/// A Package's manifest, and each archive to copy with the name of its Blob.
type Planned = (Manifest, Vec<(PathBuf, String)>);

/// Reads the archives of one Package and verifies each against its `.sig`.
fn plan(source: &Source, roots: &Roots) -> Result<Planned, String> {
    let prefix = format!("{}_{}_", source.agent_type, source.version);
    let mut names = Vec::new();
    for item in std::fs::read_dir(&source.dir)
        .map_err(|e| format!("cannot read {}: {e}", source.dir.display()))?
    {
        let name = item
            .map_err(|e| format!("cannot read {}: {e}", source.dir.display()))?
            .file_name()
            .to_string_lossy()
            .into_owned();
        if name.starts_with(&prefix) && name.ends_with(".tar.gz") {
            names.push(name);
        }
    }
    names.sort();
    if names.is_empty() {
        return Err(format!(
            "{} holds no {prefix}<os>_<arch>.tar.gz archive",
            source.dir.display()
        ));
    }

    let mut entries = Vec::new();
    let mut files = Vec::new();
    for name in names {
        let platform = &name[prefix.len()..name.len() - ".tar.gz".len()];
        let (os, arch) = platform
            .split_once('_')
            .filter(|(os, arch)| !os.is_empty() && !arch.is_empty() && !arch.contains('_'))
            .ok_or_else(|| format!("{name}: the name does not end in <os>_<arch>.tar.gz"))?;
        let path = source.dir.join(&name);
        require_regular(&path)?;
        let hash = crate::package::sha256_file(&path)?;
        let signature_hex = if source.unsigned {
            None
        } else {
            let sig_path = source.dir.join(format!("{name}.sig"));
            require_regular(&sig_path).map_err(|e| format!("{name}: no signature: {e}"))?;
            let hex_text = std::fs::read_to_string(&sig_path)
                .map_err(|e| format!("cannot read {}: {e}", sig_path.display()))?
                .trim()
                .to_string();
            let signature =
                hex::decode(&hex_text).map_err(|e| format!("{name}.sig is not hex: {e}"))?;
            chain::verify_now(
                &statement(&source.agent_type, &source.version, &hash),
                &signature,
                roots,
            )
            .map_err(|e| {
                format!("{name}: the signature does not verify up to the Package Roots: {e}")
            })?;
            Some(hex_text)
        };
        let size = std::fs::metadata(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?
            .len();
        let sha256 = hex::encode(&hash);
        entries.push(ManifestEntry {
            os: os.to_string(),
            arch: arch.to_string(),
            sha256: sha256.clone(),
            size,
            signature_hex,
        });
        files.push((path, sha256));
    }
    let manifest = Manifest {
        agent_type: source.agent_type.clone(),
        version: source.version.clone(),
        entries,
    };
    Ok((manifest, files))
}

/// A regular file, and not a link to one: a repository holds no symbolic link, and what a link
/// names is not what was checked.
fn require_regular(path: &Path) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if meta.is_file() {
        Ok(())
    } else {
        Err(format!("{} is not a regular file", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use classis_core::package::testing::TestRoot;
    use sha2::{Digest, Sha256};

    /// A release directory: each platform's archive with a `.sig` from `signer`.
    fn release(
        dir: &Path,
        version: &str,
        platforms: &[(&str, &str)],
        signer: &classis_core::package::testing::TestSigner,
    ) {
        std::fs::create_dir_all(dir).unwrap();
        for (os, arch) in platforms {
            let name = format!("supervisor_{version}_{os}_{arch}.tar.gz");
            let bytes = format!("{version} {os} {arch}").into_bytes();
            std::fs::write(dir.join(&name), &bytes).unwrap();
            let sig = signer.sign_artifact("supervisor", version, &Sha256::digest(&bytes));
            std::fs::write(
                dir.join(format!("{name}.sig")),
                format!("{}\n", hex::encode(sig)),
            )
            .unwrap();
        }
    }

    fn source(version: &str, dir: &Path) -> Source {
        Source {
            agent_type: "supervisor".into(),
            version: version.into(),
            dir: dir.into(),
            unsigned: false,
        }
    }

    #[test]
    fn an_agent_type_follows_the_servers_identity_rule() {
        for good in [
            "supervisor",
            "my_agent",
            ".otelcol",
            "a+b-c.d",
            &"a".repeat(64),
        ] {
            assert!(parse_source(&format!("{good}@1.0.0=dir")).is_ok(), "{good}");
        }
        for bad in ["", "my agent", "a/b", "a@b", "ü", &"a".repeat(65)] {
            assert!(
                parse_source(&format!("{bad}@1.0.0=dir")).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_copy_that_does_not_hash_to_the_verified_bytes_is_refused_and_leaves_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let archive = tmp.path().join("a.tar.gz");
        std::fs::write(&archive, b"AAAA").unwrap();
        let blob = tmp.path().join("blob");

        let wrong = hex::encode(Sha256::digest(b"BBBB"));
        let refusal = stage(&archive, &blob, &wrong).unwrap_err();
        assert!(refusal.contains("changed while it was copied"), "{refusal}");
        assert!(!blob.exists());
        assert_eq!(
            std::fs::read_dir(tmp.path()).unwrap().count(),
            1,
            "no leftover"
        );

        stage(&archive, &blob, &hex::encode(Sha256::digest(b"AAAA"))).unwrap();
        assert_eq!(std::fs::read(&blob).unwrap(), b"AAAA");
        assert!(!blob.with_extension("staging").exists());
    }

    const PLATFORMS: [(&str, &str); 2] = [("linux", "amd64"), ("darwin", "arm64")];

    #[test]
    fn two_releases_make_two_manifests_and_their_blobs_and_no_link() {
        let root = TestRoot::new();
        let signer = root.signer();
        let tmp = tempfile::tempdir().unwrap();
        release(&tmp.path().join("new"), "0.4.0", &PLATFORMS, &signer);
        release(&tmp.path().join("old"), "0.3.0", &PLATFORMS, &signer);
        let out = tmp.path().join("repo");

        let built = build(
            &out,
            &[
                source("0.4.0", &tmp.path().join("new")),
                source("0.3.0", &tmp.path().join("old")),
            ],
            &root.roots(),
        )
        .unwrap();
        assert_eq!(
            built,
            [
                ("supervisor@0.4.0".to_string(), 2),
                ("supervisor@0.3.0".to_string(), 2)
            ]
        );

        let manifest: Manifest = serde_json::from_slice(
            &std::fs::read(out.join("packages/supervisor@0.4.0.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(manifest.entries.len(), 2);
        for entry in &manifest.entries {
            let blob = std::fs::read(out.join("blobs").join(&entry.sha256)).unwrap();
            assert_eq!(hex::encode(Sha256::digest(&blob)), entry.sha256);
            assert_eq!(blob.len() as u64, entry.size);
            assert!(entry.signature_hex.is_some());
        }
        assert!(out.join("packages/supervisor@0.3.0.json").is_file());
        assert_eq!(std::fs::read_dir(out.join("blobs")).unwrap().count(), 4);
        for item in walk(&out) {
            assert!(!item.is_symlink(), "{} is a link", item.display());
        }
    }

    fn walk(dir: &Path) -> Vec<PathBuf> {
        let mut all = Vec::new();
        for item in std::fs::read_dir(dir).unwrap() {
            let path = item.unwrap().path();
            if path.is_dir() {
                all.extend(walk(&path));
            }
            all.push(path);
        }
        all
    }

    #[test]
    fn a_signature_that_does_not_verify_builds_nothing_and_names_the_asset() {
        let root = TestRoot::new();
        let other = TestRoot::new();
        let tmp = tempfile::tempdir().unwrap();
        release(&tmp.path().join("new"), "0.4.0", &PLATFORMS, &root.signer());
        release(
            &tmp.path().join("old"),
            "0.3.0",
            &PLATFORMS,
            &other.signer(),
        );
        let out = tmp.path().join("repo");

        let err = build(
            &out,
            &[
                source("0.4.0", &tmp.path().join("new")),
                source("0.3.0", &tmp.path().join("old")),
            ],
            &root.roots(),
        )
        .unwrap_err();
        assert!(
            err.contains("supervisor_0.3.0_darwin_arm64.tar.gz"),
            "{err}"
        );
        assert!(!out.exists(), "nothing is written when one asset fails");
    }

    #[test]
    fn an_archive_with_no_signature_builds_nothing_and_names_the_asset() {
        let root = TestRoot::new();
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("new");
        release(&dir, "0.4.0", &PLATFORMS, &root.signer());
        std::fs::remove_file(dir.join("supervisor_0.4.0_linux_amd64.tar.gz.sig")).unwrap();
        let out = tmp.path().join("repo");

        let err = build(&out, &[source("0.4.0", &dir)], &root.roots()).unwrap_err();
        assert!(err.contains("supervisor_0.4.0_linux_amd64.tar.gz"), "{err}");
        assert!(!out.exists());
    }

    /// An archive or a `.sig` that is a symbolic link, or no file at all, builds nothing and is
    /// named, even when what the link points at would verify.
    #[cfg(unix)]
    #[test]
    fn an_archive_or_a_signature_that_is_not_a_regular_file_builds_nothing() {
        let root = TestRoot::new();
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("real");
        release(&real, "0.4.0", &PLATFORMS, &root.signer());
        let archive = "supervisor_0.4.0_linux_amd64.tar.gz";
        let signature = "supervisor_0.4.0_linux_amd64.tar.gz.sig";
        for (n, (name, link)) in [(archive, true), (signature, true), (archive, false)]
            .into_iter()
            .enumerate()
        {
            let dir = tmp.path().join(format!("release-{n}"));
            release(&dir, "0.4.0", &PLATFORMS, &root.signer());
            std::fs::remove_file(dir.join(name)).unwrap();
            if link {
                std::os::unix::fs::symlink(real.join(name), dir.join(name)).unwrap();
            } else {
                std::fs::create_dir(dir.join(name)).unwrap();
            }
            let out = tmp.path().join(format!("repo-{n}"));

            let err = build(&out, &[source("0.4.0", &dir)], &root.roots()).unwrap_err();
            assert!(err.contains("is not a regular file"), "{err}");
            assert!(err.contains(name), "{err}");
            assert!(!out.exists(), "nothing is written");
        }
    }

    #[test]
    fn a_tampered_archive_does_not_verify() {
        let root = TestRoot::new();
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("new");
        release(&dir, "0.4.0", &PLATFORMS, &root.signer());
        std::fs::write(dir.join("supervisor_0.4.0_linux_amd64.tar.gz"), b"changed").unwrap();

        let err = build(
            &tmp.path().join("repo"),
            &[source("0.4.0", &dir)],
            &root.roots(),
        )
        .unwrap_err();
        assert!(err.contains("supervisor_0.4.0_linux_amd64.tar.gz"), "{err}");
    }

    #[test]
    fn a_release_alone_makes_a_repository_of_one_package() {
        let root = TestRoot::new();
        let tmp = tempfile::tempdir().unwrap();
        release(&tmp.path().join("new"), "0.1.0", &PLATFORMS, &root.signer());
        let out = tmp.path().join("repo");
        build(
            &out,
            &[source("0.1.0", &tmp.path().join("new"))],
            &root.roots(),
        )
        .unwrap();
        assert_eq!(std::fs::read_dir(out.join("packages")).unwrap().count(), 1);
    }

    #[test]
    fn a_directory_that_holds_something_is_not_written_into() {
        let root = TestRoot::new();
        let tmp = tempfile::tempdir().unwrap();
        release(&tmp.path().join("new"), "0.1.0", &PLATFORMS, &root.signer());
        let out = tmp.path().join("repo");
        std::fs::create_dir(&out).unwrap();
        std::fs::write(out.join("stale"), b"x").unwrap();
        let err = build(
            &out,
            &[source("0.1.0", &tmp.path().join("new"))],
            &root.roots(),
        )
        .unwrap_err();
        assert!(err.contains("not empty"), "{err}");
    }

    #[test]
    fn an_unsigned_package_needs_no_signature_and_its_entries_carry_none() {
        let root = TestRoot::new();
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("new");
        release(&dir, "0.4.0", &PLATFORMS, &root.signer());
        for item in std::fs::read_dir(&dir).unwrap() {
            let path = item.unwrap().path();
            if path.extension().is_some_and(|e| e == "sig") {
                std::fs::remove_file(path).unwrap();
            }
        }
        let out = tmp.path().join("repo");
        let mut unsigned = source("0.4.0", &dir);
        unsigned.unsigned = true;
        build(&out, &[unsigned], &root.roots()).unwrap();
        let manifest: Manifest = serde_json::from_slice(
            &std::fs::read(out.join("packages/supervisor@0.4.0.json")).unwrap(),
        )
        .unwrap();
        assert!(manifest.entries.iter().all(|e| e.signature_hex.is_none()));
    }

    #[test]
    fn a_source_is_an_identity_and_a_directory() {
        assert_eq!(
            parse_source("supervisor@0.4.0=dir").unwrap(),
            source("0.4.0", Path::new("dir"))
        );
        for bad in [
            "supervisor=dir",
            "supervisor@0.4.0",
            "supervisor@1.19=dir",
            "@0.4.0=d",
        ] {
            assert!(parse_source(bad).is_err(), "{bad}");
        }
    }
}
