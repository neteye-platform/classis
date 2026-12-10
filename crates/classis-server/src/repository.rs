//! A Package Repository in a directory: the tree of static files a Server reads its Packages from
//! once, at startup, and writes none to. One manifest per Package at
//! `packages/<agent_type>@<version>.json`, in the format of the filesystem package backend
//! ([`read_manifest`]), and one Blob per SHA-256 at `blobs/<sha256>`. Another party writes it
//! before the Server starts, and it does not change while the Server runs.
//!
//! What another party wrote is not trusted to be well formed: a manifest that cannot be read, or
//! that names a Blob the directory does not hold as recorded, is set aside — its Package is not
//! loaded and a warning says why — and every other Package is. Whether an Entry is offered is the
//! package store's signature check, as for an uploaded one.
//!
//! Only regular files are read. Each is opened without waiting and refused by what it is, so a
//! named pipe where a manifest or a Blob belongs holds neither the startup nor a download.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use classis_core::package::manifest::{BLOBS_DIR as BLOBS, MANIFESTS_DIR as MANIFESTS};

use crate::blobs::{is_hash, BlobStore};
use crate::fs::{read_manifest, too_large, MAX_MANIFEST_BYTES};
use crate::packages::{read_only, Package};

/// One Package Repository in a directory.
#[derive(Debug)]
pub struct Repository {
    /// The directory, resolved once when the repository is opened.
    root: PathBuf,
    /// What a message names the repository by: the path the configuration gave.
    name: String,
}

/// The Blobs of a [`Repository`], for the downloads: read, never written and never deleted.
#[derive(Debug)]
pub struct RepositoryBlobs {
    dir: PathBuf,
    name: String,
}

/// What the read of `blobs/` found under a hash: a regular file of this size, or why it is no
/// Blob.
type Listed = Result<u64, String>;

impl Repository {
    /// Opens the repository in the directory `path`, resolved here once. Nothing is created and
    /// nothing is checked of its owner or its mode: it may be a read-only mount.
    ///
    /// ```no_run
    /// use classis_server::repository::Repository;
    ///
    /// let repository = Repository::open("/srv/classis/repository".as_ref())?;
    /// for package in repository.read()? {
    ///     println!("{} holds {} entries", package.id, package.entries.len());
    /// }
    /// # Ok::<(), String>(())
    /// ```
    ///
    /// # Errors
    /// Returns an error naming the key and `path` when it does not exist or is not a directory.
    pub fn open(path: &Path) -> Result<Self, String> {
        let named = |why: &dyn std::fmt::Display| {
            format!("[packages.repository] path {}: {why}", path.display())
        };
        let root = std::fs::canonicalize(path).map_err(|e| named(&e))?;
        if !root.is_dir() {
            return Err(named(&"not a directory"));
        }
        Ok(Repository {
            root,
            name: path.display().to_string(),
        })
    }

    /// What a message names the repository by.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Reads every manifest the repository holds. Answers each Package whose manifest is well
    /// formed and names only Blobs the directory holds, at the sizes it records; every other
    /// manifest is set aside, with one warning naming it and why. A file that is neither a
    /// manifest nor a Blob is ignored, and so is a directory the repository lacks.
    ///
    /// # Errors
    /// Returns an error naming the repository when `packages/` or `blobs/` cannot be listed.
    pub fn read(&self) -> Result<Vec<Package>, String> {
        let manifests: Vec<(String, Result<Package, String>)> =
            listing(&self.root.join(MANIFESTS), MANIFESTS, &self.name)?
                .into_iter()
                .filter(|(name, _)| is_manifest(name))
                .map(|(name, path)| {
                    let manifest = read_manifest_file(&path, &name);
                    (name, manifest)
                })
                .collect();
        let blobs = self.blobs().listed()?;
        let mut packages = Vec::new();
        for (file_name, manifest) in manifests {
            match manifest.and_then(|package| held(package, &file_name, &blobs)) {
                Ok(package) => packages.push(package),
                Err(why) => tracing::warn!(
                    repository = %self.name,
                    manifest = %file_name,
                    "the manifest is set aside and its Package is not loaded — {why}"
                ),
            }
        }
        Ok(packages)
    }

    /// The Blobs of the repository, for the package store to serve the downloads from.
    #[must_use]
    pub fn blobs(&self) -> RepositoryBlobs {
        RepositoryBlobs {
            dir: self.root.join(BLOBS),
            name: self.name.clone(),
        }
    }
}

/// The entries directly under `dir`, the directory `shown` of the Package Repository
/// `repository`, by name, sorted. A directory the repository does not hold lists empty, and a
/// name that is not UTF-8 names neither a manifest nor a Blob, so it is left out.
fn listing(dir: &Path, shown: &str, repository: &str) -> Result<Vec<(String, PathBuf)>, String> {
    let failed = |e: std::io::Error| {
        format!("cannot list {shown}/ of the Package Repository {repository}: {e}")
    };
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(failed(e)),
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.map_err(failed)?;
        if let Ok(name) = entry.file_name().into_string() {
            found.push((name, entry.path()));
        }
    }
    found.sort();
    Ok(found)
}

/// Whether `name` under `packages/` is a manifest: it ends in `.json` after a stem. Anything else
/// there — a writer's `<name>.json.tmp` among them — is not. A leading dot does not matter: an
/// Agent type may begin with one (`.otelcol@1.0.0.json`), and the filesystem backend writes it.
fn is_manifest(name: &str) -> bool {
    name.strip_suffix(".json")
        .is_some_and(|stem| !stem.is_empty())
}

/// Reads the manifest at `path`, the file `file_name`: refused unread when it is not a regular
/// file or is larger than a manifest may be.
fn read_manifest_file(path: &Path, file_name: &str) -> Result<Package, String> {
    let (mut file, size) = open_regular(path, file_name)?;
    if size > MAX_MANIFEST_BYTES as u64 {
        return Err(too_large(file_name));
    }
    read_manifest(file_name, &mut file)
}

/// The size of the regular file at `path`, which messages call `named`. Asked without opening it,
/// so nothing waits on what it is.
fn regular_size(path: &Path, named: &str) -> Listed {
    match std::fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(metadata.len()),
        Ok(_) => Err(format!("{named} is not a regular file")),
        Err(e) => Err(format!("cannot read {named}: {e}")),
    }
}

/// Opens the regular file at `path`, which messages call `named`, and answers it with its size.
/// On Unix the open does not wait, whatever the file is: a named pipe would hold a plain open
/// until something writes to it. Reading a regular file is the same either way.
fn open_regular(path: &Path, named: &str) -> Result<(std::fs::File, u64), String> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let cannot = |e: std::io::Error| format!("cannot read {named}: {e}");
    let file = options.open(path).map_err(cannot)?;
    let metadata = file.metadata().map_err(cannot)?;
    if !metadata.is_file() {
        return Err(format!("{named} is not a regular file"));
    }
    Ok((file, metadata.len()))
}

/// `package`, when every Blob its entries name is in `blobs` at the size the entry records.
fn held(
    package: Package,
    file_name: &str,
    blobs: &BTreeMap<String, Listed>,
) -> Result<Package, String> {
    for entry in package.entries.values() {
        let sha256 = hex::encode(&entry.content_hash);
        let platform = entry.platform.tag();
        match blobs.get(&sha256) {
            Some(Ok(size)) if *size == entry.size => {}
            Some(Ok(size)) => {
                return Err(format!(
                    "{file_name} records {} bytes for the entry of {platform}, and blob {sha256} \
                     holds {size}",
                    entry.size
                ))
            }
            Some(Err(why)) => {
                return Err(format!(
                    "{file_name} names blob {sha256} for the entry of {platform}, and {why}"
                ))
            }
            None => {
                return Err(format!(
                    "{file_name} names blob {sha256} for the entry of {platform}, and the \
                     repository does not hold it"
                ))
            }
        }
    }
    Ok(package)
}

impl RepositoryBlobs {
    /// The path of the Blob `sha256`; only a hash names one, so nothing else can name a path.
    fn path(&self, sha256: &str) -> Result<PathBuf, String> {
        if !is_hash(sha256) {
            return Err(format!("{sha256:?} is not the SHA-256 of a blob"));
        }
        Ok(self.dir.join(sha256))
    }

    /// Every Blob the directory holds by name, with its size or why it is no Blob. Only the
    /// metadata is read: the Blobs are not hashed again.
    fn listed(&self) -> Result<BTreeMap<String, Listed>, String> {
        Ok(listing(&self.dir, BLOBS, &self.name)?
            .into_iter()
            .filter(|(name, _)| is_hash(name))
            .map(|(name, path)| {
                let listed = regular_size(&path, &format!("blob {name}"));
                (name, listed)
            })
            .collect())
    }
}

impl BlobStore for RepositoryBlobs {
    fn put(&self, _bytes: &mut dyn Read) -> Result<(String, u64), String> {
        Err(read_only(&self.name))
    }

    fn get(&self, sha256: &str) -> Result<Box<dyn Read + Send>, String> {
        let (file, _) = open_regular(&self.path(sha256)?, &format!("blob {sha256}"))
            .map_err(|e| format!("{e} in the Package Repository {}", self.name))?;
        Ok(Box::new(file))
    }

    fn exists(&self, sha256: &str) -> Result<bool, String> {
        let Ok(path) = self.path(sha256) else {
            return Ok(false);
        };
        match std::fs::metadata(&path) {
            Ok(metadata) => Ok(metadata.is_file()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(format!(
                "cannot ask the Package Repository {} for blob {sha256}: {e}",
                self.name
            )),
        }
    }

    fn delete(&self, _sha256: &str) -> Result<(), String> {
        Err(read_only(&self.name))
    }

    /// Every Blob that is a regular file, with its size.
    fn list(&self) -> Result<Vec<(String, u64)>, String> {
        Ok(self
            .listed()?
            .into_iter()
            .filter_map(|(name, listed)| listed.ok().map(|size| (name, size)))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{RevokedSigners, RootsVerifier};
    use crate::packages::test_signing::{signed, test_root};
    use crate::packages::{PackageId, PackageStore, Platform, SignatureState};
    use sha2::{Digest, Sha256};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    /// A repository in a directory of its own, and the party that writes it.
    struct Directory(tempfile::TempDir);

    impl Directory {
        fn new() -> Self {
            Directory(tempfile::tempdir().expect("tempdir"))
        }

        fn path(&self, key: &str) -> PathBuf {
            self.0.path().join(key)
        }

        /// Writes `bytes` at `key` under the root.
        fn put(&self, key: &str, bytes: &[u8]) {
            let path = self.path(key);
            std::fs::create_dir_all(path.parent().expect("a key has a directory"))
                .expect("create the directory");
            std::fs::write(&path, bytes).expect("write");
        }

        /// Makes a named pipe at `key` under the root, which nothing ever writes to.
        #[cfg(unix)]
        fn pipe(&self, key: &str) {
            let path = self.path(key);
            std::fs::create_dir_all(path.parent().expect("a key has a directory"))
                .expect("create the directory");
            let made = std::process::Command::new("mkfifo")
                .arg(&path)
                .status()
                .expect("mkfifo");
            assert!(made.success(), "mkfifo {}", path.display());
        }

        /// The repository as a Server opens it.
        fn open(&self) -> Repository {
            Repository::open(self.0.path()).expect("open the repository")
        }
    }

    fn linux() -> Platform {
        Platform::new("linux", "amd64").expect("platform")
    }

    fn windows() -> Platform {
        Platform::new("windows", "amd64").expect("platform")
    }

    fn id(agent_type: &str, version: &str) -> PackageId {
        PackageId::new(agent_type, version).expect("id")
    }

    /// One entry of a manifest, as a writer states it.
    struct Written<'a> {
        platform: Platform,
        artifact: &'a [u8],
        signature: Option<Vec<u8>>,
    }

    /// The entry for `artifact` on `platform`, signed by the test Package Signer.
    fn signed_entry<'a>(id: &PackageId, platform: Platform, artifact: &'a [u8]) -> Written<'a> {
        Written {
            platform,
            artifact,
            signature: Some(signed(id, artifact)),
        }
    }

    /// The manifest of `id` holding `entries`.
    fn manifest(id: &PackageId, entries: &[Written<'_>]) -> Vec<u8> {
        let entries: Vec<serde_json::Value> = entries
            .iter()
            .map(|entry| {
                let mut value = serde_json::json!({
                    "os": entry.platform.os,
                    "arch": entry.platform.arch,
                    "sha256": hex::encode(Sha256::digest(entry.artifact)),
                    "size": entry.artifact.len(),
                });
                if let Some(signature) = &entry.signature {
                    value["signature_hex"] = hex::encode(signature).into();
                }
                value
            })
            .collect();
        serde_json::to_vec_pretty(&serde_json::json!({
            "agent_type": id.agent_type,
            "version": id.version,
            "entries": entries,
        }))
        .expect("manifest")
    }

    /// Publishes a Package: its Blobs first, its manifest last.
    fn publish(writer: &Directory, id: &PackageId, entries: &[Written<'_>]) {
        for entry in entries {
            let sha256 = hex::encode(Sha256::digest(entry.artifact));
            writer.put(&format!("blobs/{sha256}"), entry.artifact);
        }
        writer.put(&format!("packages/{id}.json"), &manifest(id, entries));
    }

    /// The package store on `repository`, its signatures checked by `verifier`, as the binary
    /// opens it.
    fn store_on(repository: &Repository, verifier: RootsVerifier) -> PackageStore {
        let packages = repository.read().expect("read the repository");
        PackageStore::from_repository(repository.name(), packages, Box::new(repository.blobs()))
            .with_verifier(Box::new(verifier))
    }

    fn armed() -> RootsVerifier {
        RootsVerifier::new(test_root().0.roots())
    }

    /// A `tracing` writer into a shared buffer, so a test can read what was logged.
    struct LogBuffer(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for LogBuffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("logs").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Runs `work` and answers what it answered and what it logged.
    fn logged<T>(work: impl FnOnce() -> T) -> (T, String) {
        let logs = Arc::new(Mutex::new(Vec::<u8>::new()));
        let writer = {
            let logs = logs.clone();
            move || LogBuffer(logs.clone())
        };
        let subscriber = tracing_subscriber::fmt()
            .with_writer(writer)
            .with_ansi(false)
            .finish();
        let answer = tracing::subscriber::with_default(subscriber, work);
        let logs = String::from_utf8_lossy(&logs.lock().expect("logs")).into_owned();
        (answer, logs)
    }

    /// Runs `work` on a thread of its own and answers what it answered, failing the test when it
    /// has not answered within ten seconds: what a named pipe would hold never answers.
    fn within_seconds<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            // A test that gave up waiting no longer receives.
            let _ = sender.send(work());
        });
        receiver
            .recv_timeout(Duration::from_secs(10))
            .expect("the work does not wait on a named pipe")
    }

    fn read_all(mut bytes: Box<dyn Read + Send>) -> Vec<u8> {
        let mut read = Vec::new();
        bytes.read_to_end(&mut read).expect("read");
        read
    }

    fn loaded(packages: &[Package]) -> Vec<String> {
        packages.iter().map(|p| p.id.to_string()).collect()
    }

    /// The warnings of `logs` that name `manifest`.
    fn warnings<'a>(logs: &'a str, manifest: &str) -> Vec<&'a str> {
        logs.lines()
            .filter(|line| line.contains("WARN") && line.contains(manifest))
            .collect()
    }

    /// A signed Package for two platforms loads with both entries offered, and its Blobs read back
    /// through the store.
    #[test]
    fn a_signed_package_loads_and_its_blobs_read_back() {
        let writer = Directory::new();
        let package = id("otelcol", "1.2.0");
        publish(
            &writer,
            &package,
            &[
                signed_entry(&package, linux(), b"linux build"),
                signed_entry(&package, windows(), b"windows build"),
            ],
        );
        let store = store_on(&writer.open(), armed());

        let listed = store.list();
        assert_eq!(listed.len(), 1);
        let states: Vec<(String, SignatureState)> = listed[0]
            .entries
            .iter()
            .map(|entry| {
                (
                    format!("{}/{}", entry.os, entry.arch),
                    entry.signature_state,
                )
            })
            .collect();
        assert_eq!(
            states,
            vec![
                ("linux/amd64".to_string(), SignatureState::Valid),
                ("windows/amd64".to_string(), SignatureState::Valid),
            ]
        );
        assert!(!store.is_empty(), "the Server declares OffersPackages");
        let (sha256, size) = store.artifact(&package, &linux()).expect("an entry");
        assert_eq!(size, 11);
        assert_eq!(
            read_all(store.open_artifact(&sha256).expect("open")),
            b"linux build"
        );
    }

    /// Every kind of manifest that is not well formed is set aside with one warning naming it and
    /// why, and the rest loads.
    #[test]
    fn a_manifest_that_is_not_well_formed_is_set_aside_with_one_warning() {
        let writer = Directory::new();
        let good = id("otelcol", "1.0.0");
        publish(&writer, &good, &[signed_entry(&good, linux(), b"good")]);

        writer.put("packages/garbled@1.0.0.json", b"{ not json");
        let other = id("otelcol", "9.9.9");
        writer.put(
            "packages/misnamed@1.0.0.json",
            &manifest(&other, &[signed_entry(&other, linux(), b"good")]),
        );
        let unknown = id("unknown", "1.0.0");
        let mut extra: serde_json::Value = serde_json::from_slice(&manifest(
            &unknown,
            &[signed_entry(&unknown, linux(), b"good")],
        ))
        .expect("json");
        extra["origin"] = "elsewhere".into();
        writer.put(
            "packages/unknown@1.0.0.json",
            &serde_json::to_vec(&extra).expect("json"),
        );
        let large = id("large", "1.0.0");
        let mut text = manifest(&large, &[signed_entry(&large, linux(), b"good")]);
        text.resize(MAX_MANIFEST_BYTES + 1, b' ');
        writer.put("packages/large@1.0.0.json", &text);
        let short = id("short", "1.0.0");
        let text = String::from_utf8(manifest(&short, &[signed_entry(&short, linux(), b"good")]))
            .expect("utf-8")
            .replace("\"size\": 4", "\"size\": 5");
        writer.put("packages/short@1.0.0.json", text.as_bytes());
        let absent = id("absent", "1.0.0");
        writer.put(
            "packages/absent@1.0.0.json",
            &manifest(&absent, &[signed_entry(&absent, linux(), b"never written")]),
        );
        let directory = writer.path("packages/directory@1.0.0.json");
        std::fs::create_dir_all(&directory).expect("a directory where a manifest belongs");

        let (packages, logs) = logged(|| writer.open().read().expect("read"));
        assert_eq!(
            loaded(&packages),
            vec!["otelcol@1.0.0"],
            "only the good one"
        );
        for (manifest, why) in [
            ("garbled@1.0.0.json", "cannot parse"),
            ("misnamed@1.0.0.json", "does not match the identity"),
            ("unknown@1.0.0.json", "unknown field `origin`"),
            ("large@1.0.0.json", "is larger than 262144 bytes"),
            ("short@1.0.0.json", "records 5 bytes"),
            ("absent@1.0.0.json", "does not hold it"),
            ("directory@1.0.0.json", "is not a regular file"),
        ] {
            let named = warnings(&logs, manifest);
            assert_eq!(named.len(), 1, "one warning names {manifest}: {logs}");
            assert!(named[0].contains(why), "{manifest}: {}", named[0]);
        }
    }

    /// A signature of a revoked or an unknown Package Signer withholds its entry, as an uploaded
    /// one's does: the entry is `missing` and offered to nobody.
    #[test]
    fn a_signature_that_does_not_verify_withholds_its_entry() {
        let writer = Directory::new();
        let package = id("otelcol", "1.0.0");
        let stranger = classis_core::package::testing::TestRoot::new().signer();
        let hash = Sha256::digest(b"windows build");
        publish(
            &writer,
            &package,
            &[
                signed_entry(&package, linux(), b"linux build"),
                Written {
                    platform: windows(),
                    artifact: b"windows build",
                    signature: Some(stranger.sign_artifact("otelcol", "1.0.0", &hash)),
                },
            ],
        );
        let states = |store: &PackageStore| -> Vec<SignatureState> {
            store.list()[0]
                .entries
                .iter()
                .map(|entry| entry.signature_state)
                .collect()
        };
        let offered = |store: &PackageStore, platform: &Platform| {
            store.offerable(&package, platform).is_some()
        };
        let store = store_on(&writer.open(), armed());
        assert_eq!(
            states(&store),
            vec![SignatureState::Valid, SignatureState::Missing],
            "an unknown Package Signer"
        );
        assert!(offered(&store, &linux()));
        assert!(!offered(&store, &windows()), "offered to nobody");

        let revoked = RevokedSigners::parse(&[hex::encode(Sha256::digest(&test_root().1.der))])
            .expect("revoked");
        let store = store_on(&writer.open(), armed().with_revoked(revoked));
        assert_eq!(
            states(&store),
            vec![SignatureState::Missing, SignatureState::Missing],
            "a revoked Package Signer"
        );
        assert!(!offered(&store, &linux()), "offered to nobody");
    }

    /// Files outside `packages/` and `blobs/`, and anything there that is neither a manifest nor
    /// a Blob, are no part of the repository.
    #[test]
    fn other_files_are_ignored() {
        let writer = Directory::new();
        let package = id("otelcol", "1.0.0");
        publish(
            &writer,
            &package,
            &[signed_entry(&package, linux(), b"build")],
        );
        writer.put("README", b"written by hand");
        writer.put("agents/whatever.json", b"{}");
        writer.put("packages/otelcol@2.0.0.json.tmp", b"half written");
        writer.put("packages/notes.txt", b"not a manifest");
        writer.put("packages/nested/otelcol@3.0.0.json", b"{}");
        writer.put("blobs/not-a-hash", b"x");

        let (packages, logs) = logged(|| writer.open().read().expect("read"));
        assert_eq!(loaded(&packages), vec!["otelcol@1.0.0"]);
        assert!(!logs.contains("WARN"), "{logs}");
    }

    /// A root that holds neither `packages/` nor `blobs/` is an empty repository.
    #[test]
    fn an_empty_directory_is_an_empty_repository() {
        let writer = Directory::new();
        let store = store_on(&writer.open(), armed());
        assert!(store.is_empty());
    }

    /// The Server writes nothing and deletes nothing: the store refuses every write naming the
    /// repository, the Blobs refuse a put and a delete, and the repository is as the writer left
    /// it.
    #[test]
    fn nothing_is_written() {
        let writer = Directory::new();
        let package = id("otelcol", "1.0.0");
        publish(
            &writer,
            &package,
            &[signed_entry(&package, linux(), b"build")],
        );
        let repository = writer.open();
        let store = store_on(&repository, armed());
        let blobs = repository.blobs();
        let refused = |result: Result<(), String>| {
            let refusal = result.expect_err("refused");
            assert!(
                refusal.starts_with(crate::packages::READ_ONLY)
                    && refusal.contains(&writer.0.path().display().to_string()),
                "{refusal}"
            );
        };
        refused(store.create(&id("otelcol", "2.0.0")));
        refused(store.writable(&package));
        refused(store.put_entry(&package, &windows(), b"new".to_vec()));
        refused(
            store
                .put_signature(&package, &linux(), signed(&package, b"build"))
                .map(|_| ()),
        );
        refused(store.remove_signature(&package, &linux()).map(|_| ()));
        refused(store.delete_entry(&package, &linux()).map(|_| ()));
        refused(store.delete_set(&package).map(|_| ()));
        refused(blobs.put(&mut &b"bytes"[..]).map(|_| ()));
        let sha256 = hex::encode(Sha256::digest(b"build"));
        refused(blobs.delete(&sha256));
        assert!(blobs.exists(&sha256).expect("exists"));
        assert!(!blobs.exists(&"0".repeat(64)).expect("exists"));
        assert!(blobs.get("../x").is_err(), "only a hash names a blob");
        assert_eq!(blobs.list().expect("list"), vec![(sha256, 5)]);
        assert_eq!(store.list().len(), 1);
        assert_eq!(
            store.list()[0].entries[0].signature_state,
            SignatureState::Valid
        );
    }

    #[test]
    fn a_directory_that_does_not_exist_fails_the_open_naming_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("missing");
        let refused = Repository::open(&missing).expect_err("refused");
        assert!(
            refused.contains("[packages.repository] path")
                && refused.contains(&missing.display().to_string()),
            "{refused}"
        );
        let file = dir.path().join("file");
        std::fs::write(&file, b"x").expect("write");
        let refused = Repository::open(&file).expect_err("refused");
        assert!(refused.contains("not a directory"), "{refused}");
    }

    /// A read-only mount reads as any other directory: the Server needs read access alone.
    #[cfg(unix)]
    #[test]
    fn a_read_only_directory_is_read_without_error() {
        use std::os::unix::fs::PermissionsExt;
        let writer = Directory::new();
        let package = id("otelcol", "1.0.0");
        publish(
            &writer,
            &package,
            &[signed_entry(&package, linux(), b"build")],
        );
        let mode = |key: &str, mode: u32| {
            std::fs::set_permissions(writer.path(key), std::fs::Permissions::from_mode(mode))
                .expect("chmod");
        };
        let sha256 = hex::encode(Sha256::digest(b"build"));
        mode(&format!("blobs/{sha256}"), 0o444);
        mode("packages/otelcol@1.0.0.json", 0o444);
        for dir in ["blobs", "packages", ""] {
            mode(dir, 0o555);
        }
        let store = store_on(&writer.open(), armed());
        let (sha256, _) = store.artifact(&package, &linux()).expect("an entry");
        assert_eq!(
            read_all(store.open_artifact(&sha256).expect("open")),
            b"build"
        );
        for dir in ["", "packages", "blobs"] {
            mode(dir, 0o755);
        }
    }

    /// A named pipe where a manifest belongs is set aside, and the read goes on without waiting
    /// for it.
    #[cfg(unix)]
    #[test]
    fn a_named_pipe_for_a_manifest_holds_nothing() {
        let writer = Directory::new();
        let package = id("otelcol", "1.0.0");
        publish(
            &writer,
            &package,
            &[signed_entry(&package, linux(), b"build")],
        );
        writer.pipe("packages/pipe@1.0.0.json");
        let repository = writer.open();

        let (read, logs) = within_seconds(move || logged(|| repository.read()));
        assert_eq!(loaded(&read.expect("read")), vec!["otelcol@1.0.0"]);
        let named = warnings(&logs, "pipe@1.0.0.json");
        assert_eq!(named.len(), 1, "{logs}");
        assert!(named[0].contains("is not a regular file"), "{}", named[0]);
    }

    /// A named pipe where a Blob belongs holds neither the read nor a download: at the read the
    /// manifest naming it is set aside, and a Blob that turns into one afterwards fails its
    /// download at once.
    #[cfg(unix)]
    #[test]
    fn a_named_pipe_for_a_blob_holds_nothing() {
        let writer = Directory::new();
        let piped = id("piped", "1.0.0");
        let written = signed_entry(&piped, linux(), b"never read");
        writer.put(
            &format!("packages/{piped}.json"),
            &manifest(&piped, &[written]),
        );
        let sha256 = hex::encode(Sha256::digest(b"never read"));
        writer.pipe(&format!("blobs/{sha256}"));
        let package = id("otelcol", "1.0.0");
        publish(
            &writer,
            &package,
            &[signed_entry(&package, linux(), b"build")],
        );
        let repository = writer.open();

        let (read, logs) = within_seconds(move || logged(|| repository.read()));
        assert_eq!(loaded(&read.expect("read")), vec!["otelcol@1.0.0"]);
        let named = warnings(&logs, "piped@1.0.0.json");
        assert_eq!(named.len(), 1, "{logs}");
        assert!(
            named[0].contains(&format!("blob {sha256} is not a regular file")),
            "{}",
            named[0]
        );

        let store = store_on(&writer.open(), armed());
        let (hash, _) = store.artifact(&package, &linux()).expect("an entry");
        let blob = writer.path(&format!("blobs/{}", hex::encode(&hash)));
        std::fs::remove_file(&blob).expect("remove the blob");
        writer.pipe(&format!("blobs/{}", hex::encode(&hash)));
        let opened = within_seconds(move || store.open_artifact(&hash).map(|_| ()));
        let refusal = opened.expect_err("a named pipe is no Blob");
        assert!(refusal.contains("is not a regular file"), "{refusal}");
    }

    /// The data directory of a Server that keeps its Packages on the filesystem is a repository
    /// already: a second Server reads the same Packages, with the same signature states.
    #[test]
    fn the_data_directory_of_a_server_is_a_repository() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uploaded = crate::packages::test_signing::open_store(dir.path()).expect("store");
        let package = id("otelcol", "1.0.0");
        uploaded.create(&package).expect("create");
        uploaded
            .put_entry(&package, &linux(), b"linux build".to_vec())
            .expect("upload");
        uploaded
            .put_entry(&package, &windows(), b"windows build".to_vec())
            .expect("upload");
        uploaded
            .put_signature(&package, &linux(), signed(&package, b"linux build"))
            .expect("sign");
        uploaded.create(&id("empty", "1.0.0")).expect("create");
        // An Agent type may begin with a dot, and the backend writes `.hidden@1.0.0.json`.
        let dotted = id(".hidden", "1.0.0");
        uploaded.create(&dotted).expect("create");
        uploaded
            .put_entry(&dotted, &linux(), b"dotted build".to_vec())
            .expect("upload");
        uploaded
            .put_signature(&dotted, &linux(), signed(&dotted, b"dotted build"))
            .expect("sign");

        let read = store_on(&Repository::open(dir.path()).expect("open"), armed());
        // Each Package, and each of its entries as its platform, its hash and its state.
        type View = Vec<(String, Vec<(String, String, SignatureState)>)>;
        let view = |store: &PackageStore| -> View {
            store
                .list()
                .into_iter()
                .map(|summary| {
                    (
                        summary.id.to_string(),
                        summary
                            .entries
                            .into_iter()
                            .map(|e| (e.os, e.content_hash, e.signature_state))
                            .collect(),
                    )
                })
                .collect()
        };
        assert_eq!(view(&read), view(&uploaded));
        assert!(
            view(&read).iter().any(|(id, _)| id == ".hidden@1.0.0"),
            "the dot-prefixed Package is read"
        );
    }
}
