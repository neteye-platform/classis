//! The Space records on the filesystem: the default adapter behind
//! [`SpaceStore`](crate::space_store::SpaceStore).

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::space_store::{check_key, SpaceRecord, SpaceStore};

/// One JSON file per Space under `<data_dir>/spaces/`, owner-only, replaced in one step and synced
/// before the act that changed it is answered. The file is named by the
/// *lowercase* name, so two names that differ only in case would be one file even on a filesystem
/// that ignores case, and creating the second finds the first; the name as it was created, case
/// and all, is inside the file. Nothing is kept in memory: every call reads the file.
pub struct FsSpaceStore {
    /// The data directory, where the Space Deployments are written too.
    root: PathBuf,
    dir: PathBuf,
    /// One writer at a time, so two creations of one name, or a creation and a rotation, cannot
    /// interleave their check and their write.
    writing: Mutex<()>,
}

/// The on-disk document — this adapter's format, not the port's.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    name: String,
    key: String,
}

#[derive(Serialize)]
struct DocumentRef<'a> {
    name: &'a str,
    key: &'a str,
}

impl FsSpaceStore {
    /// Opens the store in the data directory `root`, creating `spaces/` owner-only, and reads
    /// every Space once so that a file that does not parse, or does not match its name, fails
    /// startup naming it.
    ///
    /// # Errors
    /// Returns an error naming the path when the directory cannot be created or a file in it is
    /// not a Space.
    pub fn open(root: &Path) -> Result<Self, String> {
        let dir = root.join(super::SPACES);
        super::create_private_dir(&dir)?;
        let store = FsSpaceStore {
            root: root.to_path_buf(),
            dir,
            writing: Mutex::new(()),
        };
        store.load()?;
        Ok(store)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{}.json", name.to_ascii_lowercase()))
    }

    /// Reads the document at `path`, or `None` where there is none. Whether it is the record of
    /// the Space the file is named for is checked here.
    fn read(path: &Path) -> Result<Option<SpaceRecord>, String> {
        let bytes = match std::fs::read(path) {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
        };
        let document: Document = serde_json::from_slice(&bytes)
            .map_err(|e| format!("cannot parse {}: {e}", path.display()))?;
        let record = SpaceRecord {
            name: document.name,
            key: Zeroizing::new(document.key),
        };
        record
            .check()
            .map_err(|e| format!("cannot restore {}: {e}", path.display()))?;
        let named = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .is_some_and(|stem| stem == record.name.to_ascii_lowercase());
        if !named {
            return Err(super::misnamed(path, "Space"));
        }
        Ok(Some(record))
    }

    fn write(&self, name: &str, key: &str) -> Result<(), String> {
        let json = Zeroizing::new(
            serde_json::to_vec_pretty(&DocumentRef { name, key }).expect("a space serializes"),
        );
        super::replace_owner_only(&self.path(name), &json)
    }
}

impl SpaceStore for FsSpaceStore {
    fn load(&self) -> Result<Vec<SpaceRecord>, String> {
        let mut spaces = Vec::new();
        for (_, path) in super::json_files(&self.dir)? {
            if let Some(space) = Self::read(&path)? {
                spaces.push(space);
            }
        }
        spaces.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(spaces)
    }

    fn create(&self, space: &SpaceRecord) -> Result<bool, String> {
        space.check()?;
        let _writing = self.writing.lock().expect("spaces lock");
        if self.path(&space.name).exists() {
            return Ok(false);
        }
        self.write(&space.name, &space.key)?;
        Ok(true)
    }

    /// The Space first, then its Deployment: two files, so not one step. The filesystem store
    /// serves tests and development alone.
    fn create_with_deployment(
        &self,
        space: &SpaceRecord,
        deployment: &crate::deployments::Deployment,
    ) -> Result<bool, String> {
        use crate::deployments::DeploymentBackend as _;
        let deployments = super::FsDeploymentBackend::open(&self.root)?;
        if !self.create(space)? {
            return Ok(false);
        }
        deployments.put(deployment)?;
        Ok(true)
    }

    fn get(&self, name: &str) -> Result<Option<SpaceRecord>, String> {
        if !classis_core::enrolment_key::is_valid_space_name(name) {
            return Ok(None);
        }
        Ok(Self::read(&self.path(name))?.filter(|space| space.name == name))
    }

    fn replace_key(&self, name: &str, key: &str) -> Result<bool, String> {
        check_key(name, key)?;
        let _writing = self.writing.lock().expect("spaces lock");
        if Self::read(&self.path(name))?.is_none_or(|space| space.name != name) {
            return Ok(false);
        }
        self.write(name, key)?;
        Ok(true)
    }

    /// Its Deployment first, then the Space: two files, so not one step, as for a creation.
    fn delete(&self, name: &str, deployment: Option<&str>) -> Result<bool, String> {
        use crate::deployments::DeploymentBackend as _;
        if !classis_core::enrolment_key::is_valid_space_name(name) {
            return Ok(false);
        }
        let deployments = super::FsDeploymentBackend::open(&self.root)?;
        let _writing = self.writing.lock().expect("spaces lock");
        if Self::read(&self.path(name))?.is_none_or(|space| space.name != name) {
            return Ok(false);
        }
        // The Deployment first: should the Space's own file then fail to go, the Space stands, and
        // deleting it again finds it and completes.
        if let Some(deployment) = deployment {
            deployments.remove(deployment)?;
        }
        super::remove_file(&self.path(name))?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deployments::{Deployment, DeploymentBackend as _};
    use crate::space_store::tests::space;

    /// A Space Deployment that cannot be removed leaves the Space standing, so the deletion can be
    /// asked again once the cause is gone, and then completes.
    #[test]
    fn a_failed_deletion_leaves_the_space_to_delete_again() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = FsSpaceStore::open(dir.path()).expect("open");
        let deployment = Deployment {
            name: crate::deployments::space_deployment_name("lab"),
            selector: std::collections::BTreeMap::from([(
                "fleet.space".to_string(),
                "lab".to_string(),
            )]),
            packages: std::collections::BTreeMap::new(),
            configurations: std::collections::BTreeSet::new(),
            managed: true,
        };
        assert!(store
            .create_with_deployment(&space("lab", 'a'), &deployment)
            .expect("create"));
        // A directory where the Deployment's file is: removing it as a file fails.
        let file = dir
            .path()
            .join(super::super::DEPLOYMENTS)
            .join(format!("{}.json", deployment.name));
        std::fs::remove_file(&file).expect("remove the file");
        std::fs::create_dir_all(file.join("in-the-way")).expect("a directory in its place");

        let failed = store.delete("lab", Some(&deployment.name));

        assert!(failed.is_err(), "{failed:?}");
        assert!(
            store.get("lab").expect("read").is_some(),
            "the Space stands"
        );
        std::fs::remove_dir_all(&file).expect("the cause is gone");
        assert!(store.delete("lab", Some(&deployment.name)).expect("delete"));
        assert!(store.get("lab").expect("read").is_none());
        let backend = super::super::FsDeploymentBackend::open(dir.path()).expect("open");
        assert!(
            backend.load().expect("load").is_empty(),
            "no Deployment is left"
        );
    }
}
