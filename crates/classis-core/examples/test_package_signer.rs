//! Signs release archives with a throwaway test Package Root, for `scripts/test-linux-os.sh`.
//!
//! A debug Server trusts one more Package Root from `CLASSIS_DEBUG_PACKAGE_ROOT`, so it serves a
//! release Client archive this signer signed from `/v1/install/linux/<arch>`. The Root is made
//! for one run and written beside the archives; nothing a release build compiles trusts it.
//!
//! Usage: `test_package_signer <dir>`. Every `<agent_type>_<version>_<os>_<arch>.tar.gz` in
//! `<dir>` gets a `.sig` beside it, the hex `PackageSignature` that
//! `classisctl package repository` reads, and `<dir>/package-root.der` holds the Root.

use std::path::Path;
use std::process::ExitCode;

use classis_core::package::testing::TestRoot;
use sha2::{Digest, Sha256};

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let (Some(dir), None) = (args.next(), args.next()) else {
        eprintln!("usage: test_package_signer <dir>");
        return ExitCode::from(2);
    };
    match sign_all(Path::new(&dir)) {
        Ok(0) => {
            eprintln!(
                "test_package_signer: no .tar.gz in {}",
                dir.to_string_lossy()
            );
            ExitCode::FAILURE
        }
        Ok(_) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("test_package_signer: {e}");
            ExitCode::FAILURE
        }
    }
}

fn sign_all(dir: &Path) -> Result<usize, String> {
    let root = TestRoot::new();
    let signer = root.signer();
    let mut signed = 0;
    let entries = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in entries {
        let path = entry.map_err(|e| e.to_string())?.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(stem) = name.strip_suffix(".tar.gz") else {
            continue;
        };
        let [agent_type, version, _os, _arch] = stem.split('_').collect::<Vec<_>>()[..] else {
            return Err(format!(
                "{name} is not <agent_type>_<version>_<os>_<arch>.tar.gz"
            ));
        };
        let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let signature = signer.sign_artifact(agent_type, version, &Sha256::digest(&bytes));
        let sig_path = dir.join(format!("{name}.sig"));
        std::fs::write(&sig_path, hex::encode(signature))
            .map_err(|e| format!("{}: {e}", sig_path.display()))?;
        signed += 1;
    }
    let root_path = dir.join("package-root.der");
    std::fs::write(&root_path, &root.der).map_err(|e| format!("{}: {e}", root_path.display()))?;
    Ok(signed)
}
