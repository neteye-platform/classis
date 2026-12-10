//! No source of the product is conditional on macOS. Every Rust file under
//! `crates/` is read as text, so a branch is found whatever the host compiles, and whatever the
//! `cfg` it sits in.

use std::fs;
use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The 1-based line of every match of the condition in `text`, wherever whitespace, line breaks
/// included, falls inside it.
fn lines_naming_target_os_macos(text: &str) -> Vec<usize> {
    // Joined here, so this file does not name it.
    let needle: Vec<char> = ["target_os", "=", "\"macos\""].concat().chars().collect();
    let (mut compact, mut line_of) = (Vec::new(), Vec::new());
    let mut line = 1;
    for c in text.chars() {
        if c.is_whitespace() {
            if c == '\n' {
                line += 1;
            }
        } else {
            compact.push(c);
            line_of.push(line);
        }
    }
    let mut found: Vec<usize> = compact
        .windows(needle.len())
        .enumerate()
        .filter(|(_, w)| *w == needle.as_slice())
        .map(|(i, _)| line_of[i])
        .collect();
    found.dedup();
    found
}

#[test]
fn the_guard_finds_the_condition_across_line_breaks() {
    let split = ["cfg(target_os\n    =\n    \"macos\")"].concat();
    assert_eq!(lines_naming_target_os_macos(&format!("\n{split}")), [2]);
    let tight = ["cfg(target_os", "=", "\"macos\")"].concat();
    assert_eq!(lines_naming_target_os_macos(&tight), [1]);
    assert!(lines_naming_target_os_macos("cfg(target_os = \"linux\")").is_empty());
}

#[test]
fn no_rust_source_names_target_os_macos() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    rust_files(&crates, &mut files);
    files.sort();
    assert!(!files.is_empty(), "no Rust file under {}", crates.display());
    let mut found = Vec::new();
    for file in files {
        let text = fs::read_to_string(&file).unwrap();
        for n in lines_naming_target_os_macos(&text) {
            found.push(format!(
                "{}:{n}",
                file.strip_prefix(&crates).unwrap().display()
            ));
        }
    }
    assert!(
        found.is_empty(),
        "a source conditional on macOS: {found:#?}"
    );
}
