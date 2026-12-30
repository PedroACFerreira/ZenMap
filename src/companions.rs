//! Optional integration bridges with sibling Zen tools (`zgit`, `zf`, `zrg`) and stock tools
//! (`ctags`, `readtags`, `git`). `zmap` works 100% standalone with zero companions installed.

use std::{
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use crate::wrapper::{ShimKind, find_in_search_paths, find_real_tool};

#[derive(Clone, Debug)]
pub(crate) struct CompanionStatus {
    pub name: &'static str,
    pub path: Option<PathBuf>,
    pub version_line: String,
}

fn which_executable(bin_name: &str) -> Option<PathBuf> {
    find_in_search_paths(&[bin_name], true, crate::sys::is_executable_file)
}

fn probe_version(path: &Path) -> String {
    Command::new(path)
        .arg("--version")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.lines().next().map(|l| l.trim().to_string()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "installed".to_string())
}

pub(crate) fn detect_companions() -> Vec<CompanionStatus> {
    type Spec = (&'static str, Option<ShimKind>);
    const SPECS: [Spec; 7] = [
        ("zgit", None),
        ("zf", None),
        ("zrg", None),
        ("ast-grep (real)", Some(ShimKind::AstGrep)),
        ("ctags (real)", Some(ShimKind::Ctags)),
        ("readtags (real)", Some(ShimKind::Readtags)),
        ("git", None),
    ];
    std::thread::scope(|s| {
        let handles: Vec<_> = SPECS
            .into_iter()
            .map(|(name, shim)| {
                s.spawn(move || {
                    let path = shim.map_or_else(|| which_executable(name), find_real_tool);
                    let version_line = path.as_deref().map(probe_version).unwrap_or_default();
                    CompanionStatus { name, path, version_line }
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join().unwrap_or(CompanionStatus {
                    name: "unknown",
                    path: None,
                    version_line: String::new(),
                })
            })
            .collect()
    })
}
