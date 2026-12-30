//! Optional integration bridges with sibling Zen tools (`zgit`, `zf`, `zrg`) and stock tools
//! (`ctags`, `readtags`, `git`). `zmap` works 100% standalone with zero companions installed.

use std::{
    env,
    path::{Path, PathBuf},
    process::Command,
};

use crate::wrapper::{ShimKind, find_real_tool};

#[derive(Clone, Debug)]
pub struct CompanionStatus {
    pub name: &'static str,
    pub path: Option<PathBuf>,
    pub version_line: String,
}

pub fn which_executable(bin_name: &str) -> Option<PathBuf> {
    if let Some(path_os) = env::var_os("PATH") {
        for dir in env::split_paths(&path_os) {
            #[cfg(windows)]
            let cand = dir.join(format!("{bin_name}.exe"));
            #[cfg(not(windows))]
            let cand = dir.join(bin_name);
            if crate::sys::is_executable_file(&cand) {
                return Some(cand);
            }
        }
    }
    if let Some(home) = crate::sys::user_home_dir() {
        #[cfg(windows)]
        let cand = home.join(".local\\bin").join(format!("{bin_name}.exe"));
        #[cfg(not(windows))]
        let cand = home.join(".local/bin").join(bin_name);
        if crate::sys::is_executable_file(&cand) {
            return Some(cand);
        }
    }
    #[cfg(unix)]
    for dir in ["/usr/local/bin", "/usr/bin"] {
        let cand = Path::new(dir).join(bin_name);
        if crate::sys::is_executable_file(&cand) {
            return Some(cand);
        }
    }
    None
}

fn probe_version(path: &Path) -> String {
    Command::new(path)
        .arg("--version")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.lines().next().map(|l| l.trim().to_string()))
        .unwrap_or_else(|| "installed".to_string())
}

pub fn detect_companions() -> Vec<CompanionStatus> {
    let mut out = Vec::with_capacity(6);
    for &zen_bin in &["zgit", "zf", "zrg"] {
        let p = which_executable(zen_bin);
        let ver = p.as_deref().map(probe_version).unwrap_or_default();
        out.push(CompanionStatus { name: zen_bin, path: p, version_line: ver });
    }
    for (label, kind) in
        [("ctags (real)", ShimKind::Ctags), ("readtags (real)", ShimKind::Readtags)]
    {
        let p = find_real_tool(kind);
        let ver = p.as_deref().map(probe_version).unwrap_or_default();
        out.push(CompanionStatus { name: label, path: p, version_line: ver });
    }
    let git_p = which_executable("git");
    let git_ver = git_p.as_deref().map(probe_version).unwrap_or_default();
    out.push(CompanionStatus { name: "git", path: git_p, version_line: git_ver });
    out
}
