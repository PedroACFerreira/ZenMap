//! Cross-file module import resolution (TS/ESM `.js`->`.ts`, Rust `crate::`/`super::`/`mod`,
//! Python dotted/relative, Go package dirs, C/C++ headers, Java packages) and damped PageRank.

use std::collections::HashMap;

use crate::{
    auth::fnv1a_64,
    git::DiscoveredFile,
    index::format::DiskDepEdge,
    model::{Lang, ParsedUnit},
};

fn normalize_rel_join(base_dir: &str, spec: &str) -> String {
    let mut parts: Vec<&str> = if base_dir.is_empty() {
        Vec::new()
    } else {
        base_dir.split('/').filter(|s| !s.is_empty()).collect()
    };
    for seg in spec.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

fn strip_known_ext(path: &str) -> &str {
    for ext in [
        ".d.mts", ".d.cts", ".d.ts", ".tsx", ".mts", ".cts", ".ts", ".jsx", ".mjs", ".cjs", ".js",
        ".pyi", ".py", ".rs", ".go", ".sol", ".java",
    ] {
        if let Some(stem) = path.strip_suffix(ext) {
            return stem;
        }
    }
    path
}

#[inline]
fn is_lang_dir_index_file(lang: Lang, base_stem: &str) -> bool {
    match lang {
        Lang::Rust => base_stem == "mod",
        Lang::Python => base_stem == "__init__",
        Lang::TypeScript | Lang::Tsx | Lang::JavaScript => base_stem == "index",
        _ => false,
    }
}

pub struct ModuleResolver {
    exact: HashMap<u64, u32>,
    stem_or_index: HashMap<u64, u32>,
    by_basename: HashMap<u64, u32>,
    by_dir_first: HashMap<u64, u32>,
    rust_crate_roots: Vec<String>, // e.g. `src/`, `crates/foo/src/`
}

impl ModuleResolver {
    pub fn new(files: &[DiscoveredFile]) -> Self {
        let n = files.len();
        let mut exact = HashMap::with_capacity(n);
        let mut stem_or_index = HashMap::with_capacity(n + n / 4 + 8);
        let mut by_basename = HashMap::with_capacity(n / 2 + 8);
        let mut by_dir_first = HashMap::with_capacity(n / 4 + 8);
        let mut rust_crate_roots = Vec::new();

        for (idx, f) in files.iter().enumerate() {
            let fid = idx as u32;
            let p = f.rel_slash.as_str();
            exact.insert(fnv1a_64(p.as_bytes()), fid);

            let stem = strip_known_ext(p);
            stem_or_index.entry(fnv1a_64(stem.as_bytes())).or_insert(fid);

            if let Some((dir, base)) = p.rsplit_once('/') {
                by_basename.entry(fnv1a_64(base.as_bytes())).or_insert(fid);
                by_dir_first.entry(fnv1a_64(dir.as_bytes())).or_insert(fid);
                let bstem = strip_known_ext(base);
                if is_lang_dir_index_file(f.lang, bstem) {
                    stem_or_index.entry(fnv1a_64(dir.as_bytes())).or_insert(fid);
                }
                if matches!(base, "lib.rs" | "main.rs") {
                    rust_crate_roots.push(format!("{dir}/"));
                }
            } else {
                by_basename.entry(fnv1a_64(p.as_bytes())).or_insert(fid);
                if matches!(p, "lib.rs" | "main.rs") {
                    rust_crate_roots.push(String::new());
                }
            }
        }
        if rust_crate_roots.is_empty() {
            rust_crate_roots.push("src/".to_string());
        }
        Self { exact, stem_or_index, by_basename, by_dir_first, rust_crate_roots }
    }

    pub fn resolve(&self, from_path: &str, lang: Lang, spec: &str) -> Option<u32> {
        if spec.is_empty() {
            return None;
        }
        let parent_dir = from_path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");

        match lang {
            Lang::TypeScript | Lang::Tsx | Lang::JavaScript | Lang::Solidity => {
                let candidate = if spec.starts_with('.') {
                    normalize_rel_join(parent_dir, spec)
                } else if let Some(rest) =
                    spec.strip_prefix("@/").or_else(|| spec.strip_prefix("~/"))
                {
                    let norm_rest = normalize_rel_join("", rest);
                    let src_cand = if norm_rest.is_empty() {
                        "src".to_string()
                    } else {
                        format!("src/{norm_rest}")
                    };
                    if let Some(&id) = self.exact.get(&fnv1a_64(src_cand.as_bytes())) {
                        return Some(id);
                    }
                    src_cand
                } else {
                    normalize_rel_join("", spec)
                };
                if !candidate.is_empty()
                    && let Some(&id) = self.exact.get(&fnv1a_64(candidate.as_bytes()))
                {
                    return Some(id);
                }
                // ESM TypeScript imports `./foo.js` / `./foo.mjs` -> resolve `./foo` with language-aware priority
                let stem = strip_known_ext(candidate.trim_end_matches('/'));
                let exts: &[&str] = match lang {
                    Lang::Tsx => &[
                        ".tsx",
                        ".ts",
                        ".mts",
                        ".cts",
                        "/index.tsx",
                        "/index.ts",
                        "/index.mts",
                        ".jsx",
                        ".js",
                        ".mjs",
                        ".cjs",
                        "/index.js",
                        ".d.ts",
                    ],
                    Lang::TypeScript => &[
                        ".ts",
                        ".mts",
                        ".cts",
                        ".tsx",
                        "/index.ts",
                        "/index.mts",
                        "/index.tsx",
                        ".js",
                        ".mjs",
                        ".cjs",
                        ".jsx",
                        "/index.js",
                        ".d.ts",
                        ".d.mts",
                        ".d.cts",
                    ],
                    Lang::Solidity => &[".sol"],
                    _ => &[
                        ".js",
                        ".jsx",
                        ".mjs",
                        ".cjs",
                        "/index.js",
                        "/index.mjs",
                        ".ts",
                        ".mts",
                        ".cts",
                        ".tsx",
                        "/index.ts",
                    ],
                };
                for ext in exts {
                    let full = if stem.is_empty() {
                        ext.strip_prefix('/').unwrap_or(ext).to_string()
                    } else {
                        format!("{stem}{ext}")
                    };
                    if let Some(&id) = self.exact.get(&fnv1a_64(full.as_bytes())) {
                        return Some(id);
                    }
                }
                if !stem.is_empty() {
                    self.stem_or_index.get(&fnv1a_64(stem.as_bytes())).copied()
                } else {
                    None
                }
            }
            Lang::Rust => {
                // `mod child;` (no `::`) relative to current module directory
                if !spec.contains("::")
                    && !matches!(spec, "crate" | "super" | "self" | "std" | "core" | "alloc")
                {
                    let mod_base = if from_path.ends_with("/mod.rs")
                        || from_path.ends_with("/lib.rs")
                        || from_path.ends_with("/main.rs")
                        || !from_path.contains('/')
                    {
                        parent_dir.to_string()
                    } else {
                        strip_known_ext(from_path).to_string()
                    };
                    let joined = normalize_rel_join(&mod_base, spec);
                    return self.stem_or_index.get(&fnv1a_64(joined.as_bytes())).copied();
                }

                // `crate::a::b` or `super::a` or `self::a`
                let mut segs: Vec<&str> = spec.split("::").filter(|s| !s.is_empty()).collect();
                if segs.is_empty() {
                    return None;
                }
                let root_dir = if segs[0] == "crate" {
                    segs.remove(0);
                    self.rust_crate_roots
                        .iter()
                        .filter(|r| from_path.starts_with(r.as_str()))
                        .max_by_key(|r| r.len())
                        .cloned()
                        .unwrap_or_else(|| "src/".to_string())
                } else if segs[0] == "super" {
                    let mut base =
                        if from_path.ends_with("/mod.rs") { parent_dir } else { from_path };
                    while segs.first() == Some(&"super") {
                        segs.remove(0);
                        base = base.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
                    }
                    if base.is_empty() { String::new() } else { format!("{base}/") }
                } else if segs[0] == "self" {
                    segs.remove(0);
                    let mod_base = if from_path.ends_with("/mod.rs")
                        || from_path.ends_with("/lib.rs")
                        || from_path.ends_with("/main.rs")
                        || !from_path.contains('/')
                    {
                        parent_dir
                    } else {
                        strip_known_ext(from_path)
                    };
                    if mod_base.is_empty() { String::new() } else { format!("{mod_base}/") }
                } else {
                    return None;
                };

                if segs.is_empty() {
                    let mod_dir = root_dir.trim_end_matches('/');
                    if mod_dir.is_empty() {
                        return self
                            .exact
                            .get(&fnv1a_64(b"lib.rs"))
                            .or_else(|| self.exact.get(&fnv1a_64(b"main.rs")))
                            .copied();
                    }
                    return self.stem_or_index.get(&fnv1a_64(mod_dir.as_bytes())).copied();
                }

                // Try longest module prefix (`crate::scan::lex::Tok` -> `src/scan/lex`)
                for len in (1..=segs.len()).rev() {
                    let rel = format!(
                        "{}{}",
                        root_dir.trim_end_matches('/'),
                        if root_dir.is_empty() { "" } else { "/" }
                    ) + &segs[..len].join("/");
                    if let Some(&id) = self.stem_or_index.get(&fnv1a_64(rel.as_bytes())) {
                        return Some(id);
                    }
                }
                let fallback_dir = root_dir.trim_end_matches('/');
                if !fallback_dir.is_empty() {
                    return self.stem_or_index.get(&fnv1a_64(fallback_dir.as_bytes())).copied();
                }
                None
            }
            Lang::Python => {
                let dots = spec.bytes().take_while(|&b| b == b'.').count();
                let rest_path = spec[dots..].replace('.', "/");
                if dots > 0 {
                    let mut base = parent_dir;
                    for _ in 1..dots {
                        base = base.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
                    }
                    let joined = normalize_rel_join(base, &rest_path);
                    if let Some(&id) = self.stem_or_index.get(&fnv1a_64(joined.as_bytes())) {
                        return Some(id);
                    }
                } else {
                    if let Some(&id) = self.stem_or_index.get(&fnv1a_64(rest_path.as_bytes())) {
                        return Some(id);
                    }
                    let src_pref = format!("src/{rest_path}");
                    if let Some(&id) = self.stem_or_index.get(&fnv1a_64(src_pref.as_bytes())) {
                        return Some(id);
                    }
                }
                None
            }
            Lang::C | Lang::Cpp => {
                let joined = normalize_rel_join(parent_dir, spec);
                if let Some(&id) = self.exact.get(&fnv1a_64(joined.as_bytes())) {
                    return Some(id);
                }
                if let Some(&id) = self.exact.get(&fnv1a_64(spec.as_bytes())) {
                    return Some(id);
                }
                let base = spec.rsplit('/').next().unwrap_or(spec);
                self.by_basename.get(&fnv1a_64(base.as_bytes())).copied()
            }
            Lang::Go => {
                // Match trailing package path segments against workspace directories
                let mut s = spec;
                loop {
                    if let Some(&id) = self.by_dir_first.get(&fnv1a_64(s.as_bytes())) {
                        return Some(id);
                    }
                    if let Some((_, rest)) = s.split_once('/') {
                        s = rest;
                    } else {
                        break;
                    }
                }
                None
            }
            Lang::Java => {
                let slash = spec.trim_end_matches(".*").replace('.', "/");
                for prefix in ["src/main/java/", "src/", ""] {
                    let cand = format!("{prefix}{slash}");
                    if let Some(&id) = self.stem_or_index.get(&fnv1a_64(cand.as_bytes())) {
                        return Some(id);
                    }
                }
                let cls = slash.rsplit('/').next().unwrap_or(&slash);
                self.by_basename.get(&fnv1a_64(format!("{cls}.java").as_bytes())).copied()
            }
            Lang::Sql => None,
        }
    }
}

/// Resolves all per-file `ExtractedImport`s into deduplicated sorted `(from_file, to_file)` edges.
pub fn resolve_all_dep_edges(
    files: &[DiscoveredFile],
    units: &[ParsedUnit],
    resolver: &ModuleResolver,
) -> Vec<DiskDepEdge> {
    let mut edges = Vec::with_capacity(files.len() * 2);
    let mut local_targets: Vec<u32> = Vec::with_capacity(32);

    for (fid, (f, u)) in files.iter().zip(units.iter()).enumerate() {
        local_targets.clear();
        for imp in &u.imports {
            let spec = u.str_at(imp.module_spec);
            if let Some(target_fid) = resolver.resolve(&f.rel_slash, f.lang, spec)
                && target_fid != fid as u32
            {
                local_targets.push(target_fid);
            }
            // Also try `spec/imported_sym` for `from pkg import submod` in Python/Rust
            if imp.imported_sym.len > 0 {
                let sym = u.str_at(imp.imported_sym);
                let sep = if f.lang == Lang::Rust { "::" } else { "." };
                let combined = if spec.is_empty() || spec.ends_with('.') || spec.ends_with("::") {
                    format!("{spec}{sym}")
                } else {
                    format!("{spec}{sep}{sym}")
                };
                if let Some(target_fid) = resolver.resolve(&f.rel_slash, f.lang, &combined)
                    && target_fid != fid as u32
                {
                    local_targets.push(target_fid);
                }
            }
        }
        local_targets.sort_unstable();
        local_targets.dedup();
        local_targets.truncate(u16::MAX as usize);
        for &to_file in &local_targets {
            edges.push(DiskDepEdge { from_file: fid as u32, to_file });
        }
    }
    edges
}

/// Runs 10 iterations of damped PageRank (`d = 0.85`) over directed file edges (`from -> to`),
/// returning integer milli-ranks where `1000` is the mean file rank.
pub fn compute_pagerank_milli(num_files: usize, edges: &[DiskDepEdge]) -> Vec<u32> {
    if num_files == 0 {
        return Vec::new();
    }
    let n_f = num_files as f64;
    let d = 0.85f64;
    let base = (1.0 - d) / n_f;

    let mut out_deg = vec![0u32; num_files];
    for e in edges {
        out_deg[e.from_file as usize] += 1;
    }

    let mut rank = vec![1.0 / n_f; num_files];
    let mut next = vec![0.0f64; num_files];

    for _ in 0..10 {
        let mut sink_sum = 0.0f64;
        for (i, &deg) in out_deg.iter().enumerate() {
            if deg == 0 {
                sink_sum += rank[i];
            }
        }
        let teleport = base + d * (sink_sum / n_f);
        next.fill(teleport);
        for e in edges {
            let u = e.from_file as usize;
            let v = e.to_file as usize;
            next[v] += d * (rank[u] / (out_deg[u] as f64));
        }
        std::mem::swap(&mut rank, &mut next);
    }

    rank.into_iter()
        .map(|r| ((r * n_f * 1000.0).round() as u64).clamp(1, u32::MAX as u64) as u32)
        .collect()
}
