//! Cross-file module import resolution (TS/ESM `.js`->`.ts`, Rust `crate::`/`super::`/`mod`,
//! Python dotted/relative, Go package dirs, C/C++ headers, Java packages), flat identity-hashed
//! `U64U32Map` (zero SipHash overhead), zero-allocation path probes, and damped PageRank.

use crate::{
    auth::{FNV1A_64_INIT, fnv1a_64, fnv1a_64_finish, fnv1a_64_step},
    git::DiscoveredFile,
    index::format::DiskDepEdge,
    model::{Lang, ParsedUnit},
};

/// Compact flat open-addressed `(u64 -> u32)` table for pre-hashed `fnv1a_64` keys (`key != 0`).
/// Eliminates `std::collections::HashMap`'s redundant per-lookup `SipHash-1-3` and bucket overhead.
pub(crate) struct U64U32Map {
    slots: Vec<(u64, u32)>,
    mask: usize,
    len: usize,
}

impl U64U32Map {
    pub fn with_capacity(expected: usize) -> Self {
        let cap = (expected.saturating_mul(2)).next_power_of_two().max(16);
        Self { slots: vec![(0u64, 0u32); cap], mask: cap - 1, len: 0 }
    }

    #[inline]
    fn maybe_grow(&mut self) {
        if (self.len + 1) * 10 >= self.slots.len() * 7 {
            let new_cap = (self.slots.len() * 2).max(16);
            let new_mask = new_cap - 1;
            let mut next = vec![(0u64, 0u32); new_cap];
            for &(k, v) in &self.slots {
                if k != 0 {
                    let mut idx = (k as usize) & new_mask;
                    while next[idx].0 != 0 {
                        idx = (idx + 1) & new_mask;
                    }
                    next[idx] = (k, v);
                }
            }
            self.slots = next;
            self.mask = new_mask;
        }
    }

    #[inline]
    pub fn insert_overwrite(&mut self, key: u64, val: u32) {
        if key == 0 {
            return;
        }
        self.maybe_grow();
        let mut idx = (key as usize) & self.mask;
        loop {
            let k = self.slots[idx].0;
            if k == 0 {
                self.slots[idx] = (key, val);
                self.len += 1;
                return;
            }
            if k == key {
                self.slots[idx].1 = val;
                return;
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[inline]
    pub fn insert_if_absent(&mut self, key: u64, val: u32) {
        if key == 0 {
            return;
        }
        self.maybe_grow();
        let mut idx = (key as usize) & self.mask;
        loop {
            let k = self.slots[idx].0;
            if k == 0 {
                self.slots[idx] = (key, val);
                self.len += 1;
                return;
            }
            if k == key {
                return;
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[inline]
    pub fn insert_unique_or_mark(&mut self, key: u64, val: u32, dup_sentinel: u32) {
        if key == 0 {
            return;
        }
        self.maybe_grow();
        let mut idx = (key as usize) & self.mask;
        loop {
            let k = self.slots[idx].0;
            if k == 0 {
                self.slots[idx] = (key, val);
                self.len += 1;
                return;
            }
            if k == key {
                self.slots[idx].1 = dup_sentinel;
                return;
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[inline]
    pub fn get(&self, key: u64) -> Option<u32> {
        if key == 0 {
            return None;
        }
        let mut idx = (key as usize) & self.mask;
        loop {
            let (k, v) = self.slots[idx];
            if k == key {
                return Some(v);
            }
            if k == 0 {
                return None;
            }
            idx = (idx + 1) & self.mask;
        }
    }
}

/// Normalizes `base_dir + "/" + spec` onto a stack buffer with zero heap allocations.
#[inline]
fn normalize_rel_join_buf<'a>(
    base_dir: &str,
    spec: &str,
    out: &'a mut [u8; 1536],
) -> Option<&'a str> {
    let mut seg_starts = [0u16; 96];
    let mut seg_cnt = 0usize;
    let mut len = 0usize;

    let mut push_seg = |seg: &[u8]| -> bool {
        if seg.is_empty() || seg == b"." {
            return true;
        }
        if seg == b".." {
            if seg_cnt == 0 {
                return false;
            }
            seg_cnt -= 1;
            len = seg_starts[seg_cnt] as usize;
            return true;
        }
        let need = usize::from(len > 0) + seg.len();
        if len + need > out.len() || seg_cnt >= seg_starts.len() {
            return false;
        }
        seg_starts[seg_cnt] = len as u16;
        seg_cnt += 1;
        if len > 0 {
            out[len] = b'/';
            len += 1;
        }
        out[len..len + seg.len()].copy_from_slice(seg);
        len += seg.len();
        true
    };

    if !base_dir.is_empty() {
        for s in base_dir.as_bytes().split(|&b| b == b'/') {
            if !push_seg(s) {
                return None;
            }
        }
    }
    for s in spec.as_bytes().split(|&b| b == b'/') {
        if !push_seg(s) {
            return None;
        }
    }
    std::str::from_utf8(&out[..len]).ok()
}

#[inline]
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
    exact: U64U32Map,
    stem_or_index: U64U32Map,
    by_basename: U64U32Map,
    by_dir_first: U64U32Map,
    rust_crate_roots: Vec<String>,
}

impl ModuleResolver {
    pub fn new(files: &[DiscoveredFile]) -> Self {
        let n = files.len();
        let mut exact = U64U32Map::with_capacity(n);
        let mut stem_or_index = U64U32Map::with_capacity(n + n / 4 + 8);
        let mut by_basename = U64U32Map::with_capacity(n / 2 + 8);
        let mut by_dir_first = U64U32Map::with_capacity(n / 8 + 8);
        let mut rust_crate_roots = Vec::new();

        for (idx, f) in files.iter().enumerate() {
            let fid = idx as u32;
            let p = f.rel_slash.as_str();
            exact.insert_overwrite(fnv1a_64(p.as_bytes()), fid);

            let stem = strip_known_ext(p);
            stem_or_index.insert_if_absent(fnv1a_64(stem.as_bytes()), fid);

            if let Some((dir, base)) = p.rsplit_once('/') {
                by_basename.insert_if_absent(fnv1a_64(base.as_bytes()), fid);
                by_dir_first.insert_if_absent(fnv1a_64(dir.as_bytes()), fid);
                let bstem = strip_known_ext(base);
                if is_lang_dir_index_file(f.lang, bstem) {
                    stem_or_index.insert_if_absent(fnv1a_64(dir.as_bytes()), fid);
                }
                if matches!(base, "lib.rs" | "main.rs") {
                    rust_crate_roots.push(format!("{dir}/"));
                }
            } else {
                by_basename.insert_if_absent(fnv1a_64(p.as_bytes()), fid);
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
        if spec.is_empty() || spec.len() > 1280 {
            return None;
        }
        let parent_dir = from_path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        let mut buf = [0u8; 1536];

        match lang {
            Lang::TypeScript | Lang::Tsx | Lang::JavaScript | Lang::Solidity => {
                let candidate: &str = if spec.starts_with('.') {
                    normalize_rel_join_buf(parent_dir, spec, &mut buf)?
                } else if let Some(rest) =
                    spec.strip_prefix("@/").or_else(|| spec.strip_prefix("~/"))
                {
                    let cand = normalize_rel_join_buf("src", rest, &mut buf)?;
                    if let Some(id) = self.exact.get(fnv1a_64(cand.as_bytes())) {
                        return Some(id);
                    }
                    cand
                } else {
                    normalize_rel_join_buf("", spec, &mut buf)?
                };
                if !candidate.is_empty()
                    && let Some(id) = self.exact.get(fnv1a_64(candidate.as_bytes()))
                {
                    return Some(id);
                }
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
                // Zero-allocation incremental FNV-1a extension probing!
                let stem_raw = fnv1a_64_step(FNV1A_64_INIT, stem.as_bytes());
                for ext in exts {
                    let h = if stem.is_empty() {
                        fnv1a_64(ext.strip_prefix('/').unwrap_or(ext).as_bytes())
                    } else {
                        fnv1a_64_finish(fnv1a_64_step(stem_raw, ext.as_bytes()))
                    };
                    if let Some(id) = self.exact.get(h) {
                        return Some(id);
                    }
                }
                if !stem.is_empty() {
                    self.stem_or_index.get(fnv1a_64_finish(stem_raw))
                } else {
                    None
                }
            }
            Lang::Rust => {
                if !spec.contains("::")
                    && !matches!(spec, "crate" | "super" | "self" | "std" | "core" | "alloc")
                {
                    let mod_base = if from_path.ends_with("/mod.rs")
                        || from_path.ends_with("/lib.rs")
                        || from_path.ends_with("/main.rs")
                        || !from_path.contains('/')
                    {
                        parent_dir
                    } else {
                        strip_known_ext(from_path)
                    };
                    let joined = normalize_rel_join_buf(mod_base, spec, &mut buf)?;
                    return self.stem_or_index.get(fnv1a_64(joined.as_bytes()));
                }

                let mut segs = [""; 48];
                let mut seg_n = 0usize;
                for s in spec.split("::").filter(|s| !s.is_empty()) {
                    if seg_n >= segs.len() {
                        return None;
                    }
                    segs[seg_n] = s;
                    seg_n += 1;
                }
                if seg_n == 0 {
                    return None;
                }
                let mut idx = 0usize;
                let root_dir: &str = if segs[0] == "crate" {
                    idx = 1;
                    self.rust_crate_roots
                        .iter()
                        .filter(|r| from_path.starts_with(r.as_str()))
                        .max_by_key(|r| r.len())
                        .map_or("src/", |s| s.as_str())
                        .trim_end_matches('/')
                } else if segs[0] == "super" {
                    let mut base =
                        if from_path.ends_with("/mod.rs") { parent_dir } else { from_path };
                    while idx < seg_n && segs[idx] == "super" {
                        if base.is_empty() {
                            return None;
                        }
                        idx += 1;
                        base = base.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
                    }
                    base
                } else if segs[0] == "self" {
                    idx = 1;
                    if from_path.ends_with("/mod.rs")
                        || from_path.ends_with("/lib.rs")
                        || from_path.ends_with("/main.rs")
                        || !from_path.contains('/')
                    {
                        parent_dir
                    } else {
                        strip_known_ext(from_path)
                    }
                } else {
                    return None;
                };

                let tail = &segs[idx..seg_n];
                if tail.is_empty() {
                    if root_dir.is_empty() {
                        return self
                            .exact
                            .get(fnv1a_64(b"lib.rs"))
                            .or_else(|| self.exact.get(fnv1a_64(b"main.rs")));
                    }
                    return self.stem_or_index.get(fnv1a_64(root_dir.as_bytes()));
                }

                // Compute prefix hashes in ONE forward pass (`src/scan/lex/Tok` -> check longest first!)
                let mut pref_hashes = [0u64; 48];
                let mut h = if root_dir.is_empty() {
                    FNV1A_64_INIT
                } else {
                    fnv1a_64_step(FNV1A_64_INIT, root_dir.as_bytes())
                };
                for (k, seg) in tail.iter().enumerate() {
                    if !root_dir.is_empty() || k > 0 {
                        h = fnv1a_64_step(h, b"/");
                    }
                    h = fnv1a_64_step(h, seg.as_bytes());
                    pref_hashes[k] = fnv1a_64_finish(h);
                }
                for k in (0..tail.len()).rev() {
                    if let Some(id) = self.stem_or_index.get(pref_hashes[k]) {
                        return Some(id);
                    }
                }
                if !root_dir.is_empty() {
                    return self.stem_or_index.get(fnv1a_64(root_dir.as_bytes()));
                }
                None
            }
            Lang::Python => {
                let dots = spec.bytes().take_while(|&b| b == b'.').count();
                let rem = &spec.as_bytes()[dots..];
                if rem.len() > 1024 {
                    return None;
                }
                let mut slash_buf = [0u8; 1024];
                for (k, &b) in rem.iter().enumerate() {
                    slash_buf[k] = if b == b'.' { b'/' } else { b };
                }
                let rest_path = std::str::from_utf8(&slash_buf[..rem.len()]).ok()?;
                if dots > 0 {
                    let mut base = parent_dir;
                    for _ in 1..dots {
                        if base.is_empty() {
                            return None;
                        }
                        base = base.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
                    }
                    let joined = normalize_rel_join_buf(base, rest_path, &mut buf)?;
                    if let Some(id) = self.stem_or_index.get(fnv1a_64(joined.as_bytes())) {
                        return Some(id);
                    }
                } else {
                    if let Some(id) = self.stem_or_index.get(fnv1a_64(rest_path.as_bytes())) {
                        return Some(id);
                    }
                    let src_h = fnv1a_64_finish(fnv1a_64_step(
                        fnv1a_64_step(FNV1A_64_INIT, b"src/"),
                        rest_path.as_bytes(),
                    ));
                    if let Some(id) = self.stem_or_index.get(src_h) {
                        return Some(id);
                    }
                }
                None
            }
            Lang::C | Lang::Cpp => {
                if let Some(joined) = normalize_rel_join_buf(parent_dir, spec, &mut buf)
                    && let Some(id) = self.exact.get(fnv1a_64(joined.as_bytes()))
                {
                    return Some(id);
                }
                if let Some(id) = self.exact.get(fnv1a_64(spec.as_bytes())) {
                    return Some(id);
                }
                let base = spec.rsplit('/').next().unwrap_or(spec);
                self.by_basename.get(fnv1a_64(base.as_bytes()))
            }
            Lang::Go => {
                let mut s = spec;
                loop {
                    if let Some(id) = self.by_dir_first.get(fnv1a_64(s.as_bytes())) {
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
                let trimmed = spec.trim_end_matches(".*").as_bytes();
                if trimmed.len() > 1024 {
                    return None;
                }
                for (k, &b) in trimmed.iter().enumerate() {
                    buf[k] = if b == b'.' { b'/' } else { b };
                }
                let slash = &buf[..trimmed.len()];
                for prefix in [&b"src/main/java/"[..], &b"src/"[..], &b""[..]] {
                    let h = fnv1a_64_finish(fnv1a_64_step(
                        fnv1a_64_step(FNV1A_64_INIT, prefix),
                        slash,
                    ));
                    if let Some(id) = self.stem_or_index.get(h) {
                        return Some(id);
                    }
                }
                let cls = slash.rsplit(|&b| b == b'/').next().unwrap_or(slash);
                let cls_java_h =
                    fnv1a_64_finish(fnv1a_64_step(fnv1a_64_step(FNV1A_64_INIT, cls), b".java"));
                self.by_basename.get(cls_java_h)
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
    let mut comb_buf = [0u8; 1540];

    for (fid, (f, u)) in files.iter().zip(units.iter()).enumerate() {
        local_targets.clear();
        for imp in &u.imports {
            let spec = u.str_at(imp.module_spec);
            if let Some(target_fid) = resolver.resolve(&f.rel_slash, f.lang, spec)
                && target_fid != fid as u32
            {
                local_targets.push(target_fid);
            }
            if imp.imported_sym.len > 0 {
                let sym = u.str_at(imp.imported_sym);
                let sep = if f.lang == Lang::Rust { "::" } else { "." };
                let mid = if spec.is_empty() || spec.ends_with('.') || spec.ends_with("::") {
                    ""
                } else {
                    sep
                };
                let total = spec.len() + mid.len() + sym.len();
                if total <= comb_buf.len() {
                    comb_buf[..spec.len()].copy_from_slice(spec.as_bytes());
                    comb_buf[spec.len()..spec.len() + mid.len()].copy_from_slice(mid.as_bytes());
                    comb_buf[spec.len() + mid.len()..total].copy_from_slice(sym.as_bytes());
                    if let Ok(combined) = std::str::from_utf8(&comb_buf[..total])
                        && let Some(target_fid) = resolver.resolve(&f.rel_slash, f.lang, combined)
                        && target_fid != fid as u32
                    {
                        local_targets.push(target_fid);
                    }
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

    // Precompute `d / out_deg[u]` (`0.0` marks sink nodes, letting us drop `out_deg` immediately!).
    let inv_weight: Vec<f64> =
        out_deg.iter().map(|&deg| if deg > 0 { d / (deg as f64) } else { 0.0 }).collect();
    drop(out_deg);

    let mut rank = vec![1.0 / n_f; num_files];
    let mut next = vec![0.0f64; num_files];

    for _ in 0..10 {
        let mut sink_sum = 0.0f64;
        for (i, &w) in inv_weight.iter().enumerate() {
            if w == 0.0 {
                sink_sum += rank[i];
            }
        }
        let teleport = base + d * (sink_sum / n_f);
        next.fill(teleport);
        // `edges` is sorted by `from_file`, so hoist `rank[u] * inv_weight[u]` per source vertex `u`!
        let mut cur_u = usize::MAX;
        let mut cur_contrib = 0.0f64;
        for e in edges {
            let u = e.from_file as usize;
            if u != cur_u {
                cur_u = u;
                cur_contrib = rank[u] * inv_weight[u];
            }
            next[e.to_file as usize] += cur_contrib;
        }
        std::mem::swap(&mut rank, &mut next);
    }

    rank.into_iter()
        .map(|r| ((r * n_f * 1000.0).round() as u64).clamp(1, u32::MAX as u64) as u32)
        .collect()
}
