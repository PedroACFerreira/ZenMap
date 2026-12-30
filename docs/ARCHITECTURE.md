# ZenMap Architecture (`zmap` v0.1.0)

`ZenMap` (`zmap`) is a single-binary, zero-daemon structural code indexer and symbol graph query engine. It answers architectural and call-graph queries (`outline`, `def`, `refs`, `impact`, `slice`) in single-digit milliseconds while remaining safe under 100+ concurrent agent processes, 32+ linked git worktrees, untrusted repositories, and older Linux kernels.

---

## 1. End-to-End Pipeline

```text
  Working Tree (or Linked Git Worktree)
        |
        |  1. Bounded parallel walk (O_NOFOLLOW, .gitignore/.ignore stack, cgroup-aware worker pool)
        v
  Zero-Alloc SIMD Language Scanners (10 languages, runtime AVX-512BW / AVX2 / NEON / SWAR)
        |
        |  2. Stack-inline ScopeStack + LocalSet -> declarations, signatures, doc summaries, call refs
        v
  Symbol Graph & Power-Iteration PageRank + String-Table Dedup
        |
        |  3. Atomic temp-write + fsync + rename under private ~/.cache/zmap/v1 (0700)
        v
  ZMAPIDX1 v3 Zero-Copy mmap + ZMAPDIR8 Dir Stamps + ZMAPWTP8 2-Level Worktree Pool
        |
        |  4. Keyed 4 KiB per-page SipHash-2-4 MAC verification on mapped pages
        v
  Sub-10 ms Queries (outline --budget / outline <file> / def / refs / impact / slice)
```

---

## 2. Zero-Per-File-Allocation SIMD Scanners (`src/simd.rs`, `src/scan/`)

Allocating `Vec` or `String` containers per file or per function creates severe `malloc`/`free` lock contention across threads—especially under static `musl` (`mallocng` global `futex` locks). `zmap` eliminates **all per-file heap allocations** across all 10 language families (Rust, TypeScript/TSX, JavaScript/JSX, Python, Go, C, C++, Java, Solidity, and SQL):

- **Runtime SIMD dispatch (`src/simd.rs`):** Detects `AVX-512BW` and `AVX2` on `x86`/`x86_64` via `is_x86_feature_detected!`, `NEON` on `aarch64`, and falls back to branchless 64-bit SWAR elsewhere. Every SIMD kernel is differential-tested against the scalar oracle across misaligned buffers and chunk boundaries (`16`, `32`, `64` bytes).
- **Per-worker scratch (`ScannerScratch`):** Each worker thread owns one reusable scratch struct (`symbols`, `refs`, `imports`, `sig_buf`, `doc_buf`), cleared with `.clear()` between files.
- **Stack-inline `ScopeStack` and `LocalSet` (`src/scan/lang_brace.rs`):**
  - `ScopeStack` keeps `[ScopeFrame; 8]` inline on the stack (covering `>99.9%` of real-world functions/classes with zero heap traffic) and spills to heap only on deeper nesting up to `MAX_NESTING = 512`.
  - `LocalSet` keeps `[u64; 24]` inline FNV-1a hashes for local parameters/variables so local identifiers are filtered out of cross-file call edges without touching the allocator, spilling to a bounded `HashSet` (`<= 65,536` entries) only on huge functions.
  - `collect_param_locals` extracts parameter identifiers directly into stack registers `(Option<&[u8]>, Option<&[u8]>, u32)`.
- **Measured impact on 50,000 files (`~275,000` symbols):** Per-file heap allocations dropped from `~1,500,000` to `0`, cutting 50,000-file cold build peak RSS from `72 MiB` to **`25.8 MiB`** (`gnu`) / **`21.8 MiB`** (`musl`) and cutting static `musl` cold-build wall time from `840 ms` (`2.96 s` kernel futex time) to **`150 ms`** (`0.19 s` kernel time).

---

## 3. Binary Cache Formats (`src/index/`)

All cache artifacts live under a private per-user root (`$XDG_CACHE_HOME/zmap/v1`, `~/.cache/zmap/v1`, or `%LOCALAPPDATA%\zmap\cache\v1`), never inside the target repository.

### 3.1 `ZMAPIDX1` (`v3`) Structural Index

- **64-byte aligned header:** Magic `ZMAPIDX1`, format version `3`, flags, file/symbol/edge/import counts, aligned section offsets, random 128-bit `header_salt`, and header MAC.
- **Zero-copy sections:** `FileEntry` table, `SymbolEntry` table (with pre-computed quantized PageRank, line spans, kind, visibility, parent symbol index, and string-table slices), sorted name-hash lookup table, CSR forward/reverse call-edge arrays, and deduplicated UTF-8 string arena (`<= 64B` FNV-1a byte-verified dedup including signatures).
- **Per-page 4 KiB authentication:** Every 4 KiB page carries an 8-byte `SipHash-2-4` tag keyed by a per-user secret (`~/.cache/zmap/v1/.mac_key`, mode `0600`) mixed with `(header_salt, page_idx)`. Warm queries verify only the header plus the pages they touch; any mismatch triggers an automatic lock-serialized rebuild.

### 3.2 `ZMAPDIR8` Racy-Clean Freshness Stamps

- Stores sorted directory `(mtime_sec, mtime_nsec, ino, entry_count)` tuples alongside root `.gitignore`/`.ignore` metadata and build timestamp (`built_at_sec`, `built_at_nsec`).
- **Racy-clean guard:** Any directory or file whose `mtime == index_build_time` (coarse filesystem tick race within the same second/tick) is treated as potentially dirty and re-verified by content hash (`FNV-1a` + byte length) so rapid automated edits immediately after indexing are never missed.
- Repositories with `>= 64` directories check directory stamps in parallel on the bounded worker pool; single-query warm hits skip redundant tree walks once validated.

### 3.3 `ZMAPWTP8` Two-Level Multi-Worktree Pool (`src/index/pool.rs`)

Agent swarms routinely fan out across 16 to 64 linked `git worktree` checkouts sharing `>99%` of source blobs:

1. **Reciprocal worktree verification (`src/sys.rs`):** Before trusting a `.git` file's `gitdir:` + `commondir` pointer, `zmap` canonicalizes both sides and verifies `<common_git_dir>/worktrees/<id>/gitdir` points back to the worktree's `.git` path, blocking spoofed cache-poisoning `.git` files in untrusted trees.
2. **Immutable `.pool.base` + compact `.pool` delta:** Instead of rewriting a multi-megabyte shared pool on every branch tweak, `zmap` memory-maps an immutable `.pool.base` snapshot and writes newly modified blob records into a tiny `.pool` delta file. When `new_records == 0`, pool lock acquisition and disk writes are skipped completely (`O(0)` lock contention across 100 concurrent agents). When the delta reaches `4,096` records or `8 MiB`, it compacts atomically into a fresh `.pool.base`.

---

## 4. Universal OS & Older-Linux Portability (`src/sys.rs`)

`zmap` compiles with zero warnings across 10 targets (`x86_64`/`aarch64` Linux `gnu` and static `musl`, `i686` Linux `gnu`, `x86_64`/`aarch64` macOS, `x86_64`/`aarch64` Windows MSVC, and `x86_64` FreeBSD):

- **Older Debian / RHEL / CentOS / container kernels:**
  - `openat2(..., RESOLVE_NO_SYMLINKS)` (Linux `5.6+`) automatically falls back on `ENOSYS` or container seccomp `EPERM` (cached in an `AtomicBool`) to component-by-component `openat(..., O_NOFOLLOW | O_CLOEXEC | O_PATH)` traversal with `fstat` mode verification at every hop.
  - `statx` (Linux `4.11+`) automatically falls back on `ENOSYS`/`EPERM` to POSIX `fstatat(..., AT_SYMLINK_NOFOLLOW)`.
  - Stack-allocated `256`-byte C-string buffers avoid heap `CString` allocation on metadata calls.
- **Cgroup CPU-quota awareness:** On Linux containers (Kubernetes, Docker, `systemd-run -p CPUQuota=...`), `zmap` inspects `/sys/fs/cgroup/cpu.max` (cgroup v2) and `cpu.cfs_quota_us` / `cpu.cfs_period_us` (cgroup v1) so its worker thread count matches the actual CPU quota instead of oversubscribing host cores.
- **Windows lock & replace resilience:** Uses `LockFileEx` (`LOCKFILE_EXCLUSIVE_LOCK` / shared locks) and `MoveFileExW(..., MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` with bounded backoff when another process transiently holds a mapped view.
