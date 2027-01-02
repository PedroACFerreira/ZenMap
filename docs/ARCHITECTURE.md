# ZenMap Architecture (`zmap` v0.1.16)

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
  ZMAPIDX1 v8 Zero-Copy mmap + ZMAPDIR9 Dir Stamps + ZMAPWTPB 2-Level Worktree/Content Pool
        |
        |  4. Keyed 4 KiB per-page SipHash-2-4 MAC verification on mapped pages
        v
  Sub-10 ms Queries (outline --budget / outline <file> / def / refs / impact / slice)
```

---

## 2. Zero-Per-File-Allocation SIMD Scanners (`src/simd.rs`, `src/scan/`)

Allocating `Vec` or `String` containers per file or per function creates severe `malloc`/`free` lock contention across threads—especially under static `musl` (`mallocng` global `futex` locks). `zmap` eliminates **all per-file heap allocations** across all 10 language families (Rust, TypeScript/TSX, JavaScript/JSX, Python, Go, C, C++, Java, Solidity, and SQL):

- **5-tier runtime SIMD dispatch (`src/simd.rs`):** Detects `AVX-512BW`, `AVX2`, and `SSE2` on both 64-bit `x86_64` and 32-bit `i686` via `is_x86_feature_detected!`, `NEON` on `aarch64`, and falls back to carry-free lane-isolated 64-bit SWAR elsewhere (RISC-V 64, ARMv7, PowerPC64). Every SIMD/SWAR kernel is differential-tested against the scalar oracle across misaligned buffers, high-bit `0x8A` borrow traps, and chunk boundaries (`16`, `32`, `64` bytes).
- **Per-worker scratch (`ScannerScratch`):** Each worker thread owns one reusable scratch struct (`symbols`, `refs`, `imports`, `sig_buf`, `doc_buf`), cleared with `.clear()` between files.
- **Stack-inline `ScopeStack` and `LocalSet` (`src/scan/lang_brace.rs`):**
  - `ScopeStack` keeps `[ScopeFrame; 8]` inline on the stack (covering `>99.9%` of real-world functions/classes with zero heap traffic) and spills to heap only on deeper nesting up to `MAX_NESTING = 512`.
  - `LocalSet` keeps `[u64; 24]` inline FNV-1a hashes for local parameters/variables so local identifiers are filtered out of cross-file call edges without touching the allocator, spilling to a bounded `HashSet` (`<= 65,536` entries) only on huge functions.
  - `collect_param_locals` extracts parameter identifiers directly into stack registers `(Option<&[u8]>, Option<&[u8]>, u32)`.
- **Measured impact on 50,000 files (`~275,000` symbols):** Per-file heap allocations dropped from `~1,500,000` to `0`, cutting 50,000-file cold build peak RSS from `72 MiB` to **`25.8 MiB`** (`gnu`) / **`21.8 MiB`** (`musl`) and cutting static `musl` cold-build wall time from `840 ms` (`2.96 s` kernel futex time) to **`150 ms`** (`0.19 s` kernel time).

---

## 3. Binary Cache Formats (`src/index/`)

All cache artifacts live under a private per-user root (`$XDG_CACHE_HOME/zmap/v1`, `~/.cache/zmap/v1`, or `%LOCALAPPDATA%\zmap\cache\v1`), never inside the target repository.

### 3.1 `ZMAPIDX1` (`v8`) Structural Index

- **Compact authenticated trailer (`224` bytes):** Magic `ZMAPIDX1`, format version `8`, flags, file/symbol/edge/import counts, aligned section offsets, random 64-bit `file_id_tag`, `page_tags_off`, and keyed `tags_table_mac` + trailer MAC.
- **Zero-copy sections:** `FileEntry` table, `SymbolEntry` table (with pre-computed quantized PageRank, line spans, kind, visibility, parent symbol index, and string-table slices), sorted name-hash lookup table, CSR forward/reverse call-edge arrays, and deduplicated UTF-8 string arena (`<= 64B` FNV-1a byte-verified dedup including signatures).
- **Per-page 4 KiB authentication:** Every 4 KiB page carries an 8-byte `SipHash-2-4` tag keyed by a per-user secret (`~/.cache/zmap/v1/zmap.key`, mode `0600`) mixed with `(file_id_tag, page_idx)` and tracked in 64-page `AtomicU64` verification words. Warm queries verify only the trailer/tag directory plus the pages they touch; any mismatch triggers an automatic lock-serialized rebuild.

### 3.2 `ZMAPDIR9` Watched-Entry Leaf Freshness Stamps

- Stores sorted directory records plus `(parent_dir_id, leaf_cstr)` file/aux records (`-43%` smaller on disk) alongside `.gitignore`/`.ignore`/`.gitattributes` metadata and build timestamps (`build_start`, `build_finish`).
- **Zero false cold rebuilds on non-code edits:** Directory listing tags hash only watched entries (source files, non-skipped subdirectories, and ignore files), so editing `README.md`, `Cargo.toml`, `Cargo.lock`, or editor swap files inside watched directories verifies in microseconds and heals aged directory stamps without rebuilding the index.
- **1-hop integer-ID parent FD cache (`ParentDirFdCache`):** Warm queries verify 50,000+ paths via 1-cycle `cur_dir_id == parent_id` lookup + bare leaf `fstatat` (`AT_SYMLINK_NOFOLLOW`), cutting 50,000-file warm freshness + `def` lookup to **`5.6 ms`** at **`3.6–4.8 MiB` RSS**.
- **Racy-clean guard:** Any directory or file whose timestamp falls inside the coarse kernel timer window around `[build_start .. build_finish]` is verified by content/directory digest (`SHA-1` Git OID tag or fast content tag) so same-millisecond edits immediately after indexing are never missed.

### 3.3 `ZMAPWTP9` Two-Level 64-Worktree / 500-Process Swarm Pool (`src/index/pool.rs`)

Agent swarms routinely fan out across 16 to 64 linked `git worktree` checkouts sharing `>99%` of source blobs:

1. **Reciprocal worktree verification (`src/git.rs`):** Before trusting a `.git` file's `gitdir:` + `commondir` pointer, `zmap` canonicalizes both sides and verifies `<common_git_dir>/worktrees/<id>/gitdir` points back to the worktree's `.git` path, blocking spoofed cache-poisoning `.git` files in untrusted trees.
2. **Immutable `.zmp` base + compact `.d.zmp` delta + in-place `pwrite` telemetry:** Instead of rewriting a multi-megabyte shared pool or churning temp files on every query, `zmap` memory-maps an immutable base pool, writes modified branch blobs into a compact delta overlay (verifying per-entry MACs on compaction), and updates `stats.json` in place via fixed-width `pwrite` under non-blocking `try_lock_exclusive`. Across 500 concurrent invocations on 64 linked worktrees, cold and incremental waves finish in **`~200 ms`** with zero failures or `.tmp` leaks.

---

## 4. Universal 16-Target OS & Legacy-Hardware Portability (`src/sys.rs`)

`zmap` compiles with zero `clippy -D warnings` across 16 targets (`x86_64`, `aarch64`, `i686`, `armv7hf`, `riscv64gc`, and `powerpc64le` Linux `musl`/`gnu`; `x86_64`/`aarch64` macOS; `x86_64`/`aarch64` Windows MSVC/MinGW; `x86_64`/`aarch64` FreeBSD; `x86_64` NetBSD; `x86_64` Illumos/Solaris; and `aarch64` Android):

- **Older Debian (9 Stretch `glibc 2.24`+) / RHEL / CentOS / container kernels:**
  - `openat2(..., RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` (Linux `5.6+`, skipped on Android seccomp) automatically falls back on `ENOSYS` or container seccomp `EPERM` to component-by-component `openat(..., O_NOFOLLOW | O_CLOEXEC | O_DIRECTORY)` traversal.
  - `statx` (Linux `4.11+`) automatically falls back to POSIX `fstatat(..., AT_SYMLINK_NOFOLLOW)`.
  - Portable `flock` + `EINTR` retry with automatic `fcntl(F_SETLK / F_SETLKW)` fallback on DragonFlyBSD, Solaris, and network filesystems returning `ENOSYS` / `EOPNOTSUPP`.
- **Windows native VFS & lock resilience:** Uses `GetFileInformationByHandle` for real 64-bit `(VolumeSerialNumber, FileIndex)` cycle/freshness IDs, `GetFinalPathNameByHandleW` for zero-`canonicalize` reparse-point escape blocking, `K32GetProcessMemoryInfo` for Peak RSS reporting, and `FILE_FLAG_OPEN_REPARSE_POINT` on private cache files.

---

## 5. Verified GitHub Releases Self-Update & 24h Background Auto-Update (`src/self_update.rs`)

- **Zero external crates:** Uses pure-Rust streaming FIPS 180-4 SHA-256 (`src/auth.rs`) to verify the downloaded archive against the release's `SHA256SUMS` before unpacking, inspects archive entries (`tar -tvzf` + `tar -tzf` or `ZipFile::OpenRead`) to block symlinks, devices, and path traversal, probes `<new_bin> --version`, atomically swaps `zmap` plus any standalone `ctags`/`etags`/`readtags` shims, and refreshes already-wired coding-agent `SKILL.md` files from the bundled release copy.
- **24h non-blocking background updates:** Enabled by default for standalone user installs (`~/.local/bin`, persisted in `~/.config/zmap/autoupdate` or `%APPDATA%\zmap\autoupdate`) and automatically disabled for package managers (`Nix`, `Homebrew`, `cargo install`, `Scoop`, `Chocolatey`, `WinGet`, `/usr/bin`), local Cargo `target/` builds, CI environments, or `ZMAP_NO_AUTO_UPDATE=1`.
