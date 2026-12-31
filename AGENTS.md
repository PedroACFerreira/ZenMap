# Repository Guidelines (`ZenMap` / `zmap`)

`ZenMap` (`zmap`) is a zero-daemon, zero-copy structural repository mapper and symbol graph engine written in Rust (`edition = "2024"`, MSRV `1.89`).

## Project Layout

- `src/main.rs`, `src/lib.rs`, `src/cli.rs`: CLI entry point, exit codes (`0` match/ok, `1` no match, `2` usage/permission error), `ctags`/`etags`/`readtags` `argv[0]` shims, and subcommand dispatch.
- `src/simd.rs`: Runtime-dispatched `AVX-512BW`, `AVX2`, `NEON`, and scalar SWAR byte-class scanners and UTF-8/NUL validators.
- `src/scan/`: Zero-per-file-allocation lexical/structural extractors across Rust, TypeScript/TSX, JavaScript/JSX, Python, Go, C, C++, Java, Solidity, and SQL (`MAX_NESTING = 512`, stack-inline `ScopeStack` and `LocalSet`).
- `src/index/`: `ZMAPIDX1 v4` aligned binary index format, 4 KiB per-page `SipHash-2-4` integrity verification, PageRank solver, `ZMAPDIR9` watched-entry directory freshness stamps, and `ZMAPWTP9` two-level delta+base multi-worktree pool.
- `src/query.rs`: `outline` (file skeleton & budgeted PageRank repo map), `def`, `refs` (`--callers`, `--impls`, `--no-tests`), `impact` (`--git-diff`, `--depth`), and `slice` execution plus terminal-sanitized human and `--json` formatters.
- `src/sys.rs`: Private `0700` cache containment, `openat2`/`statx` fast paths with automatic fallback for Linux kernels `< 5.6` and `< 4.11`, flock + stale-PID self-healing, and cgroup v1/v2 CPU-quota-aware worker sizing.
- `src/self_update.rs`: SHA-256-verified self-updates and 24-hour background auto-updates from GitHub Releases.
- `src/tools.rs`, `src/shim.rs`: `--doctor`, `--verify`, `--bench`, idempotent skill wiring across coding agents, and Universal Ctags / `readtags` shims.
- `tests/`: Seven integration suites covering CLI/agent wiring, cache security & fault injection, 10-language extraction & SIMD equivalence, ranking & graph queries, multi-worktree swarm concurrency, `ctags` parity, and offline self-updates.

## Build, Test, & Verification Commands

Never write test scratch data to `/tmp`; always set `TMPDIR` to a disk-backed directory (or rely on `zenmap::sys::TestScratchDir`, which defaults to `~/.cache/scratch`).

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --release
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --document-private-items
./scripts/set-repo-url.sh --check
```

## Non-Negotiable Engineering Invariants

1. **Zero per-file heap allocations in scanners:** Reuse `ScannerScratch`, stack-inline `ScopeStack`, and `LocalSet`; keep every `.rs` file under `120 KB`.
2. **Cache safety:** Never trust an unverified mmap page, symlinked directory, non-normalized `..` cache path, or unverified `gitdir` worktree pointer. Corrupt cache bytes must cleanly rebuild without panicking.
3. **Strict dependencies:** Keep the dependency tree minimal (`memmap2` plus `libc` on Unix). Do not add `tokio`, `serde`, `clap`, `tree-sitter`, or `regex`.
