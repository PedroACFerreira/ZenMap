<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/logo-lockup-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/logo-lockup-light.svg">
    <img alt="ZenMap" src="assets/brand/logo-lockup-light.svg" width="220">
  </picture>
</p>

<h3 align="center">Instant structural code map and symbol graph for coding agents and large repositories.</h3>

<p align="center">
  <a href="https://github.com/PedroACFerreira/ZenMap/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/PedroACFerreira/ZenMap/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/PedroACFerreira/ZenMap/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/PedroACFerreira/ZenMap?label=release"></a>
  <a href="COPYING"><img alt="License: MIT OR Unlicense" src="https://img.shields.io/badge/license-MIT%20OR%20Unlicense-1E6B24"></a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/bench-hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/bench-hero-light.svg">
    <img alt="On a 50,000-file repository across 10 languages, zmap finds a symbol definition in 8.6 ms vs 325.6 ms for ast-grep (38x faster) and 1,236.2 ms for Universal Ctags (144x faster), builds a cold index in 150 ms using 21.8 MiB RAM (7.5x less memory than Ctags), and finishes 100 concurrent queries across 32 linked git worktrees in 115 ms." src="assets/brand/bench-hero-light.svg" width="760">
  </picture>
</p>

## Why this exists

Every coding session starts with the same tax: an agent dumps 3,000-line files into its prompt just to see what functions exist, or runs broad text searches that match comments, strings, and unrelated modules. Language servers solve this for editors, at the cost of a multi-gigabyte background daemon per workspace. Universal Ctags has no call graph, no PageRank ranking, and rebuilds from scratch across linked git worktrees.

`zmap` (`1.3 MiB` dynamic / `1.4 MiB` static `musl` binary, zero daemon) extracts signatures, call edges, and PageRank importance across **Rust, TypeScript/TSX, JavaScript/JSX, Python, Go, C, C++, Java, Solidity, and SQL**, and memory-maps the result in `~/.cache/zmap/v1` so warm structural queries return in **under 10 ms** at **3.6 to 5.3 MiB RSS**.

## Install

### Linux & macOS (including older Debian, RHEL 7+, and Alpine)

```sh
curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenMap/main/scripts/install.sh | sh
```

The Linux installer ships a zero-`glibc` static `musl` binary by default, so it runs identically on older Debian, Ubuntu LTS, CentOS/RHEL, Alpine, and rolling distributions without shared-library mismatches. Pass `-s -- --with-ctags-shim` to also link `ctags`, `etags`, and `readtags` drop-in shims (any existing binary is backed up first).

### Windows (PowerShell, x64 & ARM64)

```powershell
irm https://raw.githubusercontent.com/PedroACFerreira/ZenMap/main/scripts/install.ps1 | iex
```

### From source (Rust 1.89+)

```sh
cargo install --git https://github.com/PedroACFerreira/ZenMap.git --locked
```

Once installed, `zmap` automatically wires a compact instruction block into **Claude Code, Codex, Cursor, Grok Build, Antigravity, OpenCode, and Aider** (`--no-wire-agents` to skip, `zmap --unwire-agents` to remove cleanly).

## Everyday usage

```sh
zmap outline --budget 2000             # PageRank-ranked repo map budgeted to ~2,000 tokens
zmap outline src/engine.rs             # Signatures, types, line spans, and doc summaries (no bodies)
zmap outline src/ --exported           # Exported API skeleton across a directory
zmap def verify_token                  # Exact file:line definition + signature (or Type.method)
zmap refs verify_token --no-tests      # Every real reference site, skipping comments & strings
zmap refs verify_token --callers       # Incoming callers in the symbol graph (--impls for trait/interface impls)
zmap impact verify_token --depth 3     # Transitive blast radius + affected downstream tests
zmap impact --git-diff                 # Blast radius of current uncommitted git changes
zmap slice src/auth.rs:verify_token    # Complete symbol body + referenced same-file helper signatures
zmap --json def verify_token           # Deterministic machine-readable JSON output
```

## Benchmarks

Measured with `hyperfine` and `/usr/bin/time -v` on a 50,000-file polyglot repository across all 10 supported language families (`~275,000` symbols, Linux `x86_64` NVMe, AMD Ryzen 9 9950X3D):

| Workload | `zmap` (`gnu` / `musl`) | `ast-grep` `0.43.0` | Universal Ctags `6.2.0` | Speedup / Savings |
| --- | --- | --- | --- | --- |
| **Warm symbol definition (`def`)** | **`8.6 ms`** (`5.3` / `3.6 MiB` RSS) | `325.6 ms` (`10.4 MiB`) | `1,236.2 ms` (`163.6 MiB` rebuild) | **`38x`** vs `ast-grep`, **`144x`** vs `ctags` |
| **Cold 50,000-file index build** | **`160 ms` / `150 ms`** (`25.8` / `21.8 MiB` RSS) | n/a (no persistent index) | `1,236.2 ms` (`163.6 MiB` RSS) | **`8.2x` faster**, **`7.5x` less RAM** |
| **100-agent swarm across 32 git worktrees** | **`115 ms` total** (`0.14 s` total CPU) | `~32.5 s` repeated scans | `~39.5 s` repeated `tags` builds | **Shared delta+base worktree pool** |

Full methodology, warm vs. cold breakdowns, and reproduction commands live in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).

### When `zmap` won't help

- **Tiny 1-to-5 file scripts:** Reading the file directly or running `rg` is already instantaneous.
- **Type-checked overload or macro resolution:** `zmap` uses zero-allocation SIMD structural scanners, not a full compiler frontend. When two unrelated types define a method with the same bare name, `zmap` ranks candidates by PageRank and module proximity rather than full Hindley-Milner or C++ template instantiation.
- **Arbitrary string or log search:** Use [`ZenGrep` (`zrg`)](https://github.com/PedroACFerreira/ZenGrep) or `ripgrep` for free-text, regex, or log-line searches.

## How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/how-it-works-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/how-it-works-light.svg">
    <img alt="How ZenMap works: zero-allocation SIMD scanners extract symbols and call edges into a private 4 KiB page-authenticated mmap index and shared multi-worktree pool under ~/.cache/zmap/v1, answering structural queries in single-digit milliseconds." src="assets/brand/how-it-works-light.svg" width="760">
  </picture>
</p>

1. **Zero-per-file-allocation SIMD scan:** Runtime-dispatched `AVX-512BW`, `AVX2`, `NEON`, or SWAR byte-class kernels skip comments, string literals, raw/dollar-quoted blocks, and binary blobs at memory bandwidth, extracting declarations, signatures, doc lines, and call references using stack-inline scope frames (`0` heap allocations per file).
2. **PageRank over the symbol graph:** Cross-file definitions and references form a directed graph solved with power-iteration PageRank, surfacing architectural entry points first when fitting a repository map into `--budget` tokens.
3. **Authenticated zero-copy mmap (`~/.cache/zmap/v1`):** Indexes live outside your repository (`0700` private permissions, zero `git status` pollution). Every 4 KiB page carries a keyed `SipHash-2-4` integrity tag; corrupt bytes automatically trigger a clean rebuild, and nanosecond directory stamps detect edits without re-reading unchanged files.
4. **Two-level multi-worktree pool:** Across 32+ linked `git worktree` checkouts, `zmap` verifies reciprocal `.git` / `commondir` pointers and shares an immutable base blob pool plus a compact delta overlay so parallel agent swarms never duplicate cold scans or thrash flock locks.

Deep-dive binary layouts and syscall fallback details for older Linux kernels (`< 5.6` and `< 4.11`) are documented in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Safety, diagnostics, & uninstall

```sh
zmap --doctor          # Active SIMD tier, cache path, wired agent harnesses, companion tools
zmap --verify          # Verify every 4 KiB MAC page of the workspace index
zmap --bench           # Run interleaved cold-build + warm-query self-benchmark
zmap --cache status    # Inspect, prune (--cache prune), or clear (--cache clear) ~/.cache/zmap/v1
zmap --stats           # Show local query & token-savings ledger (--telemetry on|off|status)
zmap --rebuild         # Force a clean index + worktree-pool rebuild
zmap --unwire-agents   # Cleanly remove ZENMAP blocks from all agent config files
```

To uninstall completely, run `install.sh --uninstall` on Linux/macOS or `install.ps1 -Uninstall` on Windows, then `rm -rf ~/.cache/zmap` (or `%LOCALAPPDATA%\zmap` on Windows).

## Companion tools

`ZenMap` is part of a small zero-daemon CLI suite designed to keep coding agents fast and token-lean:

- [**ZenFind (`zf` / `zfd`)**](https://github.com/PedroACFerreira/ZenFind) — sub-millisecond file discovery and repository tree X-rays.
- [**ZenGrep (`zrg`)**](https://github.com/PedroACFerreira/ZenGrep) — trigram-indexed literal and regex code search.
- [**ZenGit (`zgit`)**](https://github.com/PedroACFerreira/ZenGit) — indexed commit-history search (`git log -S` / `-G` in milliseconds).

## License

Dual-licensed under [MIT](LICENSE-MIT) or the [Unlicense](UNLICENSE) ([`COPYING`](COPYING)).
