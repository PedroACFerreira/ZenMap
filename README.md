<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/logo-lockup-dark.svg">
  <img alt="ZenMap" src="assets/brand/logo-lockup-light.svg" height="52">
</picture>

**Fast structural code maps, definitions, and caller graphs for coding agents.**

[![ci](https://github.com/PedroACFerreira/ZenMap/actions/workflows/ci.yml/badge.svg)](https://github.com/PedroACFerreira/ZenMap/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/PedroACFerreira/ZenMap)](https://github.com/PedroACFerreira/ZenMap/releases)
[![license](https://img.shields.io/badge/license-MIT%20%2F%20Unlicense-1E6B24)](COPYING)

</div>

<br>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/bench-hero-dark.svg">
    <img alt="On a 50,000-file repository across 10 languages, zmap finds a symbol definition in 5.6 ms vs 325.6 ms for ast-grep (58x faster) and 1,236.2 ms for Universal Ctags (220x faster), builds a cold index in 130 ms using 21.8-35 MiB RAM, and finishes 500 concurrent queries across 64 linked git worktrees in 200 ms." src="assets/brand/bench-hero-light.svg" width="760">
  </picture>
</p>

<p align="center">
  <i>Finding definitions, building a fresh index, and serving parallel agent queries across a 50,000-file repository.</i>
</p>

`zmap` (ZenMap) gives coding agents and developers an instant map of a codebase across **Rust, TypeScript/TSX, JavaScript/JSX, Python, Go, C, C++, Java, Solidity, and SQL** in a single ~1.4 MiB binary.

- **Structure first, file bodies second.** Instead of reading whole 2,000-line files or sifting through text matches in comments and strings, `zmap` returns ranked repository maps, file signatures, exact definitions, real callers, or a single function's body in milliseconds and ~50 to 200 tokens.
- **No background daemon, nothing written in your repo.** Indexes live in your private user cache (`~/.cache/zmap` on Unix, `%LOCALAPPDATA%\zmap` on Windows), pick up file edits automatically on your next command, and use ~4 MiB of memory per lookup.
- **Built for parallel coding agents and Git worktrees.** Installing adds skill guides for Claude Code, Codex, Cursor, Grok Build, Antigravity, OpenCode, and Raptor, transparently accelerates `ast-grep` searches and `ctags` / `etags` / `readtags` calls so agents benefit even when calling standard tools, and shares parsed files across dozens of linked Git worktrees.

## Install

On **Linux** or **macOS**:

```sh
curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenMap/main/scripts/install.sh | sh
```

On **Windows** (PowerShell):

```powershell
irm https://raw.githubusercontent.com/PedroACFerreira/ZenMap/main/scripts/install.ps1 | iex
```

The installer places `zmap` in `~/.local/bin` (`%USERPROFILE%\.local\bin` on Windows), wires skill guides for your installed coding agents plus loop-safe wrappers (`zenmap`, `ctags`, `universal-ctags`, `etags`, `readtags`, and `ast-grep` when installed — pass `--no-shims` or `-NoShims` to skip wrappers), and keeps your binary current as new [GitHub Releases](https://github.com/PedroACFerreira/ZenMap/releases) ship (verifying SHA-256 checksums before replacing anything). Run `zmap --update` anytime to update on demand, `zmap --auto-update off` (or `--no-auto-update` / `-NoAutoUpdate`) to opt out of daily background checks, and `--uninstall` (`-Uninstall`) to restore any backed-up tools and remove everything cleanly. Source builds work via `cargo install --git https://github.com/PedroACFerreira/ZenMap.git --locked` (Rust 1.89+).

## Everyday Commands

| What you want | Command |
| :--- | :--- |
| Ranked overview of a repository within a token budget | `zmap outline --budget 2000` |
| Signatures, types, line numbers, and doc lines of a file | `zmap outline src/engine.rs` |
| Jump straight to a symbol or `Type.method` definition | `zmap def verify_token` |
| Find real reference sites (skipping comments, strings, and tests) | `zmap refs verify_token --no-tests` |
| List incoming callers or trait/interface implementations | `zmap refs verify_token --callers` |
| Check downstream callers and tests affected by uncommitted edits | `zmap impact --git-diff` |
| Read one complete function body plus its local helper signatures | `zmap slice src/auth.rs:verify_token` |
| Check setup health, cache status, or updates | `zmap --doctor` or `zmap --update` |

Pass `--json` to any query for deterministic machine-readable output.

## Benchmarks

### Real open-source repositories

| Repository | Source files | Symbols | Cold index build | Warm `def` | Warm `outline` |
| :--- | ---: | ---: | ---: | ---: | ---: |
| [`biomejs/biome`](https://github.com/biomejs/biome) (Rust + TS/JS) | 12,357 | 134,277 | **239 ms** | **4.0 ms** | **10.6 ms** |
| [`facebook/pyrefly`](https://github.com/facebook/pyrefly) (Rust + Python) | 9,802 | 204,248 | **244 ms** | **2.2 ms** | **6.6 ms** |
| [`quickwit-oss/tantivy`](https://github.com/quickwit-oss/tantivy) (Rust) | 537 | 12,357 | **24.8 ms** | **0.63 ms** | **1.23 ms** |

### 50,000-file polyglot head-to-head (~275,000 symbols across 10 languages)

| Task | ZenMap | `ast-grep` 0.43 | Universal Ctags 6.2 | Result |
| :--- | ---: | ---: | ---: | :--- |
| Find a symbol definition (warm) | **5.6 ms** (3.6–4.8 MiB) | 325.6 ms (10.4 MiB) | 1,236 ms (164 MiB) | **58x faster than `ast-grep`, 220x vs `ctags`** |
| Full index build from scratch (16 cores) | **130 ms** (21.8–35 MiB) | n/a (no saved index) | 1,236 ms (164 MiB) | **9.5x faster, 7.5x less memory** |
| 500 parallel queries across 64 Git worktrees | **200 ms / wave** | ~81.4 s | ~79.1 s | **Shared worktree cache, 0 lock stalls** |

Measured on Linux (AMD Ryzen 9 9950X3D, NVMe). Full methodology and reproduction commands are in [docs/BENCHMARKS.md](docs/BENCHMARKS.md), or run `zmap --bench` inside any repository.

## Good to Know

- **Small projects.** On a 5-file repository, reading the file directly or running `rg` is already instant.
- **Shared method names.** ZenMap scans code structure rather than running a full compiler. When unrelated types define a method with the same bare name (`parse`, `new`, `check`), it ranks matches by graph importance and folder proximity — pass `Type.method` or `--scope Type` to narrow to one type.
- **Free-text and log search.** ZenMap indexes declarations, imports, and call sites, not arbitrary strings or log lines. Pair it with [ZenGrep (`zrg`)](https://github.com/PedroACFerreira/ZenGrep) for text and regex search.
- **Top-level folder guard.** Running `zmap` on `/`, your home directory, or similar broad system folders is refused by default so a coding agent cannot accidentally crawl your whole machine.

## How It Works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/how-it-works-dark.svg">
    <img alt="ZenMap scans 10 languages in parallel while skipping comments and strings, saves a ranked symbol graph in ~/.cache/zmap shared across Git worktrees, and answers outline, def, refs, impact, and slice queries in milliseconds." src="assets/brand/how-it-works-light.svg" width="760">
  </picture>
</p>

ZenMap scans source files across CPU cores while skipping comments, string literals, and ignored folders, extracting declarations, signatures, doc summaries, imports, and call sites without per-file memory churn. It ranks symbols by graph importance so budgeted repository maps surface core entry points ahead of leaf helpers, and stores the index in your private user cache (`~/.cache/zmap` on Unix, `%LOCALAPPDATA%\zmap` on Windows). Repeat queries memory-map only the pages they touch, verify cache integrity and file timestamps in a few milliseconds, and rebuild automatically if any cached byte is damaged. Across linked Git worktrees, unchanged files reuse a shared parsed pool so parallel agent branches only scan what they actually edited. Design details are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and on the [project site](https://pedroacferreira.github.io/ZenMap/).

## Companion Tools

- **[ZenFind (`zf` / `zfd`)](https://github.com/PedroACFerreira/ZenFind)**: Instant whole-disk file search and folder size breakdowns.
- **[ZenGrep (`zrg`)](https://github.com/PedroACFerreira/ZenGrep)**: A drop-in `ripgrep` that remembers your repo (~1 ms repeat text searches).
- **[ZenGit (`zgit`)](https://github.com/PedroACFerreira/ZenGit)**: A drop-in `git` wrapper for millisecond commit-history search (`git log -S` and `-G`).
- **[ZenTest (`ztest`)](https://github.com/PedroACFerreira/ZenTest)**: A drop-in test wrapper that keeps failures intact and folds passing test noise.

## License

Dual-licensed under the [MIT License](LICENSE-MIT) or [The Unlicense](UNLICENSE), at your option ([`COPYING`](COPYING)).
