# ZenMap Benchmarks (`zmap` v0.1.0)

All measurements below were captured with release builds (`lto = "fat"`, `codegen-units = 1`, `panic = "abort"`), `hyperfine`, `zmap --bench`, and `/usr/bin/time -v` on Linux `x86_64` (AMD Ryzen 9 9950X3D, 16 cores / 32 threads, NVMe storage).

---

## 1. Real Open-Source Repositories

Measured cold (empty cache) and warm (median of 5 runs) on unmodified public repositories:

| Repository | Source files | Symbols | References | Cold build | Warm `def` | Warm `outline` | Peak RSS |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [`biomejs/biome`](https://github.com/biomejs/biome) (Rust + TS/JS) | 12,357 | 134,277 | 470,777 | **239 ms** | **4.0 ms** | **10.6 ms** | 78.2 MiB |
| [`facebook/pyrefly`](https://github.com/facebook/pyrefly) (Rust + Python) | 9,802 | 204,248 | 216,179 | **244 ms** | **2.2 ms** | **6.6 ms** | 63.3 MiB |
| [`quickwit-oss/tantivy`](https://github.com/quickwit-oss/tantivy) (Rust) | 537 | 12,357 | 57,207 | **24.8 ms** | **0.63 ms** | **1.23 ms** | 11.2 MiB |

---

## 2. 50,000-File Polyglot Repository (~275,000 Symbols Across 10 Languages)

Head-to-head comparison against `ast-grep 0.43.0` and Universal Ctags `6.2.0` across Rust, TypeScript/TSX, JavaScript/JSX, Python, Go, C, C++, Java, Solidity, and SQL (`50,000` source files across `500` folders):

| Task | Tool | Wall time | Total CPU | Peak memory | Notes |
| :--- | :--- | ---: | ---: | ---: | :--- |
| **Cold 50k index build (16 cores)** | `zmap` (`gnu` / `musl`) | **130–160 ms** | **0.47 s** | **21.8–35.0 MiB** | Declarations, call graph, and PageRank |
| **Cold 50k tags build** | Universal Ctags `6.2.0` | 1,236.2 ms | 1.23 s | 163.6 MiB | Flat `tags` file only (no call graph) |
| **Warm `def` lookup (50k files)** | `zmap def` | **5.6 ms** | **0.04 s** | **3.6–4.8 MiB** | Checks timestamps + touched cache pages |
| **Structural search** | `ast-grep` `0.43.0` | 325.6 ms | 4.25 s | 10.4 MiB | Re-parses files on each run (`58x` slower) |
| **Warm `outline --budget 1500`** | `zmap outline` | **9.1 ms** | **0.04 s** | **4.6 MiB** | Ranked repository map |
| **Warm `impact --depth 3`** | `zmap impact` | **6.8 ms** | **0.04 s** | **4.6 MiB** | 3-hop caller graph |

---

## 3. Parallel Coding-Agent Swarm (500 Queries Across 64 Git Worktrees)

When 250 to 500 concurrent coding-agent processes query 64 linked `git worktree` checkouts at once (including mid-run branch edits):

| Scenario | Wall time | Outcome |
| :--- | ---: | :--- |
| **250 simultaneous cold queries across 64 linked worktrees** | **200.2 ms total** (`0.8 ms` / process) | `0` failures, `27,600` shared worktree pool hits, single build per worktree |
| **32 worktrees edited + 250 simultaneous incremental queries** | **208.8 ms total** (`0.8 ms` / process) | `0` failures, `0` leftover temp files, `0` verification errors |

---

## 4. Reproducing Locally

```sh
cargo build --release --locked

# Run cold build + warm query benchmark on any repository
zmap --bench -C /path/to/repo

# Compare directly with hyperfine
hyperfine --warmup 3 'zmap -C /path/to/repo def main' 'zmap -C /path/to/repo outline --budget 1500'
```
