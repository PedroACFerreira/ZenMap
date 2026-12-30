# ZenMap Benchmarks (`zmap` v0.1.0)

All measurements below were captured on real filesystem trees with release builds (`lto = "fat"`, `codegen-units = 1`, `panic = "abort"`), `hyperfine`, and `/usr/bin/time -v` (peak resident set size, user CPU, and kernel CPU).

## Test Environment

- **CPU:** AMD Ryzen 9 9950X3D (16 cores / 32 threads, `AVX-512BW` active)
- **Storage:** NVMe Btrfs (`TMPDIR` on NVMe, never RAM `tmpfs`)
- **OS:** Linux `x86_64`
- **Binaries compared:**
  - `zmap 0.1.0` (`x86_64-unknown-linux-gnu`, `1.3 MiB` stripped; `x86_64-unknown-linux-musl` static-pie, `1.4 MiB` stripped)
  - `ast-grep 0.43.0`
  - Universal Ctags `6.2.0` (`ctags -R` + `readtags`)

---

## 1. 50,000-File Polyglot Monorepo (`~275,000` Symbols, 10 Languages)

Synthetic monorepo spanning Rust, TypeScript/TSX, JavaScript/JSX, Python, Go, C, C++, Java, Solidity, and SQL (`50,000` source files across `500` directories, `~275,000` declarations, cross-module imports and call edges):

| Workload | Tool | Wall Time | Total CPU | Peak RSS | Notes |
| --- | --- | --- | --- | --- | --- |
| **Cold 50k index build (16t)** | `zmap` (`gnu` / `musl`) | **`130–160 ms`** | **`0.47 s`** | **`21.8–35.0 MiB`** | Multi-level BFS parallel walk + streamed `DiskRef`s |
| **Cold 50k tags build** | Universal Ctags `6.2.0` | `1,236.2 ms` | `1.23 s` | `163.6 MiB` | Flat `tags` file only (no call graph, no PageRank) |
| **Warm `def` lookup (50k files)** | `zmap def` | **`5.6 ms`** (min `4.5 ms`) | **`0.04 s`** | **`3.6–4.8 MiB`** | L1-deduplicated leaf `fstatat` + 4 KiB page MAC |
| **Structural AST search** | `ast-grep` `0.43.0` | `325.6 ms` | `4.25 s` | `10.4 MiB` | Full parallel parse per invocation (`58x` slower) |
| **Warm `outline --budget 1500`** | `zmap outline` | **`9.1 ms`** (min `7.7 ms`) | **`0.04 s`** | **`4.6 MiB`** | Deferred `str_span` path load after `O(N)` selection |
| **Warm `impact --depth 3`** | `zmap impact` | **`6.8 ms`** | **`0.04 s`** | **`4.6 MiB`** | 3-hop transitive caller graph |

### Key takeaways

1. **Even cold-vs-cold**, `zmap` builds a complete structural graph (declarations + signatures + cross-file call graph + PageRank + authenticated binary cache) **`9.5x` faster** than Universal Ctags builds a flat `tags` file (`130 ms` vs `1,236.2 ms`) while using up to **`7.5x` less RAM**.
2. **On warm 50,000-file queries**, `zmap def` verifies all 50,526 paths and answers in **`5.6 ms`** (`58x` faster than `ast-grep` and `220x` faster than rebuilding `ctags`), and under **`0.25 ms`** at **`1.8–2.0 MiB` RSS** on medium repositories (verified live on Debian 9 Stretch and Alpine Linux).

---

## 2. Massive Agent Swarm Benchmark (500 Processes x 64 Git Worktrees)

When 250-to-500 parallel coding-agent processes query 64 linked `git worktree` checkouts simultaneously (including mid-flight branch mutations and active `--telemetry on` ledger writes):

| Scenario | Wall Time | Outcome & Contention |
| --- | --- | --- |
| **Wave 1: 250 simultaneous cold processes across 64 linked worktrees** | **`200.2 ms` total** (`0.8 ms` amortized/process) | `0` failures, `27,600` cross-worktree pool hits, singleflight per-worktree build |
| **Wave 2: 32 worktrees mutated + 250 simultaneous incremental/warm processes** | **`208.8 ms` total** (`0.8 ms` amortized/process) | `0` failures, `0` leaked `.tmp` files, `0` `--verify` errors, intact `pwrite` ledger |

---

## 3. Reproducing Locally

```sh
# Build stripped release binaries
cargo build --release --locked
cargo build --release --locked --target x86_64-unknown-linux-musl

# Measure cold build + warm query on any large repository
zmap --cache clear
/usr/bin/time -v zmap outline --budget 2000 /path/to/repo >/dev/null
hyperfine --warmup 3 'zmap def main' 'zmap outline src/main.rs'
zmap --bench -C /path/to/repo
```
