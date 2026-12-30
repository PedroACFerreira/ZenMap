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

| Workload | Tool | Wall Time | User CPU | Kernel CPU | Peak RSS | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| **Cold 50k index build** | `zmap` (`musl` static) | **`150 ms`** | `1.12 s` | **`0.19 s`** | **`21.8 MiB`** | Full graph + PageRank + 4 KiB MAC index |
| **Cold 50k index build** | `zmap` (`gnu`) | **`160 ms`** | `1.18 s` | `0.21 s` | **`25.8 MiB`** | Zero per-file heap allocations |
| **Cold 50k tags build** | Universal Ctags `6.2.0` | `1,236.2 ms` | `1.19 s` | `0.04 s` | `163.6 MiB` | Flat `tags` file only (no call graph, no PageRank) |
| **Warm `def` lookup** | `zmap def` (`musl` static) | **`8.6 ms`** | `0.00 s` | `0.00 s` | **`3.6 MiB`** | Zero-copy mmap + page MAC check |
| **Warm `def` lookup** | `zmap def` (`gnu`) | **`8.6 ms`** | `0.00 s` | `0.00 s` | **`5.3 MiB`** | Zero-copy mmap + page MAC check |
| **Structural AST search** | `ast-grep` `0.43.0` | `325.6 ms` | `3.84 s` | `0.41 s` | `10.4 MiB` | Full parallel parse per invocation |
| **Warm `outline <file>`** | `zmap outline` | **`6.4 ms`** | `0.00 s` | `0.00 s` | **`3.6 MiB`** | Signatures + spans + 1-line docs (`~6-10x` fewer tokens than raw file) |
| **Warm `impact --depth 3`** | `zmap impact` | **`9.1 ms`** | `0.00 s` | `0.00 s` | **`4.1 MiB`** | 3-hop transitive caller graph |
| **Warm `outline --budget 2000`** | `zmap outline` | **`9.4 ms`** | `0.00 s` | `0.00 s` | **`4.4 MiB`** | Top PageRank symbols across all 50,000 files |

### Key takeaways

1. **Even cold-vs-cold**, `zmap` builds a richer index (declarations + signatures + cross-file call graph + PageRank + authenticated binary cache) **`8.2x` faster** than Universal Ctags builds a flat `tags` file (`150 ms` vs `1,236.2 ms`) while using **`6.3x` to `7.5x` less RAM** (`21.8-25.8 MiB` vs `163.6 MiB`).
2. **On warm agent queries**, `zmap def` answers in **`8.6 ms`** (`38x` faster than `ast-grep` and `144x` faster than rebuilding `ctags`), using **`3.6 MiB` RSS** on the static `musl` build. If you already maintain a fresh pre-built `tags` file manually, `readtags` binary-searches flat definitions in a few milliseconds too, whereas `zmap` keeps freshness automatic and adds `outline`, `refs --callers/--impls`, `impact --git-diff`, `slice`, and budgeted PageRank repo maps.

---

## 2. Massive Agent Swarm Benchmark (100 Processes x 32 Git Worktrees)

When 100 parallel coding-agent processes query 32 linked `git worktree` checkouts simultaneously:

| Scenario | Wall Time (100 invocations) | Total CPU (`user + sys`) | Cache / Lock Behavior |
| --- | --- | --- | --- |
| **Cold first worktree -> 31 linked worktrees** | `~28 ms` per linked worktree | `< 0.03 s` per worktree | Reuses immutable `.pool.base`; parses only modified branch files |
| **100 concurrent warm `zmap` processes across 32 worktrees** | **`115 ms` total** (`~1.15 ms` amortized) | **`0.14 s` total** (`0.08 s` user + `0.06 s` sys) | `0` pool rewrites (`new_records == 0`), `0` flock stalls, `0` corrupt reads |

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
