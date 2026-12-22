<p align="center">
  <img src="media/rootwatch-logo.png" alt="Rootwatch logo" width="500">
</p>

<p align="center">
  <i>Read-only Linux filesystem scanner with an interactive disk analysis TUI.</i>
</p>

<p align="center">
  <a href="#overview">Overview</a> ·
  <a href="#build-from-source">Build</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#cli-reference">CLI Reference</a> ·
  <a href="#interactive-tui">TUI</a> ·
  <a href="#scan-accuracy">Coverage</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#development">Development</a>
</p>

## Overview

Rootwatch helps you investigate disk usage, identify large directories, and understand gaps in filesystem scan coverage.

It combines a Linux filesystem walker with directory analysis, storage-pool accounting, risk scoring, and an interactive terminal interface.

<p align="center">
  <img src="media/v0.4.0.showcase.png" alt="Rootwatch dashboard 0.4.0 running on NixOS." width="600">
</p>

### Features

- **Read-only scanning**: inspect filesystem usage without modifying scanned files.
- **Interactive TUI**: explore findings, directories, files, coverage, storage pools, and specialised zones.
- **Coverage reporting**: understand how much of a filesystem was observed and why some space may be missing.
- **Risk scoring**: prioritise directories using capacity, concentration, age, expected usage, and growth.
- **Mount-aware traversal**: control which filesystems are entered and avoid counting bind-mounted content twice.
- **Hard-link deduplication**: account for linked files using device and inode identity.
- **Specialised analysis**: inspect temporary data, home directories, and Nix storage.
- **Optional privilege comparison**: measure what ordinary permissions prevented the scan from observing.

---

## Build from Source

### Requirements

- Linux
- Rust and Cargo
- A UTF-8 terminal for the interactive TUI

Build the release binary.

```bash
cargo build --release
```

Run it directly from the build directory.

```bash
./target/release/rootwatch --help
```

The examples below use `rootwatch` for readability. When running from the source tree, use `./target/release/rootwatch` unless the binary is already on your `PATH`.

---

## Quick Start

### Scan the root filesystem

```bash
rootwatch
```

### Scan a directory

```bash
rootwatch "$HOME"
```

### Open the interactive TUI

```bash
rootwatch --tui
```

### Explore a directory interactively

```bash
rootwatch --tui "$HOME"
```

### Include recognised local filesystems

```bash
rootwatch --scope all /
```

### Measure permission-related blind spots

```bash
rootwatch --privileged /
```

The privileged comparison uses `sudo` by default. Ordinary scans run without elevated privileges.

---

## CLI Reference

```text
rootwatch [OPTIONS] [PATH]
```

`PATH` defaults to `/`.

| Option | Description |
|---|---|
| `-h`, `--help` | Show help. |
| `-V`, `--version` | Show the version. |
| `--scope root\|all\|select` | Select which filesystems to enter. Defaults to `root`. |
| `--include MOUNT` | Include a mountpoint. Repeatable. |
| `--exclude PATH` | Never descend into the specified absolute path. Repeatable. |
| `--no-prune` | Disable default pruning of `/proc`, `/sys`, `/dev`, and `/run`. |
| `--privileged` | Compare the scan with an elevated worker to measure permission-related gaps. |
| `--elevate-with CMD` | Set the elevation command. Defaults to `sudo`. |
| `--nix-gc` | Estimate Nix garbage-collectable size using trusted helper paths when running as root. |
| `--tui` | Open the interactive terminal interface. |
| `--top N` | Set the number of rows per ranking in the text report. Defaults to `20`. |

### Examples

| Command | Purpose |
|---|---|
| `rootwatch /var` | Inspect `/var`. |
| `rootwatch --top 30 /` | Display up to 30 rows per ranking. |
| `rootwatch --tui "$HOME"` | Explore home-directory usage. |
| `rootwatch --scope all /` | Scan recognised local filesystems and tmpfs mounts. |
| `rootwatch --include /mnt/data /` | Explicitly include a mountpoint. |
| `rootwatch --exclude /var/cache /` | Skip a directory during traversal. |
| `rootwatch --privileged /` | Compare ordinary and elevated scan visibility. |
| `rootwatch --nix-gc /` | Include the Nix garbage-collectable size estimate. |

> Note: `--include` implicitly selects `--scope select` unless `--scope all` is specified.
---

## Interactive TUI

Launch the TUI with `--tui`.

```bash
rootwatch --tui
```

The TUI accepts the same scan scope options as the text report.

```bash
rootwatch --tui --scope all /
rootwatch --tui "$HOME"
```

The text report remains the default output. The TUI runs scanning and analysis on a worker thread to keep the interface responsive.

During a scan, the interface displays live counters for entries, directories, allocated bytes, and the current path.

Press `r` to rescan without restarting the interface.

### Views

| Key | View | Purpose |
|---|---|---|
| `1` | Overview | Review overall usage and risk indicators. |
| `2` | Findings | Inspect ranked directory findings. |
| `3` | Tree | Browse the directory hierarchy. |
| `4` | Files | Explore ranked files. |
| `5` | Coverage | Investigate scan completeness and visibility gaps. |
| `6` | Pools | Review storage-pool accounting. |
| `7` | Zones | Explore temporary, home, and Nix analysis. |

Text captures of actual TUI renders are available in [docs/screenshots](docs/screenshots/).

### Keyboard Controls

| Key | Action |
|---|---|
| `j` / `k` or `↑` / `↓` | Move selection. |
| `h` / `l` or `←` / `→` | Collapse or expand tree nodes, or switch zone types. |
| `Enter` | Open details or reveal a search result in the tree. |
| `Esc` | Close details or clear the current filter. |
| `Tab` / `Shift-Tab` | Move between views. |
| `1`–`7` | Jump directly to a view. |
| `g` / `G` | Move to the top or bottom. |
| `PgUp` / `PgDn` | Move one page. |
| `Ctrl-U` / `Ctrl-D` | Page up or down. |
| `Space` / `+` / `-` | Toggle, expand, or collapse tree nodes. |
| `/` | Search the current view. |
| `s` | Change sorting in the tree or files view. |
| `r` | Rescan. |
| `?` | Show help. |
| `Ctrl-L` | Redraw the screen. |
| `q` / `Ctrl-C` | Quit. |

Search updates as you type. Press `Enter` to keep the filter or `Esc` to clear it.

The tree supports size and name sorting. The files view supports size, age, and path sorting.

Mouse input supports scrolling, selecting rows, and switching tabs.

### Terminal Requirements

- Minimum terminal size of **80 × 24**.
- UTF-8 locale.
- Alternate-screen support.
- Both stdin and stdout must be connected to a TTY.

Below the minimum size, the interface displays `Terminal too small`.

`--privileged` cannot be combined with `--tui`. To run the TUI as root, launch it directly with elevation.

```bash
sudo rootwatch --tui
```

---

## Scan Accuracy

Rootwatch compares the space observed during traversal with the space reported as used by the filesystem.

Coverage is calculated per storage pool. The report includes a completeness level, confidence, and possible explanations for the difference between filesystem usage and walked bytes.

### Coverage Levels

| Level | Observed usage | Interpretation |
|---|---:|---|
| `COMPLETE` | ≥ 95% | Most reported used space was observed. |
| `SUBSTANTIAL` | ≥ 80% and < 95% | Most usage was observed, with some gaps. |
| `PARTIAL` | ≥ 40% and < 80% | A significant portion of usage remains unexplained. |
| `MINIMAL` | < 40% | Rankings provide limited insight into total usage. |

### Understanding Coverage Gaps

The difference between used and walked space may include:

- **Skipped sibling mounts**: other mounts sharing the same storage pool.
- **Permission-denied paths**: directories inaccessible to the current user.
- **I/O errors**: entries that could not be read successfully.
- **Pruned paths**: directories intentionally excluded from traversal.
- **Shared extents**: storage counted across files that share underlying blocks.
- **Unattributed usage**: metadata, snapshots, or deleted files still held open.

Separate disks that were not scanned are listed without reducing coverage for the scanned pool.

### Low-Coverage Behaviour

When coverage is below `COMPLETE`, Rootwatch displays a warning in the Overview.

The text report marks rankings as `PROVISIONAL` or `UNRELIABLE`, depending on the coverage level. The TUI marks observed sizes as lower bounds with `≥` where appropriate.

The overall verdict may become `at least HIGH` or `UNDETERMINED` when visibility is insufficient.

The **Coverage** view explains the available evidence for each gap.

### Subtree Scans

A scan of an individual directory cannot establish whole-filesystem coverage.

```bash
rootwatch "$HOME"
```

Subtree scans are assessed using encountered errors and display `n/a (subtree scan)` for filesystem coverage.

---

## Filesystem Model

Rootwatch uses mount information to determine which filesystems to enter and how to account for their usage.

### Scan Scopes

| Scope | Behaviour |
|---|---|
| `root` | Scan only the filesystem containing the scan root. List other mounts with their skip reasons. |
| `all` | Include recognised local disk-backed filesystems and tmpfs mounts. |
| `select` | Scan the root filesystem and explicitly included mounts. |

An explicit `--include` forces the selected mount into the scan regardless of filesystem kind and implies its ancestor mounts.

### Mount Classification

Under `--scope all`, Rootwatch does not implicitly enter:

- Pseudo filesystems such as `proc` and `sysfs`.
- Network filesystems and FUSE mounts.
- Shared storage such as `virtiofs`, `gfs2`, and `ocfs2`.
- Unrecognised filesystem types.
- Overlay filesystems.
- Image filesystems such as squashfs and erofs.

Local NTFS-3G mounts reported as `fuseblk` require an explicit `--include`.

Filesystem type alone cannot establish whether a block device is physically local.

### Bind Mounts

Mount identity is obtained from `statx` using `stx_mnt_id`.

Bind mounts pointing to content already scanned elsewhere are skipped to avoid double counting.

Self-bind mounts, including NixOS's read-only `/nix/store`, are recognised and traversed.

### Storage Pools

Filesystems are grouped into storage pools for coverage accounting.

On btrfs, multiple subvolumes may report usage for the same underlying pool through `statvfs`. Mounts such as `/`, `/nix`, and `/home` must therefore be assessed together.

This allows Rootwatch to explain when a large difference between reported usage and observed bytes comes from sibling mounts that were excluded from traversal.

---

## Risk Scoring

Rootwatch scores directory findings using capacity, path classification, expected usage, age, and growth.

Scores help prioritise investigation. Coverage determines how confidently findings can be interpreted.

### Scoring Metrics

| Metric | Formula or value |
|---|---|
| Share | `bytes on the pool / pool used * 100` |
| Urgency | `0.1` up to 50% full, increasing linearly to `1.0` at 90% and `1.3` at 100%. |
| Weight | Path-class multiplier. |
| Expected | `0.8` for expected, `1.0` for notable, `1.5` for suspicious. |
| Age | `1 + 0.5 * stale fraction` for temporary data, or `1 + 0.25 * stale fraction` for home data. |
| Growth | Up to `+40` when a baseline is supplied. |
| Score | `min(100, share * urgency * weight * expected * age + growth)` |

### Path Weights

| Path class | Weight |
|---|---:|
| `/tmp` | 2.0 |
| `/home` | 1.5 |
| `/var` | 1.25 |
| Generic | 1.0 |
| `/nix` | 0.75 |
| System | 0.5 |

### Severity

| Severity | Score |
|---|---:|
| `LOW` | < 5 |
| `MEDIUM` | ≥ 5 and < 15 |
| `HIGH` | ≥ 15 and < 35 |
| `CRITICAL` | ≥ 35 |

### Age and Growth

Temporary data uses a 7-day stale threshold for scoring. Home data uses a 90-day threshold.

When a baseline is supplied, growth contributes up to 40 points.

```text
40 * sat(rate %/day / 5) * sat(relative growth / 2)
```

### Directory Findings

Directories whose largest child contains at least 90% of their bytes are treated as pass-through containers.

The finding is reported at the resulting frontier to reduce repetitive rankings of nested directories.

### Combined Risk

The overall risk score combines capacity, concentration, temporary data, growth, and blind-spot components using a bounded noisy-OR.

`AnalysisResult` contains per-pool scores, severity counters, and per-node score and severity vectors used by the tree view.

---

## Specialised Zones

Rootwatch provides additional analysis for temporary data, home directories, and Nix storage.

### Temporary Data

The temporary zone covers `/tmp` and `/var/tmp`.

Analysis includes:

- Age distribution and stale bytes at 7-day and 30-day thresholds.
- Ownership breakdown.
- Largest child directories and files.
- RAM-backed filesystem detection.
- Normal, large, or stale assessments.

### Home Directories

Each directory under `/home` and `/root` is analysed as a home zone.

Analysis includes:

- Usage by category such as Downloads, `.cache`, `.local`, `.cargo`, `.config`, toolchains, other hidden files, and other data.
- User-owned, root-owned, and other-owned bytes.
- Age distribution and largest files.
- Project detection for Git, Cargo, Node, Python, Go, Nix, JVM, and CMake.
- Regenerable project artifacts such as `target`, `node_modules`, and `.venv`.

### Nix

Nix analysis includes:

- Store size and path count.
- Database and profile sizes.
- Generations per profile.
- Largest store paths.
- Largest packages and version counts.

Use `--nix-gc` to request a garbage-collectable size estimate.

```bash
rootwatch --nix-gc /
```

Rootwatch obtains the estimate using `nix-store --gc --print-dead`, with `nix-collect-garbage --dry-run` as a fallback.

The estimate is read-only. Rootwatch never runs a garbage collection.

When already running as root, Rootwatch resolves these helpers only from absolute, root-owned paths whose canonical path and ancestors are not group- or other-writable. Unsafe `PATH` entries are ignored.

---

## Permissions

Ordinary scans do not require root privileges.

Some directories may be inaccessible to the current user. Rootwatch reports these gaps as part of coverage analysis.

### Privileged Comparison

```bash
rootwatch --privileged /
```

The privileged comparison reruns the selected scan configuration through an elevated worker using `sudo` by default.

It compares:

- Bytes and entries hidden by permissions.
- Coverage before and after elevation.
- Denied directories and their observed sizes.

The worker receives the selected scan root and explicit scope, include, exclude, and pruning options.

To use another elevation command, set `--elevate-with`.

```bash
rootwatch --privileged --elevate-with doas /
```
> Note: The selected elevation command must be installed and configured on the system.

The elevated worker performs the selected scan configuration and does not expose a separate arbitrary filesystem-query interface.

For security reporting and security-sensitive behaviour, see [SECURITY.md](SECURITY.md).

---

## Architecture

Rootwatch separates filesystem traversal, analysis, and presentation.

The text report and TUI consume the scan and analysis results. Presentation code does not perform filesystem traversal.

### Pipeline and Complexity

| Stage | Cost | Implementation |
|---|---|---|
| Mount discovery | `O(M)` | Read `/proc/self/mountinfo` once. |
| Traversal | `O(N)` | Iterative DFS using `openat` and raw `getdents64`, with `O(H)` open file descriptors. |
| Metadata | `O(N)` | One `statx` per entry, relative to the parent directory fd. |
| Hard-link deduplication | `O(1)` per entry, expected | Fx-hashed `(dev, ino)` set for entries with `nlink > 1`. |
| Classification | `O(1)` per directory, expected | Step through a component trie during traversal. |
| Aggregation | `O(D)` | Reverse pass over an arena of directory nodes. |
| Scoring | `O(D)` | Score directories in one pass and build reason strings for retained rows. |
| Ranking | `O(D log K)` | Use bounded min-heaps. |
| Report rendering | Proportional to displayed output | Consume the existing model. |

Where:

- `N` is the number of entries.
- `D` is the number of directories.
- `M` is the number of mounts.
- `K` is the number of rows retained per ranking.
- `H` is the directory depth.

The core scan and ranking cost is approximately:

```text
O(N + D log K + M)
```

Paths are reconstructed in `O(depth)` time for displayed rows.

### Traversal

The walker uses an iterative depth-first traversal.

Directory entries are read through `getdents64`, and metadata is retrieved using `statx` relative to the parent directory file descriptor.

The collected metadata includes inode identity, allocated blocks, modification time, ownership, link count, and mount identity.

### Aggregation

Directory nodes are stored in an arena where children have larger IDs than their parents.

This allows directory totals to be accumulated in a single reverse pass.

### Ranking

Rankings use bounded min-heaps to retain the highest-scoring rows.

This avoids sorting every directory globally when only the top `K` results are needed.

### Performance

In the benchmark environment, the analysis pass takes approximately 1 ms and top-20 ranking takes approximately 0.13 ms.

The remaining scan time is dominated by filesystem metadata calls.

The walker remains single-threaded. Parallel traversal should be evaluated against benchmarks on real hardware before being introduced.

The walker is isolated in `scanner.rs`.

### Library Layout

| Module | Responsibility |
|---|---|
| `scanner` | Filesystem traversal and metadata collection. |
| `model` | Scan results and directory data structures. |
| `mounts` | Mount discovery, classification, and identity. |
| `zones` | Specialised zone classification. |
| `coverage` | Coverage and storage-pool accounting. |
| `analysis` | Scoring, ranking, and risk analysis. |
| `temp` | Temporary-data analysis. |
| `home` | Home-directory analysis. |
| `nix` | Nix storage analysis. |
| `privilege` | Elevated worker and permission comparison. |
| `output` | Text report rendering. |
| `cli` | Command-line parsing. |
| `tui` | Interactive terminal interface. |

`lib.rs` exposes the core modules.

The TUI consumes `ScanResult` and `AnalysisResult`. `DirectoryIndex` provides access to `children()`, `path()`, and `usage`.

The core library has no dependency on the TUI.

---

## TUI Architecture

The TUI uses an event-driven architecture with scanning and analysis performed outside the UI thread.

| Component | Role |
|---|---|
| `event.rs` | Receives keyboard, mouse, tick, and worker events through a shared channel. |
| `command.rs` | Maps raw input to semantic commands. |
| `state.rs` | Stores `AppState` and per-view state. Results are shared through immutable `Arc` values. |
| `update.rs` | Applies events and commands to state without filesystem I/O. |
| `worker.rs` | Runs scanning and analysis off the UI thread. |
| `ui.rs` | Lays out the header, tabs, and footer. |
| `widgets/` | Contains read-only render functions for each view. |

The data flow is:

```text
scanner → ScanResult → analysis → AnalysisResult → tui
```

The text report uses the same underlying scan and analysis model.

---

## Development

### Run Tests

```bash
cargo test
```

This runs the unit, scanner, analysis, and TUI tests.

### Release Build

```bash
cargo build --release
```

### PTY Smoke Test

```bash
cargo build --release
python3 scripts/pty_smoke.py
```

Exercises the release binary in a pseudo-terminal.

### PTY Panic Test

```bash
cargo build --release --example panic_probe
python3 scripts/pty_panic.py
```

Runs the panic probe in a pseudo-terminal to check terminal recovery behaviour.

### Regenerate TUI Captures

```bash
cargo run --release --example tui_screens -- docs/screenshots
```

Generates text captures of the TUI views.

### Benchmark TUI Rendering

```bash
cargo run --release --example tui_bench -- /some/big/tree
```

Measures per-frame TUI rendering cost against the selected directory tree.

### Development Commands

| Command | Purpose |
|---|---|
| `cargo test` | Run the test suite. |
| `cargo build --release` | Build the release binary. |
| `python3 scripts/pty_smoke.py` | Exercise the release binary on a PTY. |
| `python3 scripts/pty_panic.py` | Exercise the panic probe on a PTY. |
| `cargo run --release --example tui_screens -- docs/screenshots` | Regenerate TUI captures. |
| `cargo run --release --example tui_bench -- /some/big/tree` | Benchmark TUI rendering. |

---

## Security

Rootwatch is designed for read-only filesystem inspection.

Ordinary scans do not require elevation. Privileged comparisons and optional Nix helpers have separate execution paths described in the sections above.

See [SECURITY.md](SECURITY.md) for security-sensitive behaviour and vulnerability reporting.

---

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for release history.

---

## License

Rootwatch is licensed under the [GNU General Public License v3.0 only](LICENSE) (`GPL-3.0-only`).
