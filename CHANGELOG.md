# Changelog

## 1.0

### Added
- Decoy (bait) files for Windows and Linux: fake browser logins, wallets, SSH and cloud keys, and Discord, Telegram and Steam sessions. Touching one stops the sandbox and raises an alert.
- Live monitoring for native Linux programs, matching what Windows already had.
- Report tab with the full process tree, highlighting flagged binaries, dropped files and `system32` changes.
- Shell and CMD inside the sandbox, for auditing before or during a run. It tells you whether you're in a live session or an offline look at the environment.
- Game icons pulled from executables (and from `.desktop` files and binaries on Linux).
- "Add to Lutris" in the game context menu, with automatic lookup of the game's stub for metadata.
- Progress and elapsed time on long operations.
- Autoclear tickbox to clear the launcher log on the next launch.
- Import your own `.ttf` / `.otf` fonts.
- Minecraft theme.
- Clearer hover explanations on the shield score.

### Changed
- capa runs multi-threaded, using half your cores. Menus load lazily.
- Faster prefix creation and launch: the bootstrap no longer waits on a hung batch file, and fixed sleeps were trimmed. `WQ_BOOTSTRAP_EARLY=0` restores the old behaviour.
- The bait folder watch starts as soon as the live watcher is ready, instead of after a fixed delay, which removes the flood of "folder listed" warnings at startup.
- YARA and ClamAV skip decoy files that are still unmodified. `YARA_SCAN_BAIT=1` and `CLAM_SCAN_BAIT=1` scan them anyway.
- The launcher prints a timing line per phase. `WQ_TIMING=0` silences it.
- Desktop alerts use normal urgency, so they respect Do Not Disturb.
- `install.sh` now installs YARA, capa and the new Python requirements. The app lists missing dependencies at the bottom of the window.

### Fixed
- YARA and ClamAV flagging the decoy files.
- The Xephyr window popping up when a sandbox or shell started.
- Negative values in the shield score explanations.
- Reports opening in physics view by default.
- Mouse wheel changing settings by accident on the Protection tab.
- Strict protection not blocking `ptrace` and cross-memory access.
- X-Ray listing decoys as dropped files instead of existing ones.
- Decoy folders producing warnings before the program had started.
- Wrong process named in bait warnings, caused by a `pgrep` per process.
