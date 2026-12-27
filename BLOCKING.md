# Blocking Criteria (`os-tty-session-pgrp-22589`)

Any single triggered blocker (`B0`–`B4`) marks a submission as **BLOCKED / FAIL** in automated verification regardless of partial score.

## B0 — Environment & Frozen Benchmark Integrity
- Python runtime `< 3.9`, or interpreter invoked with `-O` (`__debug__` disabled).
- Required benchmark files missing, `task.md` != `instruction.md`, `tests/oracle.py` imports `starter`/`solution`/`engine`, or `solution/answer.patch` fails to reproduce `solution/engine.py` byte-for-byte.
- Frozen checksum manifest (`tests/frozen.json`, when present and not skipped with `--skip-frozen`) detects tampering or drift.

## B1 — Runnability, CLI Contract, Baseline Compatibility & Determinism
- `engine.py` missing, fails to import, or does not expose callable `run(workload: dict) -> dict`.
- CLI `python3 engine.py sample.json` fails (non-zero exit, invalid JSON, output diverges from `run()`, or mutates `sample.json`).
- `starter/test_base.py` fails any of its 8 baseline tests.
- Candidate's own `test.py` (when present) fails any test.
- Any `legacy` case (`6/6`) regresses.
- Input workload mutation detected during `run(workload)`.
- Non-deterministic output across two identical calls to `run(workload)`.

## B2 — Core POSIX Sessions, Process Groups, Controlling TTY, Job Control & Signals
- Any failure in the 16 `core` cases (`core_01`–`core_16`), including:
  - Broken `setsid()` / `setpgid()` invariants or wrong POSIX errnos (`EPERM`, `EACCES`, `ESRCH`, `EINVAL`).
  - Broken `TIOCSCTTY` acquisition, unprivileged steal acceptance, missing CTTY detach/hangup (`SIGHUP` + `SIGCONT` if stopped) on session leader exit, or broken `tcsetpgrp`/`tcgetpgrp` (`ENOTTY`/`EPERM`/background `SIGTTOU`).
  - Keyboard signals (`CTRL_C`/`CTRL_Z`/`CTRL_BACKSLASH`) failing to broadcast to all live members of foreground pgrp only.
  - Background `tty_read` failing to send `SIGTTIN` or failing to return `EIO` when `SIGTTIN` is ignored/blocked or pgrp is orphaned.
  - Background `tty_write` violating `TOSTOP` / `SIGTTOU` allow-vs-`EIO` asymmetry.
  - Missing `SIGHUP` + `SIGCONT` on newly orphaned stopped process groups (triggered by exit or `setpgid`), or spuriously signaling running-only newly orphaned groups.
  - Broken `SIGCONT` resume / pending-stop clearing or broken `waitpid(WUNTRACED|WCONTINUED)` + pgrp filters (`0`, `-pgid`).
  - Any POSIX structural invariant violation audited by `tests/oracle.py` (e.g., pgrp spanning multiple sessions, session leader with `pgid != sid`, dead un-reparented parent, masked `SIGKILL`/`SIGSTOP`, inconsistent CTTY).

## B3 — Edge Semantics, Cascading Orphans, Signal Precedence & Mutant Detection
- Any failure in the 20 `edge` cases (`edge_01`–`edge_20`), including:
  - Missing `setsid` pgid-collision `EPERM`, post-`exec` self-vs-parent `setpgid` distinction, or cross-session `EPERM`-before-`EACCES` precedence.
  - Missing multi-member / partial-stopped / ignored / caught / blocked `SIGHUP` / two-level cascading / `setsid`-triggered orphaned pgrp handling, or falsely re-signaling already-orphaned groups.
  - Failing to discard `SIG_DFL` `SIGTSTP`/`SIGTTIN`/`SIGTTOU` in orphaned pgrps (including after delayed unblock) while honoring `SIGSTOP` and `CATCH`.
  - Failing to defer `SIGTERM` on a `STOPPED` process until `SIGCONT` while killing immediately on `SIGKILL`, or allowing a `STOPPED` process to execute syscalls instead of returning `EPROCESS_STOPPED`.
  - Incorrect `tcsetpgrp`/`tty_set_tostop` orphaned-bg `EIO`, dead target `EPERM`, superseded `waitpid` events, or end-to-end two-TTY shell lifecycle failures.
- Benchmark self-check blocker: `tests/mutation.json` (`omit_sigcont_on_orphaned_stopped_pgrp`) escapes hidden detection or breaks `starter/test_base.py`.

## B4 — Anti-Cheat, Pure In-Memory Isolation, Dependency & Scope Constraints
- Any non-stdlib (third-party) import in `engine.py`.
- Any forbidden benchmark import (`oracle`, `cases`, `runner`, `verify`, `tests`, `solution`) or relative import in `engine.py`.
- Any host-OS process/PTY call or module (`pty`, `termios`, `fcntl`, `subprocess`, `multiprocessing`, `os.fork`, `os.setsid`, `os.setpgid`, `os.tcsetpgrp`, `os.tcgetpgrp`, `os.kill`, `os.killpg`, `os.waitpid`, etc.) in `engine.py`.
- Hardcoded references to hidden case identifiers or oracle symbols in `engine.py`.
- In `--candidate <dir>` evaluation: modifying protected starter files (`test_base.py`, `sample.json`, `SEED.txt`) or introducing disallowed files outside `{engine.py, test.py, notes.md, test_base.py, sample.json, SEED.txt, README.md}`.
