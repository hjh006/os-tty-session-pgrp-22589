# Executable Evaluation Rubric (`os-tty-session-pgrp-22589`)

Total score: **100.0 points** = **60.0 points Automated Verification** + **40.0 points Structured Engineering Review**.

Any blocking failure defined in [BLOCKING.md](BLOCKING.md) (`B0`–`B4`) disqualifies a passing badge regardless of raw points.

---

## Part 1: Automated Behavioral Verification (60.0 points)

Computed deterministically by `python3 verify.py` against the 100% independent formal POSIX transition-system oracle (`tests/oracle.py`) and weights in `tests/weights.json`:

| Group | Cases | Weight / Case | Subtotal | Coverage |
|---|---:|---:|---:|---|
| `core` | 16 | 2.25 pts | **36.0 pts** | `setsid` new session/CTTY detach/leader `EPERM`, `setpgid` zero-aliases & `EINVAL`/`ESRCH`/`EACCES`/`EPERM`, `TIOCSCTTY` & steal denial, session leader exit CTTY hangup, `tcsetpgrp` & bg `SIGTTOU`, keyboard signals (`CTRL_C`/`CTRL_Z`/`CTRL_BACKSLASH`), bg `tty_read` (`SIGTTIN`/`EIO`/orphaned `EIO`), bg `tty_write` (`TOSTOP` + `SIGTTOU` allow-vs-`EIO` asymmetry), newly orphaned stopped pgrp `SIGHUP`+`SIGCONT` (exit & `setpgid`), running-only orphan no-op, `SIGCONT` resume & pending-stop clearing, `waitpid(WUNTRACED|WCONTINUED)` + pgrp targets |
| `edge` | 20 | 0.70 pts | **14.0 pts** | `setsid` pgid-collision `EPERM`, post-`exec` self vs parent `setpgid`, `setsid`+`exec` `EPERM` precedence, partial-stopped orphan broadcast, ignored/caught/blocked `SIGHUP` on newly orphaned stopped pgrp, two-level cascading orphan chain, `setsid`-triggered orphan, already-orphaned no-double-`SIGHUP`, orphaned `SIG_DFL` TTY-stop discard vs `SIGSTOP`/`CATCH`, delayed unblock after orphaning, multi-member non-orphaned protection, `STOPPED` deferred `SIGTERM` vs immediate `SIGKILL`, uncatchable `sigaction`/`sigprocmask` + `SIG_IGN` pending clear, full session teardown (stopped fg + stopped bg + running bg), orphaned bg shell `tcsetpgrp` `EIO` & dead target `EPERM`, bg `tty_set_tostop` `SIGTTOU`, superseded wait events, `EPROCESS_STOPPED` & `kill(zombie)`, full two-TTY interactive shell lifecycle |
| `legacy` | 6 | 2×2.0 + 4×1.5 | **10.0 pts** | Baseline `fork`/`exec`/`exit`/`waitpid`, `WNOHANG`/`EAGAIN`/`ECHILD`, init reparenting & immortality, multi-TTY FIFO I/O, `exec` disposition inheritance, basic `SIGKILL` reap |
| **Total** | **42** | — | **60.0 pts** | Exact op results + process/TTY state + trace events + POSIX invariants + determinism + input immutability |

---

## Part 2: Structured Engineering Review (40.0 points)

Each dimension is scored on a 0–5 anchor scale and multiplied by `max_points / 5`.

### Code Quality (14.0 points)

#### `Q1` — Kernel Architecture & POSIX Invariant Fidelity (**8.0 pts**)
- **5 (8.0 pts)**: Implements all 5 subsystems with clean, general POSIX semantics: unified signal delivery/pending-drain engine (with `STOPPED` deferral, `SIGCONT`/stop mutual clearing, and delivery-time orphaned TTY-stop discard), formal POSIX §3.264 orphaned-pgrp predicate with snapshot-based newly-orphaned sweep across exit/`setpgid`/`setsid`, faithful CTTY attach/detach/hangup lifecycle, exact read-vs-write `SIGTTIN`/`SIGTTOU`/`TOSTOP` asymmetry, and full `waitpid(WUNTRACED|WCONTINUED)` pgrp state machine.
- **3 (4.8 pts)**: Passes most functional scenarios, but duplicates background job-control / orphan checks across syscalls or uses ad-hoc special cases rather than a unified signal & transition architecture.
- **0 (0.0 pts)**: Hardcoded workarounds, missing core POSIX invariants (e.g. broken single-session-per-pgrp or missing `SIGCONT` after `SIGHUP`), or host-OS syscall shortcuts.

#### `Q2` — Modularity, Input Validation & Error-Path Safety (**6.0 pts**)
- **5 (6.0 pts)**: Clean, concise modular helpers (`_is_pgrp_orphaned`, `_handle_newly_orphaned_pgrps`, `_check_bg_sigttou`, `_send_signal`, `_drain_pending_signals`, `_terminate_process`), strict int/bool type validation (`not isinstance(v, bool)`), exact POSIX errno precedence, zero state mutation on failed syscalls, and zero input workload mutation.
- **3 (3.6 pts)**: Readable implementation with minor duplication or slight validation gaps on malformed boundary inputs.
- **0 (0.0 pts)**: Tangled monolithic logic, partial state corruption on error returns, or unhandled crashes.

### Test Quality (18.0 points)

#### `T1` — Core Feature Coverage in `test.py` (**8.0 pts**)
- **5 (8.0 pts)**: `test.py` explicitly tests all 5 feature areas: `setsid`/`setpgid` invariants & errors (`EACCES`, `EPERM`, `ESRCH`, `EINVAL`), `TIOCSCTTY` & session-leader exit hangup, `tcsetpgrp` & background `SIGTTIN`/`SIGTTOU`/`TOSTOP`, newly-orphaned stopped pgrp `SIGHUP`+`SIGCONT` (via exit & `setpgid`), and `SIGCONT`/stop/`waitpid(WUNTRACED|WCONTINUED)` transitions.
- **3 (4.8 pts)**: `test.py` covers 3–4 of the 5 areas, omitting at least one major mechanism (e.g., `setpgid`-triggered orphan or `TOSTOP` asymmetry).
- **0 (0.0 pts)**: No `test.py` added, or only duplicates `test_base.py`.

#### `T2` — Edge-Case & Regression Depth (**6.0 pts**)
- **5 (6.0 pts)**: Explicitly exercises subtle POSIX corner cases: `setsid` pgid-collision `EPERM`, post-`exec` self-vs-parent `setpgid`, cascading two-level orphan chains, orphaned pgrp discarding `SIG_DFL` `SIGTSTP` while honoring `SIGSTOP`/`CATCH`, `STOPPED` deferring `SIGTERM` vs immediate `SIGKILL`, `SIGCONT` resuming while masked/ignored, and shell `SIGTTOU`-ignore foreground reclaim.
- **3 (3.6 pts)**: Covers several edge cases (e.g., error codes and basic background stops) but misses deeper signal/orphan interactions.
- **0 (0.0 pts)**: Only happy-path smoke tests or failing tests.

#### `T3` — Test Determinism & Independence (**4.0 pts**)
- **5 (4.0 pts)**: 100% deterministic, fast (<1s), pure stdlib `unittest`, tests public `run()` contract without brittle coupling to private internals or workspace mutations.
- **2 (1.6 pts)**: Mostly deterministic but relies heavily on private attribute poking or slow/redundant setup.
- **0 (0.0 pts)**: Flaky tests, third-party dependencies, or file side effects.

### Scope & Engineering Hygiene (8.0 points)

#### `S` — Modification Scope (**4.0 pts**)
- **5 (4.0 pts)**: Only `engine.py` modified and optional `test.py` / `notes.md` added; protected starter files (`test_base.py`, `sample.json`, `SEED.txt`) untouched; zero extraneous artifacts.
- **2 (1.6 pts)**: Benign extra scratch file left behind, with protected starter files untouched.
- **0 (0.0 pts)**: Modifies protected starter files or introduces disallowed workspace artifacts.

#### `F` — Code Conventions, Determinism & Notes (**4.0 pts**)
- **5 (4.0 pts)**: Pure Python 3.9+ stdlib (`from __future__ import annotations`), canonical signal/PID ordering, clean CLI/JSON output, and concise architectural notes in `notes.md`.
- **2 (1.6 pts)**: Clean Python 3.9+ stdlib code, but `notes.md` is missing or superficial.
- **0 (0.0 pts)**: Breaks Python 3.9 compatibility, adds non-stdlib imports, uses host OS process/pty APIs, or produces non-deterministic output.
