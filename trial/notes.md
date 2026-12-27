# Engineering Notes — `os-tty-session-pgrp-22589`

## Summary of Changes
Implemented the full in-memory POSIX.1-2017 teaching-kernel simulator in [engine.py](engine.py) using only Python 3.9+ standard library modules (`copy`, `dataclasses`, `json`, `pathlib`, `sys`, `typing`) with zero host-OS process, signal, or PTY syscalls.

### Key Subsystems Implemented
1. **Sessions & Process Groups (`op_setsid`, `op_setpgid`)**
   - `setsid` enforces `EPERM` for both process group leaders (`pgid == pid`) and non-leaders whose PID is still held as another live process's `pgid`, detaches `ctty` without altering the old session's TTY, and runs the newly-orphaned stopped pgrp sweep.
   - `setpgid` enforces exact POSIX errno precedence (`ESRCH`/`EPROCESS_STOPPED` -> `EINVAL` -> `ESRCH` for missing/zombie/non-child -> `EPERM` cross-session -> `EACCES` post-`exec` child -> `EPERM` session leader -> `EPERM` invalid/cross-session target `pgid`), supports zero aliases, and sweeps newly orphaned stopped groups when `pgid` changes.
2. **Controlling Terminal & Job Control (`op_tiocsctty`, `op_tcgetpgrp`, `op_tcsetpgrp`, `op_tty_set_tostop`, `op_tty_read`, `op_tty_write`, `op_tty_input`)**
   - `tiocsctty` restricts acquisition to session leaders without an existing CTTY on unowned TTYs (idempotent when already owning the same TTY; unprivileged `steal=True` denied with `EPERM`).
   - Shared `_check_bg_sigttou` gate enforces background `SIGTTOU` semantics on `tcsetpgrp` (before target `pgid` `EPERM`), `tty_set_tostop`, and `tty_write` (when `tostop` is enabled): proceeds when `SIGTTOU` is ignored or blocked, returns `EIO` when orphaned, otherwise signals the whole pgrp and returns `EINTR`.
   - `tty_read` enforces background `SIGTTIN` asymmetry: returns `EIO` when `SIGTTIN` is ignored, blocked, or the caller's pgrp is orphaned; otherwise signals the pgrp and returns `EINTR` without consuming input.
   - `tty_input` delivers `CTRL_C` (`SIGINT`), `CTRL_Z` (`SIGTSTP`), and `CTRL_BACKSLASH` (`SIGQUIT`) to the foreground pgrp snapshot in ascending PID order.
3. **Orphaned Process Groups & Session Leader Hangup (`_is_pgrp_orphaned`, `_sweep_newly_orphaned_stopped`, `_terminate`)**
   - Implements the exact POSIX orphaned-pgrp predicate and `op_is_pgrp_orphaned`.
   - On session leader termination, reparents live and zombie children to PID 1, detaches the controlling TTY (preserving `tostop`, `input_queue`, `output_log`), sends `SIGHUP` to foreground members and `SIGCONT` only to still-live `STOPPED` foreground members, then sweeps newly orphaned stopped process groups.
   - Newly orphaned stopped groups emit `pgrp_orphaned_stopped` and receive `SIGHUP` followed by `SIGCONT` on all still-live members (naturally cascading on termination).
4. **Signal State Machine & `waitpid` (`_send_signal`, `_drain_pending`, `op_kill`, `op_sigaction`, `op_sigprocmask`, `op_waitpid`)**
   - Canonical signal ordering for masks, pending sets, dispositions, and pending delivery drains.
   - Handles `SIGCONT` clearing pending stop signals, resuming even if blocked/ignored, queuing caught `SIGCONT` on resume so lower-numbered pending signals run first, stop signals clearing pending `SIGCONT`, unblockable/uncatchable `SIGKILL`/`SIGSTOP`, `SIG_DFL` TTY stop discard in orphaned pgrps, deferred delivery while `STOPPED`, `SIG_IGN` pending removal, and `exec` resetting `CATCH` while preserving `SIG_IGN`, mask, and pending signals.
   - `waitpid` supports `target > 0`, `-1`, `0`, and `< -1`, plus `WNOHANG`, `WUNTRACED`, and `WCONTINUED` with single-consumption `wait_event` tracking.

## Verification
- `test_base.py`: baseline smoke tests.
- `test.py`: 21 unit tests covering static import safety, boot/init invariants, session/pgrp precedence rules, controlling TTY lifecycle, background job control & read-vs-write asymmetry, orphan detection & cascading `SIGHUP`+`SIGCONT`, keyboard signals, all 11 canonical event types, signal state machine edge cases, and `waitpid`.
- `sample.json` CLI execution verified via `python3 engine.py sample.json`.
