# Reference Solution Design Notes (`os-tty-session-pgrp-22589`)

## Architecture Overview

`solution/engine.py` implements the complete POSIX terminal session, process group, controlling TTY, job-control signal, orphaned process group, and `waitpid` state machine strictly in-memory with pure Python 3.9+ stdlib.

### 1. Session & Process Group Invariants (`setsid`, `setpgid`)
- **`setsid()`**: Rejects callers that are already process group leaders (`proc.pgid == proc.pid`) OR whose PID matches any other live process's `pgid` (`EPERM`), preserving the POSIX invariant that a process group belongs to exactly one session. Detaches `proc.ctty = None` without disturbing the previous session's TTY, and triggers the newly-orphaned-stopped-pgrp check if leaving the old session orphaned a child process group.
- **`setpgid(caller, pid, pgid)`**: Resolves `0` aliases (`pid=0 -> caller`, `pgid=0 -> target_pid`), enforces POSIX precedence (`EINVAL` for negative args -> `ESRCH` for dead/non-child -> `EPERM` for cross-session child -> `EACCES` for post-`exec` child -> `EPERM` for session leader or joining a pgrp not active in `caller.sid`), updates `target.pgid`, and triggers the newly-orphaned-stopped-pgrp check when `pgid` changes.

### 2. Controlling Terminal & Foreground Job Control (`TIOCSCTTY`, `tcsetpgrp`, `tcgetpgrp`)
- **`tiocsctty`**: Restricted to session leaders (`proc.pid == proc.sid`) that do not already hold a different CTTY, acquiring only unowned TTYs (unprivileged `steal` is denied with `EPERM`).
- **Session leader exit**: Detaches the TTY (`session_id = None`, `fg_pgid = None`), clears `ctty` across all processes in that session, and sends `SIGHUP` (plus `SIGCONT` to stopped members) to the former foreground process group.
- **`tcsetpgrp` / `tty_set_tostop`**: Validates CTTY ownership (`ENOTTY`), positive `pgid` (`EINVAL`), background `SIGTTOU` guard (`_check_bg_sigttou`: allows if `SIGTTOU` ignored/blocked, fails with `EIO` if orphaned, otherwise broadcasts `SIGTTOU` to caller's pgrp and returns `EINTR`), and verifies the target `pgid` has at least one live member in the caller's session (`EPERM`).

### 3. Terminal Job-Control I/O & Signals (`tty_input`, `tty_read`, `tty_write`)
- **`tty_input`**: Translates `CTRL_C`/`CTRL_Z`/`CTRL_BACKSLASH` to `SIGINT`/`SIGTSTP`/`SIGQUIT` and broadcasts to all live processes in `tty.fg_pgid` in ascending PID order.
- **`tty_read` (background CTTY)**: Returns `EIO` immediately if `SIGTTIN` is ignored/blocked OR caller's pgrp is orphaned; otherwise broadcasts `SIGTTIN` to caller's pgrp and returns `EINTR`.
- **`tty_write` (background CTTY)**: Always allowed when `TOSTOP=False`; when `TOSTOP=True`, delegates to `_check_bg_sigttou` (allowed if `SIGTTOU` ignored/blocked, `EIO` if orphaned, otherwise broadcasts `SIGTTOU` and returns `EINTR`), faithfully preserving the POSIX read-vs-write asymmetry.

### 4. Orphaned Process Groups (`SIGHUP` + `SIGCONT`) & Signal State Machine
- **Formal orphan predicate (`_is_pgrp_orphaned`)**: A live pgrp `G` in session `S` is orphaned iff no live member of `G` has a live parent in session `S` with `parent.pgid != G`.
- **Snapshot diff (`_non_orphaned_pgrps` / `_handle_newly_orphaned_pgrps`)**: Taken before every process termination, `setpgid`, and `setsid`. Any previously non-orphaned pgrp that becomes orphaned AND contains at least one `STOPPED` member immediately receives `SIGHUP` followed by `SIGCONT` across all live members, naturally supporting multi-level cascading orphan chains without double-firing on already-orphaned groups.
- **Signal delivery**: `SIGCONT` always resumes `STOPPED` processes (even when blocked/ignored), clears pending stop signals, and drains unblocked pending signals in canonical signal-number order; stop signals clear pending `SIGCONT`; `SIGTSTP`/`SIGTTIN`/`SIGTTOU` with `SIG_DFL` are discarded in orphaned pgrps while `SIGSTOP` and `CATCH` are honored; `STOPPED` processes defer non-`SIGKILL` signals until resumed by `SIGCONT`; `waitpid` supports `WUNTRACED`, `WCONTINUED`, `WNOHANG`, and pgrp targets (`0`, `-pgid`).
