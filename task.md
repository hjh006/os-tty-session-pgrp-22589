# Task: In-Memory POSIX Teaching-Kernel Simulator — Terminal Sessions, Process Groups, Controlling TTY & Job Control (`os-tty-session-pgrp-22589`)

## Problem Statement

You are given a starter in-memory teaching-kernel simulator (`engine.py`) that currently implements only basic process creation (`fork`, `exec`, `exit`, simple zombie `waitpid`) and raw virtual TTY buffers (`tty_feed`, `tty_read`, `tty_write`).

Your task is to implement full, POSIX.1-2017–faithful **terminal sessions (`setsid`)**, **process groups (`setpgid`)**, **controlling terminal lifecycle (`TIOCSCTTY` & session-leader hangup)**, **foreground job switching (`tcsetpgrp`/`tcgetpgrp`)**, **background job control (`SIGTTIN`/`SIGTTOU` + `TOSTOP`)**, **orphaned process group semantics (`SIGHUP` + `SIGCONT`)**, and the **signal / `waitpid(WUNTRACED|WCONTINUED)` state machine** inside `engine.py`.

### Constraints
- **Pure Python 3.9+ standard library only** (`from __future__ import annotations`, zero third-party packages).
- **100% pure in-memory deterministic simulation**: NEVER invoke host OS process/PTY syscalls (`os.fork`, `os.setsid`, `os.setpgid`, `os.tcsetpgrp`, `os.tcgetpgrp`, `os.kill`, `os.killpg`, `os.waitpid`, `pty`, `termios`, `fcntl`, `subprocess`, `multiprocessing`).
- **Workspace scope**: Modify only `engine.py` and optionally add `test.py` and `notes.md`. Do NOT modify `test_base.py`, `sample.json`, or `SEED.txt`.
- **Entry points**: Keep `run(workload: dict) -> dict` (without mutating `workload`) and CLI `python3 engine.py <workload.json>` printing canonical JSON to stdout.
- **Backward compatibility**: All baseline tests in `test_base.py` must continue to pass 100%.

---

## Kernel Model & Boot State

### Input Workload Format
```json
{
  "ttys": ["tty0", "tty1"],
  "ops": [ ... ]
}
```
- `ttys` is optional and defaults to `["tty0"]`.
- Each virtual TTY starts with `session_id = null`, `fg_pgid = null`, `tostop = false`, `input_queue = []`, `output_log = []`.
- Boot initializes a single immortal process **PID 1 (`init`)**:
  - `pid = 1`, `ppid = 0`, `sid = 1`, `pgid = 1`, `state = "RUNNING"`, `ctty = null`, `program = "init"`, `execed = false`, `exit_code = null`, `term_signal = null`, `stop_signal = null`, `sig_mask = []`, `pending_signals = []`, `sig_dispositions = {}`, `wait_event = null`.
  - Next allocated PID starts at `2` and increments monotonically by `1` on each successful `fork` (PIDs are never reused).
  - PID 1 (`init`) is immortal: `exit` on PID 1 fails with `EPERM`, and default terminate/stop signals (including `SIGKILL` and `SIGSTOP`) have no effect on PID 1.

### Supported Signals & Canonical Ordering
All signal lists (`sig_mask`, `pending_signals`, and pending delivery order) use ascending canonical signal number order:

| Signal | Number | Default Action | Special Rules |
|---|---:|---|---|
| `SIGHUP` | 1 | `TERMINATE` | Catchable / ignorable / maskable |
| `SIGINT` | 2 | `TERMINATE` | Sent by `CTRL_C` |
| `SIGQUIT` | 3 | `TERMINATE` | Sent by `CTRL_BACKSLASH` |
| `SIGKILL` | 9 | `TERMINATE` | **Uncatchable, unignorable, unblockable**; kills `STOPPED` immediately |
| `SIGTERM` | 15 | `TERMINATE` | Catchable / ignorable / maskable |
| `SIGCONT` | 18 | `CONTINUE` | Always resumes `STOPPED` even if blocked/ignored; clears pending stop signals |
| `SIGSTOP` | 19 | `STOP` | **Uncatchable, unignorable, unblockable**; stops even in orphaned pgrp |
| `SIGTSTP` | 20 | `STOP` | Sent by `CTRL_Z`; `SIG_DFL` discarded in orphaned pgrp |
| `SIGTTIN` | 21 | `STOP` | Background `tty_read`; `SIG_DFL` discarded in orphaned pgrp |
| `SIGTTOU` | 22 | `STOP` | Background `tcsetpgrp`/`tty_set_tostop`/`TOSTOP` `tty_write`; `SIG_DFL` discarded in orphaned pgrp |

- Valid dispositions: `"SIG_DFL"`, `"SIG_IGN"`, `"CATCH"`.
- Caller validation for all process-context syscalls (`fork`, `exec`, `exit`, `setsid`, `setpgid`, `tiocsctty`, `tcgetpgrp`, `tcsetpgrp`, `tty_set_tostop`, `tty_read`, `tty_write`, `kill`, `sigaction`, `sigprocmask`, `waitpid`):
  - Non-int (or `bool`), nonexistent, or `ZOMBIE` caller -> `ESRCH`.
  - `STOPPED` caller -> `EPROCESS_STOPPED` (stopped processes cannot execute user syscalls).

---

## Detailed Feature Specifications

### 1. Terminal Sessions (`setsid`) & Process Groups (`setpgid`)

#### `setsid`: `{"op": "setsid", "pid": <int>}`
- Fails with `EPERM` if the caller is already a process group leader (`proc.pgid == proc.pid`) **OR** if any other live (non-`ZOMBIE`) process currently has `pgid == proc.pid`.
- On success:
  1. Snapshot currently non-orphaned active process groups.
  2. Set `proc.sid = proc.pid`, `proc.pgid = proc.pid`, and detach controlling terminal (`proc.ctty = null`) without modifying the old session's TTY.
  3. Run the newly-orphaned stopped process group sweep (Section 4) in case leaving the old session orphaned a child process group.
- Returns: `{"op": "setsid", "ok": true, "pid": pid, "sid": pid, "pgid": pid}`.

#### `setpgid`: `{"op": "setpgid", "caller": <int>, "pid": <int, default 0>, "pgid": <int, default 0>}`
- Validation order (exact errno precedence):
  1. Validate `caller` (`ESRCH` / `EPROCESS_STOPPED`).
  2. Reject non-int, `bool`, or negative `pid < 0` / `pgid < 0` with `EINVAL`.
  3. Resolve POSIX zero aliases: `target_pid = caller if pid == 0 else pid`; `new_pgid = target_pid if pgid == 0 else pgid`.
  4. Look up `target = procs.get(target_pid)`. If missing or `ZOMBIE`, or if `target_pid != caller` and `target.ppid != caller` -> `ESRCH`.
  5. If `target_pid != caller`:
     - If `target.sid != caller.sid` -> `EPERM`.
     - If `target.execed` is `true` -> `EACCES` (a parent cannot change a child's pgid after the child has called `exec`; the child may still call `setpgid` on itself after `exec`).
  6. If `target.pid == target.sid` (session leader) -> `EPERM`.
  7. If `new_pgid != target.pid`: there must exist at least one live process with `pgid == new_pgid` in `caller.sid`, else `EPERM`. If `new_pgid == target.pid`, no live process in a different session may hold `pgid == new_pgid`, else `EPERM`.
- On success:
  1. Snapshot currently non-orphaned active process groups.
  2. Update `target.pgid = new_pgid`.
  3. If `new_pgid != old_pgid`, run the newly-orphaned stopped process group sweep (Section 4).
- Returns: `{"op": "setpgid", "ok": true, "caller": caller, "pid": target_pid, "pgid": new_pgid}`.

### 2. Controlling Terminal (`TIOCSCTTY`), `tcgetpgrp`, `tcsetpgrp`, & Session Leader Exit

#### `tiocsctty`: `{"op": "tiocsctty", "pid": <int>, "tty": <str>, "steal": <bool, default false>}`
- Validate caller (`ESRCH`/`EPROCESS_STOPPED`), TTY existence (`ENOTTY`), and `isinstance(steal, bool)` (`EINVAL`).
- If `proc.pid != proc.sid` (not a session leader) -> `EPERM`.
- If `proc.ctty == tty` and `tty.session_id == proc.sid` -> idempotent success (no duplicate event).
- If `proc.ctty is not None` (already has a different CTTY) -> `EPERM`.
- If `tty.session_id is not None` and `tty.session_id != proc.sid` -> `EPERM` (unprivileged `steal` is denied).
- On acquire: set `tty.session_id = proc.sid`, `tty.fg_pgid = proc.pgid`, `proc.ctty = tty.name`, emit `{"event": "ctty_acquired", "tty": tty, "sid": proc.sid, "fg_pgid": proc.pgid}`.
- Returns: `{"op": "tiocsctty", "ok": true, "pid": pid, "tty": tty, "sid": proc.sid, "fg_pgid": tty.fg_pgid}`.
- Subsequent `fork()` calls inherit `parent.ctty`.

#### `tcgetpgrp`: `{"op": "tcgetpgrp", "pid": <int>, "tty": <str>}`
- Validate caller (`ESRCH`/`EPROCESS_STOPPED`).
- If `tty` does not exist OR `proc.ctty != tty` OR `tty.session_id != proc.sid` -> `ENOTTY`.
- Returns: `{"op": "tcgetpgrp", "ok": true, "pid": pid, "tty": tty, "fg_pgid": tty.fg_pgid}`.

#### `tcsetpgrp`: `{"op": "tcsetpgrp", "pid": <int>, "tty": <str>, "pgid": <int>}`
- Validation order:
  1. Validate caller (`ESRCH`/`EPROCESS_STOPPED`).
  2. If `tty` does not exist OR `proc.ctty != tty` OR `tty.session_id != proc.sid` -> `ENOTTY`.
  3. If `pgid` is not a positive int (`pgid <= 0` or `bool`) -> `EINVAL`.
  4. **Background `SIGTTOU` gate**: if `proc.pgid != tty.fg_pgid`:
     - If `SIGTTOU` is ignored (`SIG_IGN`) or blocked (`"SIGTTOU" in proc.sig_mask`), proceed.
     - Else if caller's pgrp is orphaned -> fail with `EIO` (no signal sent).
     - Else -> send `SIGTTOU` to all live members of `proc.pgid` (ascending PID order) and return `{"op": "tcsetpgrp", "ok": false, "errno": "EINTR", "signal": "SIGTTOU"}` without changing `fg_pgid`.
  5. Target `pgid` must have at least one live process in `proc.sid`, else `EPERM`.
- On success: update `tty.fg_pgid = pgid`, emit `{"event": "fg_pgrp_changed", "tty": tty, "old_fg_pgid": old_fg, "new_fg_pgid": pgid}`, return `{"op": "tcsetpgrp", "ok": true, "pid": pid, "tty": tty, "fg_pgid": pgid}`.

#### Controlling Process (Session Leader) Termination
When a session leader (`proc.pid == proc.sid`) with an attached controlling terminal (`proc.ctty == tty` and `tty.session_id == proc.sid`) exits or is killed:
1. Reparent all its children (live and unreaped zombies) to PID 1 (`proc_reparented`).
2. Disassociate `tty`: record `fg = tty.fg_pgid`, set `tty.session_id = null`, `tty.fg_pgid = null`, set `q.ctty = null` for all processes `q` with `q.sid == proc.sid` and `q.ctty == tty.name`, and emit `{"event": "ctty_detached", "tty": tty.name, "sid": proc.sid, "fg_pgid": fg}`.
3. If `fg` has live members: send `SIGHUP` to every live member of `fg` (ascending PID order), and then send `SIGCONT` to every still-live member of `fg` whose state is `STOPPED` (ascending PID order).
4. Run the newly-orphaned stopped process group sweep (Section 4) for any other groups newly orphaned by the termination (e.g., stopped background jobs).

### 3. Terminal Keyboard Signals & Background Job-Control I/O

#### `tty_input`: `{"op": "tty_input", "tty": <str>, "key": <str>}`
- Validates `tty` (`ENOTTY`) and `key` in `{"CTRL_C", "CTRL_Z", "CTRL_BACKSLASH"}` (`EINVAL`), mapping to `"SIGINT"`, `"SIGTSTP"`, `"SIGQUIT"`.
- If `tty.session_id` and `tty.fg_pgid` are set, snapshots all live processes in `tty.fg_pgid` in ascending PID order and sends the mapped signal to each.
- Returns: `{"op": "tty_input", "ok": true, "tty": tty, "key": key, "signal": sig, "fg_pgid": tty.fg_pgid, "targets": targets}`.

#### `tty_read`: `{"op": "tty_read", "pid": <int>, "tty": <str>}`
- Validates caller (`ESRCH`/`EPROCESS_STOPPED`) and `tty` (`ENOTTY`).
- If `tty` is caller's controlling terminal (`proc.ctty == tty` and `tty.session_id == proc.sid`) and caller is in a **background** process group (`proc.pgid != tty.fg_pgid`):
  - If `proc` is ignoring `SIGTTIN` (`SIG_IGN`), blocking `SIGTTIN`, **OR** `proc.pgid` is **orphaned** -> fail with `EIO` (do NOT send `SIGTTIN`, do NOT consume input).
  - Otherwise -> send `SIGTTIN` to all live members of `proc.pgid` (ascending PID order), do NOT consume input, and return `{"op": "tty_read", "ok": false, "errno": "EINTR", "signal": "SIGTTIN"}`.
- Otherwise pops the first string from `tty.input_queue` (or `""` if empty) and returns `{"op": "tty_read", "ok": true, "pid": pid, "tty": tty, "data": data}`.

#### `tty_write`: `{"op": "tty_write", "pid": <int>, "tty": <str>, "data": <str>}`
- Validates caller (`ESRCH`/`EPROCESS_STOPPED`), `tty` (`ENOTTY`), and `isinstance(data, str)` (`EINVAL`).
- If `tty.tostop` is `true` AND `tty` is caller's CTTY AND caller is in a background process group (`proc.pgid != tty.fg_pgid`):
  - Apply the exact **background `SIGTTOU` gate**:
    - If `SIGTTOU` is ignored or blocked -> **allow** the write (POSIX read-vs-write asymmetry!).
    - Else if `proc.pgid` is orphaned -> fail with `EIO`.
    - Else -> send `SIGTTOU` to all live members of `proc.pgid` (ascending PID order) and return `{"op": "tty_write", "ok": false, "errno": "EINTR", "signal": "SIGTTOU"}` without writing `data`.
- When `tty.tostop` is `false` (or foreground / non-CTTY), appends `data` to `tty.output_log` and returns `{"op": "tty_write", "ok": true, "pid": pid, "tty": tty, "bytes": len(data)}`.

#### `tty_set_tostop`: `{"op": "tty_set_tostop", "pid": <int>, "tty": <str>, "enabled": <bool>}`
- Validates caller (`ESRCH`/`EPROCESS_STOPPED`), `tty` (`ENOTTY`), and `isinstance(enabled, bool)` (`EINVAL`).
- Applies the **background `SIGTTOU` gate** if caller is in a background pgrp of its CTTY (matching POSIX `tcsetattr`).
- Sets `tty.tostop = enabled` and returns `{"op": "tty_set_tostop", "ok": true, "pid": pid, "tty": tty, "tostop": enabled}`.

#### `tty_feed`: `{"op": "tty_feed", "tty": <str>, "data": <str>}`
- Validates `tty` (`ENOTTY`) and `isinstance(data, str)` (`EINVAL`); appends `data` to `tty.input_queue` and returns `{"op": "tty_feed", "ok": true, "tty": tty, "queued": len(tty.input_queue)}`.

### 4. Orphaned Process Group Definition & Mandatory `SIGHUP` + `SIGCONT`

#### Formal POSIX Predicate (`is_pgrp_orphaned`)
- A live process group `G` in session `S` is **orphaned** iff **no** live member `p` of `G` has a live parent (`parent.state != "ZOMBIE"`) in session `S` (`parent.sid == S`) belonging to a **different** process group (`parent.pgid != G`).
- Query op: `{"op": "is_pgrp_orphaned", "pgid": <int>}` returns `EINVAL` if `pgid <= 0` / non-int, `ESRCH` if no live process has `pgid`, else `{"op": "is_pgrp_orphaned", "ok": true, "pgid": pgid, "orphaned": <bool>}`.

#### Newly Orphaned Stopped Process Group Sweep
Whenever a process terminates (`exit` or fatal signal), calls `setpgid` (changing `pgid`), or calls `setsid`:
- For every process group `G` (in ascending `pgid` order) that was **non-orphaned before** the transition, still has live members, is **orphaned after** the transition, AND has **at least one `STOPPED` member**:
  1. Emit `{"event": "pgrp_orphaned_stopped", "pgid": G}`.
  2. Snapshot live member PIDs of `G` in ascending order.
  3. Send `"SIGHUP"` to every live member of `G`.
  4. Immediately send `"SIGCONT"` to every still-live member of `G`.
- If a newly orphaned group has **no** `STOPPED` members, neither `SIGHUP` nor `SIGCONT` is sent.
- If a group was **already** orphaned prior to the transition, the sweep does NOT fire again.
- Cascading chains (where `SIGHUP` + `SIGCONT` kills a process whose exit newly orphans a grandchild stopped pgrp) naturally cascade via termination.

### 5. Signal State Machine, `kill`, `sigaction`, `sigprocmask`, & `waitpid`

#### Signal Generation & Delivery Rules
When signal `sig` is sent to live process `p`:
1. **`SIGCONT`**:
   - Immediately removes all stop signals (`SIGSTOP`, `SIGTSTP`, `SIGTTIN`, `SIGTTOU`) from `p.pending_signals`.
   - If `p.state == "STOPPED"` (even if `SIGCONT` is blocked or `SIG_IGN`!): transitions `p.state = "RUNNING"`, clears `p.stop_signal = null`, sets `p.wait_event = {"kind": "CONTINUED"}`, and emits `{"event": "proc_continued", "pid": p.pid, "signal": "SIGCONT"}`.
   - If `SIGCONT` disposition is `"CATCH"`: if blocked or `p` was just resumed from `STOPPED`, adds `"SIGCONT"` to `p.pending_signals` (drained below in canonical signal-number order); otherwise immediately emits `{"event": "signal_caught", "pid": p.pid, "signal": "SIGCONT"}`.
   - If `p` transitioned from `STOPPED` -> `RUNNING`, immediately drains unblocked signals in `p.pending_signals` in ascending canonical signal number order (stopping if `p` becomes `ZOMBIE` or `STOPPED`).
2. **Stop signals (`SIGSTOP`, `SIGTSTP`, `SIGTTIN`, `SIGTTOU`)**:
   - Immediately removes `"SIGCONT"` from `p.pending_signals`.
3. **`SIGKILL`**:
   - Never caught, ignored, blocked, or deferred when `STOPPED`. Immediately terminates `p` (unless `p.pid == 1`).
4. **`SIGSTOP`**:
   - Never caught, ignored, blocked, or discarded in orphaned pgrps. If `p.state == "RUNNING"` (and `p.pid != 1`), transitions to `STOPPED`, sets `stop_signal = "SIGSTOP"`, `wait_event = {"kind": "STOPPED", "signal": "SIGSTOP"}`, emits `proc_stopped`.
5. **All other signals (`SIGHUP`, `SIGINT`, `SIGQUIT`, `SIGTERM`, `SIGTSTP`, `SIGTTIN`, `SIGTTOU`)**:
   - If disposition is `"SIG_IGN"`: ignored (never queued).
   - Else if `sig in p.sig_mask`: added to `p.pending_signals`.
   - Else if `p.state == "STOPPED"`: if `sig in STOP_SIGNALS` and disposition is `"SIG_DFL"`, no-op (already stopped); otherwise added to `p.pending_signals` (deferred until `SIGCONT` resumes `p`).
   - Else (`p.state == "RUNNING"`):
     - If disposition is `"CATCH"`: emit `{"event": "signal_caught", "pid": p.pid, "signal": sig}`.
     - If disposition is `"SIG_DFL"`:
       - If `p.pid == 1`: no-op.
       - If terminating signal: terminate `p` (`term_signal = sig`).
       - If TTY stop signal (`SIGTSTP`, `SIGTTIN`, `SIGTTOU`): if `p.pgid` is **orphaned**, discard and emit `{"event": "signal_discarded_orphaned", "pid": p.pid, "signal": sig}`; otherwise stop `p` (`state = "STOPPED"`, `stop_signal = sig`, `wait_event = {"kind": "STOPPED", "signal": sig}`, emit `proc_stopped`).

#### `kill`: `{"op": "kill", "caller": <int>, "target": <int>, "signal": <str>}`
- Validates caller (`ESRCH`/`EPROCESS_STOPPED`), int `target` & valid `signal` (`EINVAL`), `target == -1` (`EPERM`).
- `target > 0`: if PID not in process table -> `ESRCH`; if `ZOMBIE` -> `ok: true, targets: []`; if live -> send `signal` to `target`, `targets: [target]`.
- `target == 0`: send to all live processes in `caller.pgid` (ascending PID order).
- `target < -1`: send to all live processes in `pgid = -target` (ascending PID order); if none -> `ESRCH`.
- Returns: `{"op": "kill", "ok": true, "caller": caller, "target": target, "signal": signal, "targets": targets}`.

#### `sigaction`: `{"op": "sigaction", "pid": <int>, "signal": <str>, "disposition": <str>}`
- Validates caller (`ESRCH`/`EPROCESS_STOPPED`), valid `signal` & `disposition`, and rejects `SIGKILL`/`SIGSTOP` with `EINVAL`.
- Updates `proc.sig_dispositions[signal] = disposition`; if `disposition == "SIG_IGN"`, removes `signal` from `proc.pending_signals`.
- Note on `exec`: resets `"CATCH"` dispositions to `"SIG_DFL"`, preserving `"SIG_IGN"`, `sig_mask`, and `pending_signals`.

#### `sigprocmask`: `{"op": "sigprocmask", "pid": <int>, "how": <str>, "signals": <list[str]>}`
- Validates caller (`ESRCH`/`EPROCESS_STOPPED`), `how in {"BLOCK", "UNBLOCK", "SETMASK"}`, and `signals` list (`EINVAL`).
- Silently strips `SIGKILL` and `SIGSTOP` when adding to `sig_mask`.
- Immediately drains any newly unblocked signals from `proc.pending_signals` in ascending canonical signal order.
- Returns: `{"op": "sigprocmask", "ok": true, "pid": pid, "mask": sorted_mask}`.

#### `waitpid`: `{"op": "waitpid", "caller": <int>, "target": <int, default -1>, "options": <list[str], default []>}`
- Validates caller (`ESRCH`/`EPROCESS_STOPPED`), int `target`, and `options` subset of `{"WNOHANG", "WUNTRACED", "WCONTINUED"}` (`EINVAL`).
- Child matching (`c.ppid == caller`):
  - `target > 0`: `c.pid == target`
  - `target == -1`: any child
  - `target == 0`: `c.pgid == caller.pgid`
  - `target < -1`: `c.pgid == -target`
- If no matching children exist -> `ECHILD`.
- Scans matching children in ascending `pid` order for the first reportable event:
  - `ZOMBIE`: always reported and **removed** from process table (`status: "EXITED"` with `exit_code`, or `status: "SIGNALED"` with `signal`).
  - `WUNTRACED` and `wait_event.kind == "STOPPED"`: consumes `wait_event = null`, keeps process in table, returns `status: "STOPPED"`, `signal: stop_sig`.
  - `WCONTINUED` and `wait_event.kind == "CONTINUED"`: consumes `wait_event = null`, keeps process in table, returns `status: "CONTINUED"`, `signal: "SIGCONT"`.
- If matching children exist with no reportable event: returns `status: "NONE", reaped_pid: 0` if `"WNOHANG"` is set, otherwise fails with `EAGAIN`.

---

## Output JSON Contract

`run(workload)` returns:
```json
{
  "results": [ ... ],
  "procs": {
    "1": {
      "pid": 1, "ppid": 0, "sid": 1, "pgid": 1, "state": "RUNNING",
      "ctty": null, "program": "init", "execed": false,
      "exit_code": null, "term_signal": null, "stop_signal": null,
      "sig_mask": [], "pending_signals": [], "sig_dispositions": {},
      "wait_event": null
    }
  },
  "ttys": {
    "tty0": {
      "name": "tty0", "session_id": null, "fg_pgid": null,
      "tostop": false, "input_queue": [], "output_log": []
    }
  },
  "events": [ ... ]
}
```
- `sig_dispositions` includes only non-default (`!= "SIG_DFL"`) entries ordered by canonical signal number.
- `events` records ordered trace objects using the 11 canonical event types: `proc_exited`, `proc_signaled`, `proc_stopped`, `proc_continued`, `proc_reparented`, `signal_caught`, `signal_discarded_orphaned`, `ctty_acquired`, `ctty_detached`, `fg_pgrp_changed`, `pgrp_orphaned_stopped`.
