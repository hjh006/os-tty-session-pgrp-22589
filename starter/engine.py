from __future__ import annotations

"""In-memory POSIX teaching-kernel simulator (starter skeleton).

Supports basic process lifecycle (PID 1 init, fork, exec, exit, basic zombie waitpid)
and virtual TTY buffers (tty_feed, tty_read, tty_write), while lacking full POSIX
session/pgrp invariants, controlling TTY lifecycle, foreground/background job
control (SIGTTIN/SIGTTOU/TOSTOP), orphaned process group SIGHUP+SIGCONT, and
complete signal / waitpid(WUNTRACED|WCONTINUED) semantics.

CLI usage:
    python3 engine.py <workload.json>
"""

import copy
from dataclasses import dataclass, field
import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional, Set

SIGNAL_NUM: Dict[str, int] = {
    "SIGHUP": 1, "SIGINT": 2, "SIGQUIT": 3, "SIGKILL": 9, "SIGTERM": 15,
    "SIGCONT": 18, "SIGSTOP": 19, "SIGTSTP": 20, "SIGTTIN": 21, "SIGTTOU": 22,
}
VALID_SIGNALS: Set[str] = set(SIGNAL_NUM)
VALID_DISPOSITIONS: Set[str] = {"SIG_DFL", "SIG_IGN", "CATCH"}
VALID_MASK_OPS: Set[str] = {"BLOCK", "UNBLOCK", "SETMASK"}
VALID_WAIT_OPTIONS: Set[str] = {"WNOHANG", "WUNTRACED", "WCONTINUED"}
KEY_TO_SIGNAL: Dict[str, str] = {"CTRL_C": "SIGINT", "CTRL_Z": "SIGTSTP", "CTRL_BACKSLASH": "SIGQUIT"}


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _sort_signals(sigs: Set[str]) -> List[str]:
    return sorted(sigs, key=lambda s: SIGNAL_NUM[s])


class _KernelError(Exception):
    def __init__(self, errno: str, **extra: Any) -> None:
        super().__init__(errno)
        self.errno = errno
        self.extra = extra


@dataclass
class Process:
    pid: int
    ppid: int
    sid: int
    pgid: int
    state: str = "RUNNING"  # RUNNING | STOPPED | ZOMBIE
    ctty: Optional[str] = None
    program: str = "init"
    execed: bool = False
    exit_code: Optional[int] = None
    term_signal: Optional[str] = None
    stop_signal: Optional[str] = None
    sig_mask: Set[str] = field(default_factory=set)
    pending_signals: Set[str] = field(default_factory=set)
    sig_dispositions: Dict[str, str] = field(default_factory=dict)
    wait_event: Optional[Dict[str, Any]] = None

    def disposition(self, sig: str) -> str:
        return self.sig_dispositions.get(sig, "SIG_DFL")

    def to_dict(self) -> Dict[str, Any]:
        non_dfl = {
            s: self.sig_dispositions[s]
            for s in _sort_signals({k for k, v in self.sig_dispositions.items() if v != "SIG_DFL"})
        }
        return {
            "pid": self.pid, "ppid": self.ppid, "sid": self.sid, "pgid": self.pgid,
            "state": self.state, "ctty": self.ctty, "program": self.program, "execed": self.execed,
            "exit_code": self.exit_code, "term_signal": self.term_signal, "stop_signal": self.stop_signal,
            "sig_mask": _sort_signals(self.sig_mask),
            "pending_signals": _sort_signals(self.pending_signals),
            "sig_dispositions": non_dfl,
            "wait_event": copy.deepcopy(self.wait_event),
        }


@dataclass
class VirtualTTY:
    name: str
    session_id: Optional[int] = None
    fg_pgid: Optional[int] = None
    tostop: bool = False
    input_queue: List[str] = field(default_factory=list)
    output_log: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name, "session_id": self.session_id, "fg_pgid": self.fg_pgid,
            "tostop": self.tostop, "input_queue": list(self.input_queue),
            "output_log": list(self.output_log),
        }


class TeachingKernel:
    """Pure in-memory POSIX teaching-kernel simulator (starter skeleton)."""

    def __init__(self, tty_names: Optional[List[str]] = None) -> None:
        names = list(tty_names) if tty_names is not None else ["tty0"]
        self.procs: Dict[int, Process] = {1: Process(pid=1, ppid=0, sid=1, pgid=1, program="init")}
        self.next_pid: int = 2
        self.ttys: Dict[str, VirtualTTY] = {name: VirtualTTY(name=name) for name in names}
        self.events: List[Dict[str, Any]] = []

    def _require_caller(self, pid: Any) -> Process:
        if not _is_int(pid):
            raise _KernelError("ESRCH")
        proc = self.procs.get(pid)
        if proc is None or proc.state == "ZOMBIE":
            raise _KernelError("ESRCH")
        if proc.state == "STOPPED":
            raise _KernelError("EPROCESS_STOPPED")
        return proc

    def _require_tty(self, name: Any) -> VirtualTTY:
        if not isinstance(name, str) or name not in self.ttys:
            raise _KernelError("ENOTTY")
        return self.ttys[name]

    def _terminate_basic(self, proc: Process, exit_code: Optional[int], term_signal: Optional[str]) -> None:
        proc.state = "ZOMBIE"
        proc.exit_code = exit_code
        proc.term_signal = term_signal
        proc.stop_signal = None
        proc.pending_signals.clear()
        if term_signal is None:
            proc.wait_event = {"kind": "EXITED", "exit_code": exit_code}
            self.events.append({"event": "proc_exited", "pid": proc.pid, "exit_code": exit_code})
        else:
            proc.wait_event = {"kind": "SIGNALED", "signal": term_signal}
            self.events.append({"event": "proc_signaled", "pid": proc.pid, "signal": term_signal})
        for child in sorted(self.procs.values(), key=lambda p: p.pid):
            if child.ppid == proc.pid:
                child.ppid = 1
                self.events.append({"event": "proc_reparented", "pid": child.pid, "old_ppid": proc.pid, "new_ppid": 1})

    def op_fork(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        parent = self._require_caller(cmd.get("pid"))
        child_pid = self.next_pid
        self.next_pid += 1
        self.procs[child_pid] = Process(
            pid=child_pid, ppid=parent.pid, sid=parent.sid, pgid=parent.pgid,
            ctty=parent.ctty, program=parent.program, execed=False,
            sig_mask=set(parent.sig_mask), sig_dispositions=dict(parent.sig_dispositions),
        )
        return {"op": "fork", "ok": True, "pid": parent.pid, "child_pid": child_pid}

    def op_exec(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        proc = self._require_caller(cmd.get("pid"))
        program = cmd.get("program")
        if not isinstance(program, str) or not program:
            raise _KernelError("EINVAL")
        proc.program = program
        proc.execed = True
        for sig, disp in list(proc.sig_dispositions.items()):
            if disp == "CATCH":
                proc.sig_dispositions[sig] = "SIG_DFL"
        return {"op": "exec", "ok": True, "pid": proc.pid, "program": program}

    def op_exit(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        proc = self._require_caller(cmd.get("pid"))
        if proc.pid == 1:
            raise _KernelError("EPERM")
        code = cmd.get("code", 0)
        if not _is_int(code):
            raise _KernelError("EINVAL")
        self._terminate_basic(proc, exit_code=code, term_signal=None)
        return {"op": "exit", "ok": True, "pid": proc.pid, "code": code}

    def op_setsid(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        # Starter stub: missing leader/collision EPERM, CTTY detach, orphan check.
        proc = self._require_caller(cmd.get("pid"))
        proc.sid = proc.pid
        proc.pgid = proc.pid
        return {"op": "setsid", "ok": True, "pid": proc.pid, "sid": proc.sid, "pgid": proc.pgid}

    def op_setpgid(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        # Starter stub: missing POSIX ESRCH/EACCES/EPERM/EINVAL and orphan check.
        caller = self._require_caller(cmd.get("caller"))
        pid, pgid = cmd.get("pid", 0), cmd.get("pgid", 0)
        if not _is_int(pid) or not _is_int(pgid):
            raise _KernelError("EINVAL")
        target_pid = caller.pid if pid == 0 else pid
        new_pgid = target_pid if pgid == 0 else pgid
        target = self.procs.get(target_pid)
        if target is None or target.state == "ZOMBIE":
            raise _KernelError("ESRCH")
        target.pgid = new_pgid
        return {"op": "setpgid", "ok": True, "caller": caller.pid, "pid": target_pid, "pgid": new_pgid}

    def op_tiocsctty(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        # Starter stub: missing session-leader/busy/existing-CTTY checks and event.
        proc = self._require_caller(cmd.get("pid"))
        tty = self._require_tty(cmd.get("tty"))
        tty.session_id, tty.fg_pgid, proc.ctty = proc.sid, proc.pgid, tty.name
        return {"op": "tiocsctty", "ok": True, "pid": proc.pid, "tty": tty.name, "sid": proc.sid, "fg_pgid": proc.pgid}

    def op_tcgetpgrp(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        proc = self._require_caller(cmd.get("pid"))
        tty = self._require_tty(cmd.get("tty"))
        if proc.ctty != tty.name or tty.session_id != proc.sid:
            raise _KernelError("ENOTTY")
        return {"op": "tcgetpgrp", "ok": True, "pid": proc.pid, "tty": tty.name, "fg_pgid": tty.fg_pgid}

    def op_tcsetpgrp(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        # Starter stub: missing ENOTTY/EPERM and background SIGTTOU/EIO check.
        proc = self._require_caller(cmd.get("pid"))
        tty = self._require_tty(cmd.get("tty"))
        pgid = cmd.get("pgid")
        if not _is_int(pgid) or pgid <= 0:
            raise _KernelError("EINVAL")
        tty.fg_pgid = pgid
        return {"op": "tcsetpgrp", "ok": True, "pid": proc.pid, "tty": tty.name, "fg_pgid": pgid}

    def op_tty_set_tostop(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        proc = self._require_caller(cmd.get("pid"))
        tty = self._require_tty(cmd.get("tty"))
        enabled = cmd.get("enabled")
        if not isinstance(enabled, bool):
            raise _KernelError("EINVAL")
        tty.tostop = enabled
        return {"op": "tty_set_tostop", "ok": True, "pid": proc.pid, "tty": tty.name, "tostop": enabled}

    def op_tty_feed(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        tty = self._require_tty(cmd.get("tty"))
        data = cmd.get("data")
        if not isinstance(data, str):
            raise _KernelError("EINVAL")
        tty.input_queue.append(data)
        return {"op": "tty_feed", "ok": True, "tty": tty.name, "queued": len(tty.input_queue)}

    def op_tty_read(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        # Starter skeleton: direct read without background SIGTTIN/EIO enforcement.
        proc = self._require_caller(cmd.get("pid"))
        tty = self._require_tty(cmd.get("tty"))
        data = tty.input_queue.pop(0) if tty.input_queue else ""
        return {"op": "tty_read", "ok": True, "pid": proc.pid, "tty": tty.name, "data": data}

    def op_tty_write(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        # Starter skeleton: direct write without TOSTOP/SIGTTOU/EIO enforcement.
        proc = self._require_caller(cmd.get("pid"))
        tty = self._require_tty(cmd.get("tty"))
        data = cmd.get("data")
        if not isinstance(data, str):
            raise _KernelError("EINVAL")
        tty.output_log.append(data)
        return {"op": "tty_write", "ok": True, "pid": proc.pid, "tty": tty.name, "bytes": len(data)}

    def op_tty_input(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        # Starter stub: does not deliver keyboard signals to foreground pgrp.
        tty = self._require_tty(cmd.get("tty"))
        key = cmd.get("key")
        if key not in KEY_TO_SIGNAL:
            raise _KernelError("EINVAL")
        return {
            "op": "tty_input", "ok": True, "tty": tty.name, "key": key,
            "signal": KEY_TO_SIGNAL[key], "fg_pgid": tty.fg_pgid, "targets": [],
        }

    def op_kill(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        # Starter skeleton: naive single-PID termination only.
        caller = self._require_caller(cmd.get("caller"))
        target, sig = cmd.get("target"), cmd.get("signal")
        if not _is_int(target) or sig not in VALID_SIGNALS:
            raise _KernelError("EINVAL")
        if target == -1:
            raise _KernelError("EPERM")
        if target <= 0 or target not in self.procs:
            raise _KernelError("ESRCH")
        proc = self.procs[target]
        if proc.state == "ZOMBIE":
            return {"op": "kill", "ok": True, "caller": caller.pid, "target": target, "signal": sig, "targets": []}
        if proc.pid != 1 and sig in {"SIGKILL", "SIGTERM", "SIGHUP", "SIGINT", "SIGQUIT"}:
            self._terminate_basic(proc, exit_code=None, term_signal=sig)
        return {"op": "kill", "ok": True, "caller": caller.pid, "target": target, "signal": sig, "targets": [proc.pid]}

    def op_sigaction(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        proc = self._require_caller(cmd.get("pid"))
        sig, disp = cmd.get("signal"), cmd.get("disposition")
        if sig not in VALID_SIGNALS or disp not in VALID_DISPOSITIONS:
            raise _KernelError("EINVAL")
        proc.sig_dispositions[sig] = disp
        return {"op": "sigaction", "ok": True, "pid": proc.pid, "signal": sig, "disposition": disp}

    def op_sigprocmask(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        proc = self._require_caller(cmd.get("pid"))
        how, sigs = cmd.get("how"), cmd.get("signals")
        if how not in VALID_MASK_OPS or not isinstance(sigs, list) or any(s not in VALID_SIGNALS for s in sigs):
            raise _KernelError("EINVAL")
        if how == "BLOCK":
            proc.sig_mask.update(sigs)
        elif how == "UNBLOCK":
            proc.sig_mask.difference_update(sigs)
        else:
            proc.sig_mask = set(sigs)
        return {"op": "sigprocmask", "ok": True, "pid": proc.pid, "mask": _sort_signals(proc.sig_mask)}

    def op_waitpid(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        # Starter skeleton: basic zombie reaping for target == -1 or target > 0.
        caller = self._require_caller(cmd.get("caller"))
        target, options = cmd.get("target", -1), cmd.get("options", [])
        if not _is_int(target) or not isinstance(options, list) or any(o not in VALID_WAIT_OPTIONS for o in options):
            raise _KernelError("EINVAL")
        matches = [
            p for p in sorted(self.procs.values(), key=lambda x: x.pid)
            if p.ppid == caller.pid and (target <= 0 or p.pid == target)
        ]
        if not matches:
            raise _KernelError("ECHILD")
        for child in matches:
            if child.state == "ZOMBIE":
                del self.procs[child.pid]
                if child.term_signal is None:
                    return {
                        "op": "waitpid", "ok": True, "caller": caller.pid, "reaped_pid": child.pid,
                        "status": "EXITED", "exit_code": child.exit_code, "signal": None,
                    }
                return {
                    "op": "waitpid", "ok": True, "caller": caller.pid, "reaped_pid": child.pid,
                    "status": "SIGNALED", "exit_code": None, "signal": child.term_signal,
                }
        if "WNOHANG" in options:
            return {
                "op": "waitpid", "ok": True, "caller": caller.pid, "reaped_pid": 0,
                "status": "NONE", "exit_code": None, "signal": None,
            }
        raise _KernelError("EAGAIN")

    def op_is_pgrp_orphaned(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        pgid = cmd.get("pgid")
        if not _is_int(pgid) or pgid <= 0:
            raise _KernelError("EINVAL")
        if not any(p.state != "ZOMBIE" and p.pgid == pgid for p in self.procs.values()):
            raise _KernelError("ESRCH")
        return {"op": "is_pgrp_orphaned", "ok": True, "pgid": pgid, "orphaned": False}

    def execute_op(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        op = cmd.get("op")
        handler = getattr(self, f"op_{op}", None) if isinstance(op, str) else None
        if handler is None or not callable(handler):
            return {"op": str(op), "ok": False, "errno": "ENOSYS"}
        try:
            return handler(cmd)
        except _KernelError as exc:
            out: Dict[str, Any] = {"op": op, "ok": False, "errno": exc.errno}
            out.update(exc.extra)
            return out

    def snapshot(self, results: List[Dict[str, Any]]) -> Dict[str, Any]:
        return {
            "results": results,
            "procs": {str(pid): self.procs[pid].to_dict() for pid in sorted(self.procs)},
            "ttys": {name: self.ttys[name].to_dict() for name in sorted(self.ttys)},
            "events": list(self.events),
        }


def run(workload: Dict[str, Any]) -> Dict[str, Any]:
    """Run a workload dict through the in-memory teaching kernel without mutating input."""
    data = copy.deepcopy(workload)
    kernel = TeachingKernel(tty_names=data.get("ttys", ["tty0"]))
    results = [kernel.execute_op(cmd) for cmd in data.get("ops", [])]
    return kernel.snapshot(results)


def main(argv: Optional[List[str]] = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        sys.stderr.write("Usage: python3 engine.py <workload.json>\n")
        return 2
    workload = json.loads(Path(args[0]).read_text(encoding="utf-8"))
    sys.stdout.write(json.dumps(run(workload), indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
