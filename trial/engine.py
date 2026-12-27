from __future__ import annotations

"""In-memory POSIX teaching-kernel simulator.

Implements pure in-memory POSIX.1-2017 semantics for process lifecycle (PID 1 init,
fork, exec, exit, reparenting), terminal sessions (setsid), process groups (setpgid),
controlling terminals (TIOCSCTTY and session-leader hangup), foreground/background
job control (tcgetpgrp, tcsetpgrp, tty_input, tty_read, tty_write, TOSTOP,
SIGTTIN/SIGTTOU), orphaned process group detection with mandatory SIGHUP+SIGCONT,
and the signal / waitpid(WNOHANG|WUNTRACED|WCONTINUED) state machine.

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
UNCATCHABLE_SIGNALS: Set[str] = {"SIGKILL", "SIGSTOP"}
TERM_SIGNALS: Set[str] = {"SIGHUP", "SIGINT", "SIGQUIT", "SIGKILL", "SIGTERM"}
TTY_STOP_SIGNALS: Set[str] = {"SIGTSTP", "SIGTTIN", "SIGTTOU"}
STOP_SIGNALS: Set[str] = {"SIGSTOP"} | TTY_STOP_SIGNALS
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
    """Pure in-memory POSIX teaching-kernel simulator."""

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

    def _is_ctty_of(self, proc: Process, tty: VirtualTTY) -> bool:
        return proc.ctty == tty.name and tty.session_id == proc.sid

    def _live_pgrp_members(self, pgid: int) -> List[Process]:
        return [
            self.procs[pid]
            for pid in sorted(self.procs)
            if self.procs[pid].state != "ZOMBIE" and self.procs[pid].pgid == pgid
        ]

    def _live_pgrps(self) -> Set[int]:
        return {p.pgid for p in self.procs.values() if p.state != "ZOMBIE"}

    def _is_pgrp_orphaned(self, pgid: int) -> bool:
        for proc in self.procs.values():
            if proc.state == "ZOMBIE" or proc.pgid != pgid:
                continue
            parent = self.procs.get(proc.ppid)
            if (
                parent is not None
                and parent.state != "ZOMBIE"
                and parent.sid == proc.sid
                and parent.pgid != pgid
            ):
                return False
        return True

    def _non_orphaned_pgrps(self) -> Set[int]:
        return {g for g in self._live_pgrps() if not self._is_pgrp_orphaned(g)}

    def _stop_process(self, proc: Process, sig: str) -> None:
        proc.state = "STOPPED"
        proc.stop_signal = sig
        proc.wait_event = {"kind": "STOPPED", "signal": sig}
        self.events.append({"event": "proc_stopped", "pid": proc.pid, "signal": sig})

    def _deliver_signal_running(self, proc: Process, sig: str) -> None:
        disp = proc.disposition(sig)
        if disp == "CATCH":
            self.events.append({"event": "signal_caught", "pid": proc.pid, "signal": sig})
            return
        if proc.pid == 1:
            return
        if sig in TERM_SIGNALS:
            self._terminate(proc, exit_code=None, term_signal=sig)
        elif sig in TTY_STOP_SIGNALS:
            if self._is_pgrp_orphaned(proc.pgid):
                self.events.append({"event": "signal_discarded_orphaned", "pid": proc.pid, "signal": sig})
            else:
                self._stop_process(proc, sig)

    def _drain_pending(self, proc: Process) -> None:
        while proc.state == "RUNNING":
            ready = _sort_signals(proc.pending_signals - proc.sig_mask)
            if not ready:
                break
            sig = ready[0]
            proc.pending_signals.discard(sig)
            if sig == "SIGCONT":
                if proc.disposition("SIGCONT") == "CATCH":
                    self.events.append({"event": "signal_caught", "pid": proc.pid, "signal": "SIGCONT"})
                continue
            if proc.disposition(sig) == "SIG_IGN":
                continue
            self._deliver_signal_running(proc, sig)

    def _send_signal(self, proc: Process, sig: str) -> None:
        if proc.state == "ZOMBIE":
            return
        if sig == "SIGCONT":
            proc.pending_signals.difference_update(STOP_SIGNALS)
            was_stopped = proc.state == "STOPPED"
            if was_stopped:
                proc.state = "RUNNING"
                proc.stop_signal = None
                proc.wait_event = {"kind": "CONTINUED"}
                self.events.append({"event": "proc_continued", "pid": proc.pid, "signal": "SIGCONT"})
            if proc.disposition("SIGCONT") == "CATCH":
                if "SIGCONT" in proc.sig_mask or was_stopped:
                    proc.pending_signals.add("SIGCONT")
                else:
                    self.events.append({"event": "signal_caught", "pid": proc.pid, "signal": "SIGCONT"})
            if was_stopped:
                self._drain_pending(proc)
            return

        if sig in STOP_SIGNALS:
            proc.pending_signals.discard("SIGCONT")

        if sig == "SIGKILL":
            if proc.pid != 1:
                self._terminate(proc, exit_code=None, term_signal="SIGKILL")
            return

        if sig == "SIGSTOP":
            if proc.state == "RUNNING" and proc.pid != 1:
                self._stop_process(proc, "SIGSTOP")
            return

        disp = proc.disposition(sig)
        if disp == "SIG_IGN":
            return
        if sig in proc.sig_mask:
            proc.pending_signals.add(sig)
            return
        if proc.state == "STOPPED":
            if sig in STOP_SIGNALS and disp == "SIG_DFL":
                return
            proc.pending_signals.add(sig)
            return
        self._deliver_signal_running(proc, sig)

    def _send_signal_to_pgrp(self, pgid: int, sig: str) -> List[int]:
        targets = [p.pid for p in self._live_pgrp_members(pgid)]
        for pid in targets:
            proc = self.procs.get(pid)
            if proc is not None and proc.state != "ZOMBIE":
                self._send_signal(proc, sig)
        return targets

    def _sweep_newly_orphaned_stopped(self, prev_non_orphaned: Set[int]) -> None:
        for pgid in sorted(prev_non_orphaned):
            members = self._live_pgrp_members(pgid)
            if not members:
                continue
            if not self._is_pgrp_orphaned(pgid):
                continue
            if not any(m.state == "STOPPED" for m in members):
                continue
            self.events.append({"event": "pgrp_orphaned_stopped", "pgid": pgid})
            member_pids = [m.pid for m in members]
            for pid in member_pids:
                proc = self.procs.get(pid)
                if proc is not None and proc.state != "ZOMBIE":
                    self._send_signal(proc, "SIGHUP")
            for pid in member_pids:
                proc = self.procs.get(pid)
                if proc is not None and proc.state != "ZOMBIE":
                    self._send_signal(proc, "SIGCONT")

    def _check_bg_sigttou(self, proc: Process, tty: VirtualTTY) -> None:
        if not self._is_ctty_of(proc, tty) or proc.pgid == tty.fg_pgid:
            return
        if proc.disposition("SIGTTOU") == "SIG_IGN" or "SIGTTOU" in proc.sig_mask:
            return
        if self._is_pgrp_orphaned(proc.pgid):
            raise _KernelError("EIO")
        self._send_signal_to_pgrp(proc.pgid, "SIGTTOU")
        raise _KernelError("EINTR", signal="SIGTTOU")

    def _terminate(self, proc: Process, exit_code: Optional[int], term_signal: Optional[str]) -> None:
        prev_non_orphaned = self._non_orphaned_pgrps()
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

        if proc.pid == proc.sid and proc.ctty is not None:
            tty = self.ttys.get(proc.ctty)
            if tty is not None and tty.session_id == proc.sid:
                fg = tty.fg_pgid
                tty.session_id = None
                tty.fg_pgid = None
                for other in self.procs.values():
                    if other.sid == proc.sid and other.ctty == tty.name:
                        other.ctty = None
                self.events.append({"event": "ctty_detached", "tty": tty.name, "sid": proc.sid, "fg_pgid": fg})
                if fg is not None:
                    fg_pids = [p.pid for p in self._live_pgrp_members(fg)]
                    for pid in fg_pids:
                        member = self.procs.get(pid)
                        if member is not None and member.state != "ZOMBIE":
                            self._send_signal(member, "SIGHUP")
                    for pid in fg_pids:
                        member = self.procs.get(pid)
                        if member is not None and member.state == "STOPPED":
                            self._send_signal(member, "SIGCONT")

        self._sweep_newly_orphaned_stopped(prev_non_orphaned)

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
                proc.sig_dispositions.pop(sig, None)
        return {"op": "exec", "ok": True, "pid": proc.pid, "program": program}

    def op_exit(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        proc = self._require_caller(cmd.get("pid"))
        if proc.pid == 1:
            raise _KernelError("EPERM")
        code = cmd.get("code", 0)
        if not _is_int(code):
            raise _KernelError("EINVAL")
        self._terminate(proc, exit_code=code, term_signal=None)
        return {"op": "exit", "ok": True, "pid": proc.pid, "code": code}

    def op_setsid(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        proc = self._require_caller(cmd.get("pid"))
        if proc.pgid == proc.pid or any(
            p.state != "ZOMBIE" and p.pgid == proc.pid for p in self.procs.values()
        ):
            raise _KernelError("EPERM")
        prev_non_orphaned = self._non_orphaned_pgrps()
        proc.sid = proc.pid
        proc.pgid = proc.pid
        proc.ctty = None
        self._sweep_newly_orphaned_stopped(prev_non_orphaned)
        return {"op": "setsid", "ok": True, "pid": proc.pid, "sid": proc.sid, "pgid": proc.pgid}

    def op_setpgid(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        caller = self._require_caller(cmd.get("caller"))
        pid, pgid = cmd.get("pid", 0), cmd.get("pgid", 0)
        if not _is_int(pid) or not _is_int(pgid) or pid < 0 or pgid < 0:
            raise _KernelError("EINVAL")
        target_pid = caller.pid if pid == 0 else pid
        new_pgid = target_pid if pgid == 0 else pgid
        target = self.procs.get(target_pid)
        if target is None or target.state == "ZOMBIE":
            raise _KernelError("ESRCH")
        if target_pid != caller.pid and target.ppid != caller.pid:
            raise _KernelError("ESRCH")
        if target_pid != caller.pid:
            if target.sid != caller.sid:
                raise _KernelError("EPERM")
            if target.execed:
                raise _KernelError("EACCES")
        if target.pid == target.sid:
            raise _KernelError("EPERM")
        if new_pgid != target.pid:
            if not any(
                q.state != "ZOMBIE" and q.pgid == new_pgid and q.sid == caller.sid
                for q in self.procs.values()
            ):
                raise _KernelError("EPERM")
        else:
            if any(
                q.state != "ZOMBIE" and q.pgid == new_pgid and q.sid != caller.sid
                for q in self.procs.values()
            ):
                raise _KernelError("EPERM")
        old_pgid = target.pgid
        prev_non_orphaned = self._non_orphaned_pgrps()
        target.pgid = new_pgid
        if new_pgid != old_pgid:
            self._sweep_newly_orphaned_stopped(prev_non_orphaned)
        return {"op": "setpgid", "ok": True, "caller": caller.pid, "pid": target_pid, "pgid": new_pgid}

    def op_tiocsctty(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        proc = self._require_caller(cmd.get("pid"))
        tty = self._require_tty(cmd.get("tty"))
        steal = cmd.get("steal", False)
        if not isinstance(steal, bool):
            raise _KernelError("EINVAL")
        if proc.pid != proc.sid:
            raise _KernelError("EPERM")
        if proc.ctty == tty.name and tty.session_id == proc.sid:
            return {
                "op": "tiocsctty", "ok": True, "pid": proc.pid,
                "tty": tty.name, "sid": proc.sid, "fg_pgid": tty.fg_pgid,
            }
        if proc.ctty is not None:
            raise _KernelError("EPERM")
        if tty.session_id is not None and tty.session_id != proc.sid:
            raise _KernelError("EPERM")
        tty.session_id = proc.sid
        tty.fg_pgid = proc.pgid
        proc.ctty = tty.name
        self.events.append({"event": "ctty_acquired", "tty": tty.name, "sid": proc.sid, "fg_pgid": proc.pgid})
        return {
            "op": "tiocsctty", "ok": True, "pid": proc.pid,
            "tty": tty.name, "sid": proc.sid, "fg_pgid": tty.fg_pgid,
        }

    def op_tcgetpgrp(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        proc = self._require_caller(cmd.get("pid"))
        tty = self._require_tty(cmd.get("tty"))
        if not self._is_ctty_of(proc, tty):
            raise _KernelError("ENOTTY")
        return {"op": "tcgetpgrp", "ok": True, "pid": proc.pid, "tty": tty.name, "fg_pgid": tty.fg_pgid}

    def op_tcsetpgrp(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        proc = self._require_caller(cmd.get("pid"))
        tty = self._require_tty(cmd.get("tty"))
        if not self._is_ctty_of(proc, tty):
            raise _KernelError("ENOTTY")
        pgid = cmd.get("pgid")
        if not _is_int(pgid) or pgid <= 0:
            raise _KernelError("EINVAL")
        self._check_bg_sigttou(proc, tty)
        if not any(q.state != "ZOMBIE" and q.pgid == pgid and q.sid == proc.sid for q in self.procs.values()):
            raise _KernelError("EPERM")
        old_fg = tty.fg_pgid
        tty.fg_pgid = pgid
        self.events.append({"event": "fg_pgrp_changed", "tty": tty.name, "old_fg_pgid": old_fg, "new_fg_pgid": pgid})
        return {"op": "tcsetpgrp", "ok": True, "pid": proc.pid, "tty": tty.name, "fg_pgid": pgid}

    def op_tty_set_tostop(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        proc = self._require_caller(cmd.get("pid"))
        tty = self._require_tty(cmd.get("tty"))
        enabled = cmd.get("enabled")
        if not isinstance(enabled, bool):
            raise _KernelError("EINVAL")
        self._check_bg_sigttou(proc, tty)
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
        proc = self._require_caller(cmd.get("pid"))
        tty = self._require_tty(cmd.get("tty"))
        if self._is_ctty_of(proc, tty) and proc.pgid != tty.fg_pgid:
            if (
                proc.disposition("SIGTTIN") == "SIG_IGN"
                or "SIGTTIN" in proc.sig_mask
                or self._is_pgrp_orphaned(proc.pgid)
            ):
                raise _KernelError("EIO")
            self._send_signal_to_pgrp(proc.pgid, "SIGTTIN")
            raise _KernelError("EINTR", signal="SIGTTIN")
        data = tty.input_queue.pop(0) if tty.input_queue else ""
        return {"op": "tty_read", "ok": True, "pid": proc.pid, "tty": tty.name, "data": data}

    def op_tty_write(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        proc = self._require_caller(cmd.get("pid"))
        tty = self._require_tty(cmd.get("tty"))
        data = cmd.get("data")
        if not isinstance(data, str):
            raise _KernelError("EINVAL")
        if tty.tostop:
            self._check_bg_sigttou(proc, tty)
        tty.output_log.append(data)
        return {"op": "tty_write", "ok": True, "pid": proc.pid, "tty": tty.name, "bytes": len(data)}

    def op_tty_input(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        tty = self._require_tty(cmd.get("tty"))
        key = cmd.get("key")
        if not isinstance(key, str) or key not in KEY_TO_SIGNAL:
            raise _KernelError("EINVAL")
        sig = KEY_TO_SIGNAL[key]
        targets: List[int] = []
        if tty.session_id is not None and tty.fg_pgid is not None:
            targets = self._send_signal_to_pgrp(tty.fg_pgid, sig)
        return {
            "op": "tty_input", "ok": True, "tty": tty.name, "key": key,
            "signal": sig, "fg_pgid": tty.fg_pgid, "targets": targets,
        }

    def op_kill(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        caller = self._require_caller(cmd.get("caller"))
        target, sig = cmd.get("target"), cmd.get("signal")
        if not _is_int(target) or not isinstance(sig, str) or sig not in VALID_SIGNALS:
            raise _KernelError("EINVAL")
        if target == -1:
            raise _KernelError("EPERM")
        if target > 0:
            proc = self.procs.get(target)
            if proc is None:
                raise _KernelError("ESRCH")
            if proc.state == "ZOMBIE":
                return {"op": "kill", "ok": True, "caller": caller.pid, "target": target, "signal": sig, "targets": []}
            self._send_signal(proc, sig)
            return {"op": "kill", "ok": True, "caller": caller.pid, "target": target, "signal": sig, "targets": [proc.pid]}
        if target == 0:
            targets = self._send_signal_to_pgrp(caller.pgid, sig)
            return {"op": "kill", "ok": True, "caller": caller.pid, "target": 0, "signal": sig, "targets": targets}
        pgid = -target
        if not self._live_pgrp_members(pgid):
            raise _KernelError("ESRCH")
        targets = self._send_signal_to_pgrp(pgid, sig)
        return {"op": "kill", "ok": True, "caller": caller.pid, "target": target, "signal": sig, "targets": targets}

    def op_sigaction(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        proc = self._require_caller(cmd.get("pid"))
        sig, disp = cmd.get("signal"), cmd.get("disposition")
        if (
            not isinstance(sig, str)
            or sig not in VALID_SIGNALS
            or not isinstance(disp, str)
            or disp not in VALID_DISPOSITIONS
            or sig in UNCATCHABLE_SIGNALS
        ):
            raise _KernelError("EINVAL")
        if disp == "SIG_DFL":
            proc.sig_dispositions.pop(sig, None)
        else:
            proc.sig_dispositions[sig] = disp
        if disp == "SIG_IGN":
            proc.pending_signals.discard(sig)
        return {"op": "sigaction", "ok": True, "pid": proc.pid, "signal": sig, "disposition": disp}

    def op_sigprocmask(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        proc = self._require_caller(cmd.get("pid"))
        how, sigs = cmd.get("how"), cmd.get("signals")
        if (
            not isinstance(how, str)
            or how not in VALID_MASK_OPS
            or not isinstance(sigs, list)
            or any(not isinstance(s, str) or s not in VALID_SIGNALS for s in sigs)
        ):
            raise _KernelError("EINVAL")
        clean = set(sigs) - UNCATCHABLE_SIGNALS
        if how == "BLOCK":
            proc.sig_mask.update(clean)
        elif how == "UNBLOCK":
            proc.sig_mask.difference_update(clean)
        else:
            proc.sig_mask = clean
        self._drain_pending(proc)
        return {"op": "sigprocmask", "ok": True, "pid": proc.pid, "mask": _sort_signals(proc.sig_mask)}

    def op_waitpid(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        caller = self._require_caller(cmd.get("caller"))
        target, options = cmd.get("target", -1), cmd.get("options", [])
        if (
            not _is_int(target)
            or not isinstance(options, list)
            or any(not isinstance(o, str) or o not in VALID_WAIT_OPTIONS for o in options)
        ):
            raise _KernelError("EINVAL")
        matches: List[Process] = []
        for pid in sorted(self.procs):
            child = self.procs[pid]
            if child.ppid != caller.pid:
                continue
            if target > 0 and child.pid != target:
                continue
            if target == 0 and child.pgid != caller.pgid:
                continue
            if target < -1 and child.pgid != -target:
                continue
            matches.append(child)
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
            if (
                "WUNTRACED" in options
                and child.wait_event is not None
                and child.wait_event.get("kind") == "STOPPED"
            ):
                stop_sig = child.wait_event["signal"]
                child.wait_event = None
                return {
                    "op": "waitpid", "ok": True, "caller": caller.pid, "reaped_pid": child.pid,
                    "status": "STOPPED", "exit_code": None, "signal": stop_sig,
                }
            if (
                "WCONTINUED" in options
                and child.wait_event is not None
                and child.wait_event.get("kind") == "CONTINUED"
            ):
                child.wait_event = None
                return {
                    "op": "waitpid", "ok": True, "caller": caller.pid, "reaped_pid": child.pid,
                    "status": "CONTINUED", "exit_code": None, "signal": "SIGCONT",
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
        if not self._live_pgrp_members(pgid):
            raise _KernelError("ESRCH")
        return {"op": "is_pgrp_orphaned", "ok": True, "pgid": pgid, "orphaned": self._is_pgrp_orphaned(pgid)}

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
