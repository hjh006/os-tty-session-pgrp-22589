from __future__ import annotations

"""100% independent formal POSIX transition-system reference oracle.

Zero imports from starter/, solution/, or engine.py.
Models POSIX sessions, process groups, controlling TTYs, job-control signals,
orphaned process groups, and waitpid semantics using plain dictionary relations
plus explicit post-step POSIX invariant auditing.
"""

import copy
import json
from typing import Any, Dict, List, Optional, Set, Tuple

_SIG_ORDER: Tuple[str, ...] = (
    "SIGHUP",
    "SIGINT",
    "SIGQUIT",
    "SIGKILL",
    "SIGTERM",
    "SIGCONT",
    "SIGSTOP",
    "SIGTSTP",
    "SIGTTIN",
    "SIGTTOU",
)
_SIG_INDEX: Dict[str, int] = {name: idx for idx, name in enumerate(_SIG_ORDER)}
_UNCATCHABLE: Set[str] = {"SIGKILL", "SIGSTOP"}
_STOP_SIGS: Set[str] = {"SIGSTOP", "SIGTSTP", "SIGTTIN", "SIGTTOU"}
_TERM_SIGS: Set[str] = {"SIGHUP", "SIGINT", "SIGQUIT", "SIGKILL", "SIGTERM"}
_VALID_DISP: Set[str] = {"SIG_DFL", "SIG_IGN", "CATCH"}
_VALID_HOW: Set[str] = {"BLOCK", "UNBLOCK", "SETMASK"}
_VALID_WOPTS: Set[str] = {"WNOHANG", "WUNTRACED", "WCONTINUED"}
_KEY_MAP: Dict[str, str] = {
    "CTRL_C": "SIGINT",
    "CTRL_Z": "SIGTSTP",
    "CTRL_BACKSLASH": "SIGQUIT",
}


def _int_strict(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _canon_sigs(sigs: Set[str]) -> List[str]:
    return sorted(sigs, key=lambda s: _SIG_INDEX[s])


def _new_proc(
    pid: int,
    ppid: int,
    sid: int,
    pgid: int,
    ctty: Optional[str],
    program: str,
    sig_mask: Set[str],
    sig_disp: Dict[str, str],
) -> Dict[str, Any]:
    return {
        "pid": pid,
        "ppid": ppid,
        "sid": sid,
        "pgid": pgid,
        "state": "RUNNING",
        "ctty": ctty,
        "program": program,
        "execed": False,
        "exit_code": None,
        "term_signal": None,
        "stop_signal": None,
        "sig_mask": set(sig_mask),
        "pending_signals": set(),
        "sig_dispositions": dict(sig_disp),
        "wait_event": None,
    }


def _new_tty(name: str) -> Dict[str, Any]:
    return {
        "name": name,
        "session_id": None,
        "fg_pgid": None,
        "tostop": False,
        "input_queue": [],
        "output_log": [],
    }


def _disp_of(proc: Dict[str, Any], sig: str) -> str:
    if sig in _UNCATCHABLE:
        return "SIG_DFL"
    return proc["sig_dispositions"].get(sig, "SIG_DFL")


def _live_members(procs: Dict[int, Dict[str, Any]], pgid: int) -> List[Dict[str, Any]]:
    return [
        procs[pid]
        for pid in sorted(procs)
        if procs[pid]["state"] != "ZOMBIE" and procs[pid]["pgid"] == pgid
    ]


def _pgrp_orphaned_relation(procs: Dict[int, Dict[str, Any]], pgid: int) -> bool:
    """Declarative POSIX §3.264 orphaned process group relation."""
    members = _live_members(procs, pgid)
    if not members:
        return False
    sess = members[0]["sid"]
    for m in members:
        par = procs.get(m["ppid"])
        if par is None or par["state"] == "ZOMBIE":
            continue
        if par["sid"] == sess and par["pgid"] != pgid:
            return False
    return True


def _collect_non_orphaned_groups(procs: Dict[int, Dict[str, Any]]) -> Set[int]:
    groups = {p["pgid"] for p in procs.values() if p["state"] != "ZOMBIE"}
    return {g for g in groups if not _pgrp_orphaned_relation(procs, g)}


def _audit_live_invariants(procs: Dict[int, Dict[str, Any]], ttys: Dict[str, Dict[str, Any]]) -> List[str]:
    """Verify fundamental POSIX kernel state invariants."""
    violations: List[str] = []
    if 1 not in procs or procs[1]["state"] != "RUNNING":
        violations.append("PID 1 (init) must always exist and remain RUNNING")

    pgrp_to_sid: Dict[int, int] = {}
    for pid, p in sorted(procs.items()):
        if p["state"] not in {"RUNNING", "STOPPED", "ZOMBIE"}:
            violations.append(f"Invalid process state for pid {pid}: {p['state']!r}")
        if _UNCATCHABLE & set(p["sig_mask"]):
            violations.append(f"Uncatchable signal masked on pid {pid}: {p['sig_mask']}")
        for s in _UNCATCHABLE:
            if p["sig_dispositions"].get(s, "SIG_DFL") != "SIG_DFL":
                violations.append(f"Uncatchable signal {s} has non-default disposition on pid {pid}")

        if pid != 1:
            parent = procs.get(p["ppid"])
            if parent is None or parent["state"] == "ZOMBIE":
                violations.append(f"Process {pid} has dead/missing parent {p['ppid']} (failed reparenting)")

        if p["state"] == "ZOMBIE":
            if p["pending_signals"]:
                violations.append(f"ZOMBIE pid {pid} retains pending signals {p['pending_signals']}")
            if p["stop_signal"] is not None:
                violations.append(f"ZOMBIE pid {pid} retains stop_signal {p['stop_signal']}")
            continue

        # Live process invariants
        pg = p["pgid"]
        sid = p["sid"]
        if pg in pgrp_to_sid and pgrp_to_sid[pg] != sid:
            violations.append(f"Process group {pg} spans multiple sessions ({pgrp_to_sid[pg]} vs {sid})")
        pgrp_to_sid[pg] = sid

        if pid == sid and pg != sid:
            violations.append(f"Session leader pid {pid} has pgid {pg} != sid {sid}")

        ctty = p["ctty"]
        if ctty is not None:
            t = ttys.get(ctty)
            if t is None or t["session_id"] != sid:
                violations.append(f"Process {pid} (sid={sid}) attached to inconsistent ctty {ctty!r}")

    for tname, t in sorted(ttys.items()):
        if t["session_id"] is None and t["fg_pgid"] is not None:
            violations.append(f"Detached TTY {tname} still has fg_pgid={t['fg_pgid']}")
        if t["session_id"] is not None and t["fg_pgid"] is None:
            violations.append(f"Attached TTY {tname} (sid={t['session_id']}) missing fg_pgid")

    return violations


def _oracle_deliver_running(
    state: Dict[str, Any], pid: int, sig: str
) -> None:
    proc = state["procs"].get(pid)
    if proc is None or proc["state"] != "RUNNING":
        return
    disp = _disp_of(proc, sig)
    if disp == "SIG_IGN":
        return
    if disp == "CATCH":
        state["events"].append({"event": "signal_caught", "pid": pid, "signal": sig})
        return
    if sig == "SIGCONT" or pid == 1:
        return
    if sig in _TERM_SIGS:
        _oracle_terminate(state, pid, None, sig)
        return
    if sig in _STOP_SIGS:
        if sig != "SIGSTOP" and _pgrp_orphaned_relation(state["procs"], proc["pgid"]):
            state["events"].append({"event": "signal_discarded_orphaned", "pid": pid, "signal": sig})
            return
        proc["state"] = "STOPPED"
        proc["stop_signal"] = sig
        proc["wait_event"] = {"kind": "STOPPED", "signal": sig}
        state["events"].append({"event": "proc_stopped", "pid": pid, "signal": sig})


def _oracle_drain(state: Dict[str, Any], pid: int) -> None:
    while True:
        proc = state["procs"].get(pid)
        if proc is None or proc["state"] != "RUNNING":
            break
        ready = [s for s in _canon_sigs(proc["pending_signals"]) if s not in proc["sig_mask"]]
        if not ready:
            break
        nxt = ready[0]
        proc["pending_signals"].discard(nxt)
        _oracle_deliver_running(state, pid, nxt)


def _oracle_send_signal(state: Dict[str, Any], pid: int, sig: str) -> None:
    proc = state["procs"].get(pid)
    if proc is None or proc["state"] == "ZOMBIE":
        return

    if sig == "SIGCONT":
        proc["pending_signals"].difference_update(_STOP_SIGS)
        was_stopped = proc["state"] == "STOPPED"
        if was_stopped:
            proc["state"] = "RUNNING"
            proc["stop_signal"] = None
            proc["wait_event"] = {"kind": "CONTINUED"}
            state["events"].append({"event": "proc_continued", "pid": pid, "signal": "SIGCONT"})
        if _disp_of(proc, "SIGCONT") == "CATCH":
            if "SIGCONT" in proc["sig_mask"] or was_stopped:
                proc["pending_signals"].add("SIGCONT")
            else:
                state["events"].append({"event": "signal_caught", "pid": pid, "signal": "SIGCONT"})
        if was_stopped:
            _oracle_drain(state, pid)
        return

    if sig in _STOP_SIGS:
        proc["pending_signals"].discard("SIGCONT")

    if sig == "SIGKILL":
        if pid != 1:
            _oracle_terminate(state, pid, None, "SIGKILL")
        return

    if sig == "SIGSTOP":
        if pid != 1 and proc["state"] == "RUNNING":
            proc["state"] = "STOPPED"
            proc["stop_signal"] = "SIGSTOP"
            proc["wait_event"] = {"kind": "STOPPED", "signal": "SIGSTOP"}
            state["events"].append({"event": "proc_stopped", "pid": pid, "signal": "SIGSTOP"})
        return

    disp = _disp_of(proc, sig)
    if disp == "SIG_IGN":
        return
    if sig in proc["sig_mask"]:
        proc["pending_signals"].add(sig)
        return
    if proc["state"] == "STOPPED":
        if sig in _STOP_SIGS and disp == "SIG_DFL":
            return
        proc["pending_signals"].add(sig)
        return
    _oracle_deliver_running(state, pid, sig)


def _oracle_broadcast_pgrp(state: Dict[str, Any], pgid: int, sig: str) -> List[int]:
    pids = [p["pid"] for p in _live_members(state["procs"], pgid)]
    for tpid in pids:
        t = state["procs"].get(tpid)
        if t is not None and t["state"] != "ZOMBIE":
            _oracle_send_signal(state, tpid, sig)
    return pids


def _oracle_orphan_sweep(state: Dict[str, Any], before_non_orphaned: Set[int]) -> None:
    procs = state["procs"]
    for g in sorted(before_non_orphaned):
        members = _live_members(procs, g)
        if not members:
            continue
        if not _pgrp_orphaned_relation(procs, g):
            continue
        if not any(m["state"] == "STOPPED" for m in members):
            continue
        state["events"].append({"event": "pgrp_orphaned_stopped", "pgid": g})
        pids = [m["pid"] for m in members]
        for tpid in pids:
            t = procs.get(tpid)
            if t is not None and t["state"] != "ZOMBIE":
                _oracle_send_signal(state, tpid, "SIGHUP")
        for tpid in pids:
            t = procs.get(tpid)
            if t is not None and t["state"] != "ZOMBIE":
                _oracle_send_signal(state, tpid, "SIGCONT")


def _oracle_terminate(
    state: Dict[str, Any],
    pid: int,
    exit_code: Optional[int],
    term_signal: Optional[str],
) -> None:
    procs = state["procs"]
    proc = procs.get(pid)
    if proc is None or proc["state"] == "ZOMBIE":
        return

    before_non_orphaned = _collect_non_orphaned_groups(procs)
    proc["state"] = "ZOMBIE"
    proc["exit_code"] = exit_code
    proc["term_signal"] = term_signal
    proc["stop_signal"] = None
    proc["pending_signals"].clear()
    if term_signal is None:
        proc["wait_event"] = {"kind": "EXITED", "exit_code": exit_code}
        state["events"].append({"event": "proc_exited", "pid": pid, "exit_code": exit_code})
    else:
        proc["wait_event"] = {"kind": "SIGNALED", "signal": term_signal}
        state["events"].append({"event": "proc_signaled", "pid": pid, "signal": term_signal})

    for cid in sorted(procs):
        if procs[cid]["ppid"] == pid:
            procs[cid]["ppid"] = 1
            state["events"].append(
                {"event": "proc_reparented", "pid": cid, "old_ppid": pid, "new_ppid": 1}
            )

    if pid == proc["sid"] and proc["ctty"] is not None:
        tname = proc["ctty"]
        tty = state["ttys"].get(tname)
        if tty is not None and tty["session_id"] == proc["sid"]:
            fg = tty["fg_pgid"]
            tty["session_id"] = None
            tty["fg_pgid"] = None
            for qid in sorted(procs):
                if procs[qid]["sid"] == proc["sid"] and procs[qid]["ctty"] == tname:
                    procs[qid]["ctty"] = None
            state["events"].append(
                {"event": "ctty_detached", "tty": tname, "sid": proc["sid"], "fg_pgid": fg}
            )
            if fg is not None:
                fg_pids = [m["pid"] for m in _live_members(procs, fg)]
                for tpid in fg_pids:
                    t = procs.get(tpid)
                    if t is not None and t["state"] != "ZOMBIE":
                        _oracle_send_signal(state, tpid, "SIGHUP")
                for tpid in fg_pids:
                    t = procs.get(tpid)
                    if t is not None and t["state"] == "STOPPED":
                        _oracle_send_signal(state, tpid, "SIGCONT")

    _oracle_orphan_sweep(state, before_non_orphaned)


def _check_caller(state: Dict[str, Any], pid: Any) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    if not _int_strict(pid):
        return None, "ESRCH"
    p = state["procs"].get(pid)
    if p is None or p["state"] == "ZOMBIE":
        return None, "ESRCH"
    if p["state"] == "STOPPED":
        return None, "EPROCESS_STOPPED"
    return p, None


def _bg_sigttou_gate(
    state: Dict[str, Any], proc: Dict[str, Any], tty: Dict[str, Any], op: str
) -> Optional[Dict[str, Any]]:
    if proc["ctty"] == tty["name"] and tty["session_id"] == proc["sid"] and proc["pgid"] != tty["fg_pgid"]:
        if _disp_of(proc, "SIGTTOU") == "SIG_IGN" or "SIGTTOU" in proc["sig_mask"]:
            return None
        if _pgrp_orphaned_relation(state["procs"], proc["pgid"]):
            return {"op": op, "ok": False, "errno": "EIO"}
        _oracle_broadcast_pgrp(state, proc["pgid"], "SIGTTOU")
        return {"op": op, "ok": False, "errno": "EINTR", "signal": "SIGTTOU"}
    return None


def _step_op(state: Dict[str, Any], cmd: Dict[str, Any]) -> Dict[str, Any]:
    op = cmd.get("op")
    procs = state["procs"]
    ttys = state["ttys"]

    if op == "fork":
        parent, err = _check_caller(state, cmd.get("pid"))
        if err or parent is None:
            return {"op": "fork", "ok": False, "errno": err or "ESRCH"}
        cid = state["next_pid"]
        state["next_pid"] += 1
        procs[cid] = _new_proc(
            pid=cid,
            ppid=parent["pid"],
            sid=parent["sid"],
            pgid=parent["pgid"],
            ctty=parent["ctty"],
            program=parent["program"],
            sig_mask=parent["sig_mask"],
            sig_disp=parent["sig_dispositions"],
        )
        return {"op": "fork", "ok": True, "pid": parent["pid"], "child_pid": cid}

    if op == "exec":
        proc, err = _check_caller(state, cmd.get("pid"))
        if err or proc is None:
            return {"op": "exec", "ok": False, "errno": err or "ESRCH"}
        prog = cmd.get("program")
        if not isinstance(prog, str) or not prog:
            return {"op": "exec", "ok": False, "errno": "EINVAL"}
        proc["program"] = prog
        proc["execed"] = True
        for s in list(proc["sig_dispositions"]):
            if proc["sig_dispositions"][s] == "CATCH":
                proc["sig_dispositions"][s] = "SIG_DFL"
        return {"op": "exec", "ok": True, "pid": proc["pid"], "program": prog}

    if op == "exit":
        proc, err = _check_caller(state, cmd.get("pid"))
        if err or proc is None:
            return {"op": "exit", "ok": False, "errno": err or "ESRCH"}
        if proc["pid"] == 1:
            return {"op": "exit", "ok": False, "errno": "EPERM"}
        code = cmd.get("code", 0)
        if not _int_strict(code):
            return {"op": "exit", "ok": False, "errno": "EINVAL"}
        _oracle_terminate(state, proc["pid"], code, None)
        return {"op": "exit", "ok": True, "pid": proc["pid"], "code": code}

    if op == "setsid":
        proc, err = _check_caller(state, cmd.get("pid"))
        if err or proc is None:
            return {"op": "setsid", "ok": False, "errno": err or "ESRCH"}
        pid = proc["pid"]
        if proc["pgid"] == pid or any(q["state"] != "ZOMBIE" and q["pgid"] == pid for q in procs.values()):
            return {"op": "setsid", "ok": False, "errno": "EPERM"}
        before = _collect_non_orphaned_groups(procs)
        proc["sid"] = pid
        proc["pgid"] = pid
        proc["ctty"] = None
        _oracle_orphan_sweep(state, before)
        return {"op": "setsid", "ok": True, "pid": pid, "sid": pid, "pgid": pid}

    if op == "setpgid":
        caller, err = _check_caller(state, cmd.get("caller"))
        if err or caller is None:
            return {"op": "setpgid", "ok": False, "errno": err or "ESRCH"}
        pid = cmd.get("pid", 0)
        pgid = cmd.get("pgid", 0)
        if not _int_strict(pid) or not _int_strict(pgid) or pid < 0 or pgid < 0:
            return {"op": "setpgid", "ok": False, "errno": "EINVAL"}
        tpid = caller["pid"] if pid == 0 else pid
        npgid = tpid if pgid == 0 else pgid
        target = procs.get(tpid)
        if target is None or target["state"] == "ZOMBIE":
            return {"op": "setpgid", "ok": False, "errno": "ESRCH"}
        if tpid != caller["pid"] and target["ppid"] != caller["pid"]:
            return {"op": "setpgid", "ok": False, "errno": "ESRCH"}
        if tpid != caller["pid"]:
            if target["sid"] != caller["sid"]:
                return {"op": "setpgid", "ok": False, "errno": "EPERM"}
            if target["execed"]:
                return {"op": "setpgid", "ok": False, "errno": "EACCES"}
        if target["pid"] == target["sid"]:
            return {"op": "setpgid", "ok": False, "errno": "EPERM"}
        if npgid != tpid:
            if not any(q["state"] != "ZOMBIE" and q["pgid"] == npgid and q["sid"] == caller["sid"] for q in procs.values()):
                return {"op": "setpgid", "ok": False, "errno": "EPERM"}
        else:
            if any(q["state"] != "ZOMBIE" and q["pgid"] == npgid and q["sid"] != caller["sid"] for q in procs.values()):
                return {"op": "setpgid", "ok": False, "errno": "EPERM"}
        before = _collect_non_orphaned_groups(procs)
        old = target["pgid"]
        target["pgid"] = npgid
        if npgid != old:
            _oracle_orphan_sweep(state, before)
        return {"op": "setpgid", "ok": True, "caller": caller["pid"], "pid": tpid, "pgid": npgid}

    if op == "tiocsctty":
        proc, err = _check_caller(state, cmd.get("pid"))
        if err or proc is None:
            return {"op": "tiocsctty", "ok": False, "errno": err or "ESRCH"}
        tname = cmd.get("tty")
        if not isinstance(tname, str) or tname not in ttys:
            return {"op": "tiocsctty", "ok": False, "errno": "ENOTTY"}
        steal = cmd.get("steal", False)
        if not isinstance(steal, bool):
            return {"op": "tiocsctty", "ok": False, "errno": "EINVAL"}
        tty = ttys[tname]
        if proc["pid"] != proc["sid"]:
            return {"op": "tiocsctty", "ok": False, "errno": "EPERM"}
        if proc["ctty"] == tname and tty["session_id"] == proc["sid"]:
            return {
                "op": "tiocsctty", "ok": True, "pid": proc["pid"],
                "tty": tname, "sid": proc["sid"], "fg_pgid": tty["fg_pgid"],
            }
        if proc["ctty"] is not None:
            return {"op": "tiocsctty", "ok": False, "errno": "EPERM"}
        if tty["session_id"] is not None and tty["session_id"] != proc["sid"]:
            return {"op": "tiocsctty", "ok": False, "errno": "EPERM"}
        tty["session_id"] = proc["sid"]
        tty["fg_pgid"] = proc["pgid"]
        proc["ctty"] = tname
        state["events"].append(
            {"event": "ctty_acquired", "tty": tname, "sid": proc["sid"], "fg_pgid": proc["pgid"]}
        )
        return {
            "op": "tiocsctty", "ok": True, "pid": proc["pid"],
            "tty": tname, "sid": proc["sid"], "fg_pgid": tty["fg_pgid"],
        }

    if op == "tcgetpgrp":
        proc, err = _check_caller(state, cmd.get("pid"))
        if err or proc is None:
            return {"op": "tcgetpgrp", "ok": False, "errno": err or "ESRCH"}
        tname = cmd.get("tty")
        if not isinstance(tname, str) or tname not in ttys:
            return {"op": "tcgetpgrp", "ok": False, "errno": "ENOTTY"}
        tty = ttys[tname]
        if proc["ctty"] != tname or tty["session_id"] != proc["sid"]:
            return {"op": "tcgetpgrp", "ok": False, "errno": "ENOTTY"}
        return {"op": "tcgetpgrp", "ok": True, "pid": proc["pid"], "tty": tname, "fg_pgid": tty["fg_pgid"]}

    if op == "tcsetpgrp":
        proc, err = _check_caller(state, cmd.get("pid"))
        if err or proc is None:
            return {"op": "tcsetpgrp", "ok": False, "errno": err or "ESRCH"}
        tname = cmd.get("tty")
        if not isinstance(tname, str) or tname not in ttys:
            return {"op": "tcsetpgrp", "ok": False, "errno": "ENOTTY"}
        tty = ttys[tname]
        if proc["ctty"] != tname or tty["session_id"] != proc["sid"]:
            return {"op": "tcsetpgrp", "ok": False, "errno": "ENOTTY"}
        pgid = cmd.get("pgid")
        if not _int_strict(pgid) or pgid <= 0:
            return {"op": "tcsetpgrp", "ok": False, "errno": "EINVAL"}
        blocked = _bg_sigttou_gate(state, proc, tty, "tcsetpgrp")
        if blocked is not None:
            return blocked
        if not any(q["state"] != "ZOMBIE" and q["pgid"] == pgid and q["sid"] == proc["sid"] for q in procs.values()):
            return {"op": "tcsetpgrp", "ok": False, "errno": "EPERM"}
        old_fg = tty["fg_pgid"]
        tty["fg_pgid"] = pgid
        state["events"].append(
            {"event": "fg_pgrp_changed", "tty": tname, "old_fg_pgid": old_fg, "new_fg_pgid": pgid}
        )
        return {"op": "tcsetpgrp", "ok": True, "pid": proc["pid"], "tty": tname, "fg_pgid": pgid}

    if op == "tty_set_tostop":
        proc, err = _check_caller(state, cmd.get("pid"))
        if err or proc is None:
            return {"op": "tty_set_tostop", "ok": False, "errno": err or "ESRCH"}
        tname = cmd.get("tty")
        if not isinstance(tname, str) or tname not in ttys:
            return {"op": "tty_set_tostop", "ok": False, "errno": "ENOTTY"}
        enabled = cmd.get("enabled")
        if not isinstance(enabled, bool):
            return {"op": "tty_set_tostop", "ok": False, "errno": "EINVAL"}
        tty = ttys[tname]
        blocked = _bg_sigttou_gate(state, proc, tty, "tty_set_tostop")
        if blocked is not None:
            return blocked
        tty["tostop"] = enabled
        return {"op": "tty_set_tostop", "ok": True, "pid": proc["pid"], "tty": tname, "tostop": enabled}

    if op == "tty_feed":
        tname = cmd.get("tty")
        if not isinstance(tname, str) or tname not in ttys:
            return {"op": "tty_feed", "ok": False, "errno": "ENOTTY"}
        data = cmd.get("data")
        if not isinstance(data, str):
            return {"op": "tty_feed", "ok": False, "errno": "EINVAL"}
        ttys[tname]["input_queue"].append(data)
        return {"op": "tty_feed", "ok": True, "tty": tname, "queued": len(ttys[tname]["input_queue"])}

    if op == "tty_read":
        proc, err = _check_caller(state, cmd.get("pid"))
        if err or proc is None:
            return {"op": "tty_read", "ok": False, "errno": err or "ESRCH"}
        tname = cmd.get("tty")
        if not isinstance(tname, str) or tname not in ttys:
            return {"op": "tty_read", "ok": False, "errno": "ENOTTY"}
        tty = ttys[tname]
        if proc["ctty"] == tname and tty["session_id"] == proc["sid"] and proc["pgid"] != tty["fg_pgid"]:
            if (
                _disp_of(proc, "SIGTTIN") == "SIG_IGN"
                or "SIGTTIN" in proc["sig_mask"]
                or _pgrp_orphaned_relation(procs, proc["pgid"])
            ):
                return {"op": "tty_read", "ok": False, "errno": "EIO"}
            _oracle_broadcast_pgrp(state, proc["pgid"], "SIGTTIN")
            return {"op": "tty_read", "ok": False, "errno": "EINTR", "signal": "SIGTTIN"}
        data = tty["input_queue"].pop(0) if tty["input_queue"] else ""
        return {"op": "tty_read", "ok": True, "pid": proc["pid"], "tty": tname, "data": data}

    if op == "tty_write":
        proc, err = _check_caller(state, cmd.get("pid"))
        if err or proc is None:
            return {"op": "tty_write", "ok": False, "errno": err or "ESRCH"}
        tname = cmd.get("tty")
        if not isinstance(tname, str) or tname not in ttys:
            return {"op": "tty_write", "ok": False, "errno": "ENOTTY"}
        data = cmd.get("data")
        if not isinstance(data, str):
            return {"op": "tty_write", "ok": False, "errno": "EINVAL"}
        tty = ttys[tname]
        if tty["tostop"]:
            blocked = _bg_sigttou_gate(state, proc, tty, "tty_write")
            if blocked is not None:
                return blocked
        tty["output_log"].append(data)
        return {"op": "tty_write", "ok": True, "pid": proc["pid"], "tty": tname, "bytes": len(data)}

    if op == "tty_input":
        tname = cmd.get("tty")
        if not isinstance(tname, str) or tname not in ttys:
            return {"op": "tty_input", "ok": False, "errno": "ENOTTY"}
        key = cmd.get("key")
        if key not in _KEY_MAP:
            return {"op": "tty_input", "ok": False, "errno": "EINVAL"}
        sig = _KEY_MAP[key]
        tty = ttys[tname]
        targets: List[int] = []
        if tty["session_id"] is not None and tty["fg_pgid"] is not None:
            targets = _oracle_broadcast_pgrp(state, tty["fg_pgid"], sig)
        return {
            "op": "tty_input", "ok": True, "tty": tname, "key": key,
            "signal": sig, "fg_pgid": tty["fg_pgid"], "targets": targets,
        }

    if op == "kill":
        caller, err = _check_caller(state, cmd.get("caller"))
        if err or caller is None:
            return {"op": "kill", "ok": False, "errno": err or "ESRCH"}
        target = cmd.get("target")
        sig = cmd.get("signal")
        if not _int_strict(target) or sig not in _SIG_INDEX:
            return {"op": "kill", "ok": False, "errno": "EINVAL"}
        if target == -1:
            return {"op": "kill", "ok": False, "errno": "EPERM"}
        if target > 0:
            p = procs.get(target)
            if p is None:
                return {"op": "kill", "ok": False, "errno": "ESRCH"}
            if p["state"] == "ZOMBIE":
                return {"op": "kill", "ok": True, "caller": caller["pid"], "target": target, "signal": sig, "targets": []}
            _oracle_send_signal(state, target, sig)
            return {"op": "kill", "ok": True, "caller": caller["pid"], "target": target, "signal": sig, "targets": [target]}
        tpgid = caller["pgid"] if target == 0 else -target
        if not _live_members(procs, tpgid):
            return {"op": "kill", "ok": False, "errno": "ESRCH"}
        delivered = _oracle_broadcast_pgrp(state, tpgid, sig)
        return {"op": "kill", "ok": True, "caller": caller["pid"], "target": target, "signal": sig, "targets": delivered}

    if op == "sigaction":
        proc, err = _check_caller(state, cmd.get("pid"))
        if err or proc is None:
            return {"op": "sigaction", "ok": False, "errno": err or "ESRCH"}
        sig = cmd.get("signal")
        disp = cmd.get("disposition")
        if sig not in _SIG_INDEX or disp not in _VALID_DISP or sig in _UNCATCHABLE:
            return {"op": "sigaction", "ok": False, "errno": "EINVAL"}
        proc["sig_dispositions"][sig] = disp
        if disp == "SIG_IGN":
            proc["pending_signals"].discard(sig)
        return {"op": "sigaction", "ok": True, "pid": proc["pid"], "signal": sig, "disposition": disp}

    if op == "sigprocmask":
        proc, err = _check_caller(state, cmd.get("pid"))
        if err or proc is None:
            return {"op": "sigprocmask", "ok": False, "errno": err or "ESRCH"}
        how = cmd.get("how")
        sigs = cmd.get("signals")
        if how not in _VALID_HOW or not isinstance(sigs, list) or any(s not in _SIG_INDEX for s in sigs):
            return {"op": "sigprocmask", "ok": False, "errno": "EINVAL"}
        maskable = set(sigs) - _UNCATCHABLE
        if how == "BLOCK":
            proc["sig_mask"].update(maskable)
        elif how == "UNBLOCK":
            proc["sig_mask"].difference_update(sigs)
        else:
            proc["sig_mask"] = maskable
        new_mask = _canon_sigs(proc["sig_mask"])
        _oracle_drain(state, proc["pid"])
        return {"op": "sigprocmask", "ok": True, "pid": proc["pid"], "mask": new_mask}

    if op == "waitpid":
        caller, err = _check_caller(state, cmd.get("caller"))
        if err or caller is None:
            return {"op": "waitpid", "ok": False, "errno": err or "ESRCH"}
        target = cmd.get("target", -1)
        options = cmd.get("options", [])
        if not _int_strict(target) or not isinstance(options, list) or any(o not in _VALID_WOPTS for o in options):
            return {"op": "waitpid", "ok": False, "errno": "EINVAL"}
        opts = set(options)
        matches = []
        for cid in sorted(procs):
            p = procs[cid]
            if p["ppid"] != caller["pid"]:
                continue
            if target > 0 and cid != target:
                continue
            if target == 0 and p["pgid"] != caller["pgid"]:
                continue
            if target < -1 and p["pgid"] != -target:
                continue
            matches.append(p)
        if not matches:
            return {"op": "waitpid", "ok": False, "errno": "ECHILD"}
        for ch in matches:
            if ch["state"] == "ZOMBIE":
                del procs[ch["pid"]]
                if ch["term_signal"] is None:
                    return {
                        "op": "waitpid", "ok": True, "caller": caller["pid"], "reaped_pid": ch["pid"],
                        "status": "EXITED", "exit_code": ch["exit_code"], "signal": None,
                    }
                return {
                    "op": "waitpid", "ok": True, "caller": caller["pid"], "reaped_pid": ch["pid"],
                    "status": "SIGNALED", "exit_code": None, "signal": ch["term_signal"],
                }
            we = ch["wait_event"]
            if "WUNTRACED" in opts and we is not None and we.get("kind") == "STOPPED":
                sig = we["signal"]
                ch["wait_event"] = None
                return {
                    "op": "waitpid", "ok": True, "caller": caller["pid"], "reaped_pid": ch["pid"],
                    "status": "STOPPED", "exit_code": None, "signal": sig,
                }
            if "WCONTINUED" in opts and we is not None and we.get("kind") == "CONTINUED":
                ch["wait_event"] = None
                return {
                    "op": "waitpid", "ok": True, "caller": caller["pid"], "reaped_pid": ch["pid"],
                    "status": "CONTINUED", "exit_code": None, "signal": "SIGCONT",
                }
        if "WNOHANG" in opts:
            return {
                "op": "waitpid", "ok": True, "caller": caller["pid"], "reaped_pid": 0,
                "status": "NONE", "exit_code": None, "signal": None,
            }
        return {"op": "waitpid", "ok": False, "errno": "EAGAIN"}

    if op == "is_pgrp_orphaned":
        pgid = cmd.get("pgid")
        if not _int_strict(pgid) or pgid <= 0:
            return {"op": "is_pgrp_orphaned", "ok": False, "errno": "EINVAL"}
        if not _live_members(procs, pgid):
            return {"op": "is_pgrp_orphaned", "ok": False, "errno": "ESRCH"}
        return {
            "op": "is_pgrp_orphaned",
            "ok": True,
            "pgid": pgid,
            "orphaned": _pgrp_orphaned_relation(procs, pgid),
        }

    return {"op": str(op), "ok": False, "errno": "ENOSYS"}


def _serialize_proc(p: Dict[str, Any]) -> Dict[str, Any]:
    non_dfl = {
        s: p["sig_dispositions"][s]
        for s in _canon_sigs({k for k, v in p["sig_dispositions"].items() if v != "SIG_DFL"})
    }
    return {
        "pid": p["pid"],
        "ppid": p["ppid"],
        "sid": p["sid"],
        "pgid": p["pgid"],
        "state": p["state"],
        "ctty": p["ctty"],
        "program": p["program"],
        "execed": p["execed"],
        "exit_code": p["exit_code"],
        "term_signal": p["term_signal"],
        "stop_signal": p["stop_signal"],
        "sig_mask": _canon_sigs(p["sig_mask"]),
        "pending_signals": _canon_sigs(p["pending_signals"]),
        "sig_dispositions": non_dfl,
        "wait_event": copy.deepcopy(p["wait_event"]),
    }


def evaluate_oracle(workload: Dict[str, Any]) -> Dict[str, Any]:
    """Execute workload on the independent formal POSIX transition system."""
    spec = copy.deepcopy(workload)
    tty_names = list(spec.get("ttys", ["tty0"]))
    state: Dict[str, Any] = {
        "procs": {1: _new_proc(1, 0, 1, 1, None, "init", set(), {})},
        "next_pid": 2,
        "ttys": {name: _new_tty(name) for name in tty_names},
        "events": [],
    }
    results: List[Dict[str, Any]] = []
    for idx, cmd in enumerate(spec.get("ops", [])):
        results.append(_step_op(state, cmd))
        inv_errs = _audit_live_invariants(state["procs"], state["ttys"])
        if inv_errs:
            raise AssertionError(f"Oracle invariant failure after op #{idx} ({cmd}): {inv_errs[0]}")

    return {
        "results": results,
        "procs": {str(pid): _serialize_proc(state["procs"][pid]) for pid in sorted(state["procs"])},
        "ttys": {name: copy.deepcopy(state["ttys"][name]) for name in sorted(state["ttys"])},
        "events": list(state["events"]),
    }


def _audit_candidate_snapshot(actual: Dict[str, Any]) -> Optional[str]:
    """Check POSIX structural invariants on the candidate's serialized final state."""
    raw_procs = actual.get("procs")
    raw_ttys = actual.get("ttys")
    if not isinstance(raw_procs, dict) or not isinstance(raw_ttys, dict):
        return "procs and ttys must be JSON objects"
    try:
        procs_map: Dict[int, Dict[str, Any]] = {}
        for k, v in raw_procs.items():
            pid = int(k)
            if not isinstance(v, dict):
                return f"procs[{k!r}] is not a dict"
            procs_map[pid] = {
                "pid": v.get("pid"),
                "ppid": v.get("ppid"),
                "sid": v.get("sid"),
                "pgid": v.get("pgid"),
                "state": v.get("state"),
                "ctty": v.get("ctty"),
                "sig_mask": set(v.get("sig_mask", [])),
                "pending_signals": set(v.get("pending_signals", [])),
                "sig_dispositions": dict(v.get("sig_dispositions", {})),
                "stop_signal": v.get("stop_signal"),
            }
        ttys_map: Dict[str, Dict[str, Any]] = {
            k: dict(v) for k, v in raw_ttys.items() if isinstance(v, dict)
        }
    except Exception as exc:
        return f"Malformed procs/ttys structure: {exc}"

    errs = _audit_live_invariants(procs_map, ttys_map)
    return errs[0] if errs else None


def compare_with_oracle(actual: Any, expected: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
    """Compare candidate output against independent oracle output and POSIX invariants."""
    if not isinstance(actual, dict):
        return False, f"Output must be a dict, got {type(actual).__name__}"
    try:
        json.dumps(actual, allow_nan=False)
    except (TypeError, ValueError) as exc:
        return False, f"Output is not strict JSON-serializable: {exc}"

    req_keys = {"results", "procs", "ttys", "events"}
    missing = req_keys - set(actual.keys())
    if missing:
        return False, f"Missing top-level keys: {sorted(missing)}"

    inv_err = _audit_candidate_snapshot(actual)
    if inv_err:
        return False, f"POSIX invariant violation: {inv_err}"

    # 1. Compare op results 1-to-1
    act_res = actual["results"]
    exp_res = expected["results"]
    if not isinstance(act_res, list) or len(act_res) != len(exp_res):
        return False, f"results length mismatch: expected {len(exp_res)}, got {len(act_res) if isinstance(act_res, list) else type(act_res).__name__}"
    for idx, (ar, er) in enumerate(zip(act_res, exp_res)):
        if ar != er:
            return False, f"results[{idx}] ({er.get('op')}) mismatch: expected {er}, got {ar}"

    # 2. Compare final process table
    act_procs = actual["procs"]
    exp_procs = expected["procs"]
    if set(act_procs.keys()) != set(exp_procs.keys()):
        return False, f"procs PIDs mismatch: expected {sorted(exp_procs.keys())}, got {sorted(act_procs.keys())}"
    for pid_str in sorted(exp_procs.keys(), key=int):
        if act_procs[pid_str] != exp_procs[pid_str]:
            for field in exp_procs[pid_str]:
                if act_procs[pid_str].get(field) != exp_procs[pid_str][field]:
                    return (
                        False,
                        f"procs[{pid_str}].{field} mismatch: expected {exp_procs[pid_str][field]!r}, got {act_procs[pid_str].get(field)!r}",
                    )
            return False, f"procs[{pid_str}] mismatch: expected {exp_procs[pid_str]}, got {act_procs[pid_str]}"

    # 3. Compare TTY states
    act_ttys = actual["ttys"]
    exp_ttys = expected["ttys"]
    if set(act_ttys.keys()) != set(exp_ttys.keys()):
        return False, f"ttys keys mismatch: expected {sorted(exp_ttys.keys())}, got {sorted(act_ttys.keys())}"
    for tname in sorted(exp_ttys.keys()):
        if act_ttys[tname] != exp_ttys[tname]:
            return False, f"ttys[{tname!r}] mismatch: expected {exp_ttys[tname]}, got {act_ttys[tname]}"

    # 4. Compare ordered lifecycle/signal trace events
    act_ev = actual["events"]
    exp_ev = expected["events"]
    if act_ev != exp_ev:
        min_len = min(len(act_ev), len(exp_ev)) if isinstance(act_ev, list) else 0
        for idx in range(min_len):
            if act_ev[idx] != exp_ev[idx]:
                return False, f"events[{idx}] mismatch: expected {exp_ev[idx]}, got {act_ev[idx]}"
        return False, f"events length mismatch: expected {len(exp_ev)}, got {len(act_ev) if isinstance(act_ev, list) else type(act_ev).__name__}"

    return True, None
