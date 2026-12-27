from __future__ import annotations

"""42 deterministic hidden test cases (16 core, 20 edge, 6 legacy) for os-tty-session-pgrp-22589."""

from dataclasses import dataclass
from typing import Any, Dict, List


@dataclass(frozen=True)
class CaseSpec:
    case_id: str
    group: str
    feature_area: str
    title: str
    workload: Dict[str, Any]


def build_cases() -> List[CaseSpec]:
    return [
        # =====================================================================
        # CORE (16 cases x 2.25 pts = 36.0 pts)
        # =====================================================================
        CaseSpec(
            case_id="core_01_setsid_new_session_and_eperm_leader",
            group="core",
            feature_area="setsid",
            title="setsid() creates new session/pgrp, detaches CTTY, rejects leader with EPERM",
            workload={
                "ttys": ["tty0", "tty1"],
                "ops": [
                    {"op": "setsid", "pid": 1},  # init is already pgrp leader -> EPERM
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "setsid", "pid": 2},  # sid=2, pgid=2
                    {"op": "setsid", "pid": 2},  # already leader -> EPERM
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},
                    {"op": "fork", "pid": 2},  # pid 3 inherits ctty="tty0", sid=2, pgid=2
                    {"op": "setsid", "pid": 3},  # new session 3, detaches ctty without altering tty0
                    {"op": "tcgetpgrp", "pid": 3, "tty": "tty0"},  # ENOTTY
                    {"op": "tcgetpgrp", "pid": 2, "tty": "tty0"},  # still fg_pgid=2
                    {"op": "tiocsctty", "pid": 3, "tty": "tty1"},  # acquires free tty1
                ],
            },
        ),
        CaseSpec(
            case_id="core_02_setpgid_self_child_and_zero_aliases",
            group="core",
            feature_area="setpgid",
            title="setpgid(pid, pgid) resolves 0 aliases, parent-on-child before exec, sibling join",
            workload={
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (shell)
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 0},  # pgid=3
                    {"op": "fork", "pid": 2},  # pid 4
                    {"op": "setpgid", "caller": 4, "pid": 0, "pgid": 3},  # pid 4 joins sibling pgid 3
                    {"op": "fork", "pid": 2},  # pid 5
                    {"op": "setpgid", "caller": 5, "pid": 0, "pgid": 0},  # pid 5 forms pgid 5
                    {"op": "setpgid", "caller": 2, "pid": 5, "pgid": 3},  # parent moves un-execed pid 5 to pgid 3
                ],
            },
        ),
        CaseSpec(
            case_id="core_03_setpgid_errno_matrix",
            group="core",
            feature_area="setpgid",
            title="setpgid enforces EINVAL, ESRCH, EACCES (post-exec child), and EPERM",
            workload={
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (session 2)
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 1},  # pid 3 (session 3)
                    {"op": "setsid", "pid": 3},
                    {"op": "fork", "pid": 2},  # pid 4 (child of 2)
                    {"op": "fork", "pid": 4},  # pid 5 (grandchild of 2)
                    {"op": "setpgid", "caller": 2, "pid": 4, "pgid": -1},  # EINVAL
                    {"op": "setpgid", "caller": 2, "pid": -2, "pgid": 0},  # EINVAL
                    {"op": "setpgid", "caller": 2, "pid": 99, "pgid": 0},  # ESRCH (nonexistent)
                    {"op": "setpgid", "caller": 2, "pid": 5, "pgid": 5},  # ESRCH (grandchild)
                    {"op": "setpgid", "caller": 2, "pid": 0, "pgid": 2},  # EPERM (session leader)
                    {"op": "setpgid", "caller": 4, "pid": 0, "pgid": 3},  # EPERM (pgid 3 in other session)
                    {"op": "setpgid", "caller": 4, "pid": 0, "pgid": 77},  # EPERM (nonexistent pgid)
                    {"op": "exec", "pid": 4, "program": "worker"},
                    {"op": "setpgid", "caller": 2, "pid": 4, "pgid": 4},  # EACCES (child execed)
                    {"op": "fork", "pid": 2},  # pid 6
                    {"op": "setsid", "pid": 6},  # leaves session 2
                    {"op": "setpgid", "caller": 2, "pid": 6, "pgid": 2},  # EPERM (different session)
                ],
            },
        ),
        CaseSpec(
            case_id="core_04_tiocsctty_acquire_steal_denied_and_tcgetpgrp",
            group="core",
            feature_area="ctty",
            title="TIOCSCTTY requires session leader without CTTY, denies steal, and drives tcgetpgrp",
            workload={
                "ttys": ["tty0", "tty1"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (sess 2)
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3 (non-leader in sess 2)
                    {"op": "tiocsctty", "pid": 3, "tty": "tty0"},  # EPERM (non-leader)
                    {"op": "tiocsctty", "pid": 2, "tty": "tty9"},  # ENOTTY
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},  # OK
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},  # idempotent OK
                    {"op": "tiocsctty", "pid": 2, "tty": "tty1"},  # EPERM (already owns tty0)
                    {"op": "fork", "pid": 1},  # pid 4 (sess 4)
                    {"op": "setsid", "pid": 4},
                    {"op": "tiocsctty", "pid": 4, "tty": "tty0", "steal": False},  # EPERM
                    {"op": "tiocsctty", "pid": 4, "tty": "tty0", "steal": True},  # EPERM (steal denied)
                    {"op": "fork", "pid": 2},  # pid 5 inherits tty0
                    {"op": "tcgetpgrp", "pid": 5, "tty": "tty0"},  # OK -> 2
                    {"op": "tcgetpgrp", "pid": 3, "tty": "tty0"},  # ENOTTY (forked before tiocsctty -> ctty=None)
                    {"op": "tcgetpgrp", "pid": 4, "tty": "tty0"},  # ENOTTY
                ],
            },
        ),
        CaseSpec(
            case_id="core_05_session_leader_exit_ctty_hangup_fg_only",
            group="core",
            feature_area="ctty",
            title="Session leader exit detaches CTTY, SIGHUP(+SIGCONT) fg pgrp, leaves running bg alive",
            workload={
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (session leader)
                    {"op": "setsid", "pid": 2},
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},
                    {"op": "fork", "pid": 2},  # pid 3 (fg job)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "fork", "pid": 3},  # pid 4 (fg sibling)
                    {"op": "fork", "pid": 2},  # pid 5 (bg running job)
                    {"op": "setpgid", "caller": 2, "pid": 5, "pgid": 5},
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 3},
                    {"op": "kill", "caller": 2, "target": 4, "signal": "SIGSTOP"},  # one fg member stopped
                    {"op": "exit", "pid": 2, "code": 0},
                    {"op": "tcgetpgrp", "pid": 5, "tty": "tty0"},  # ENOTTY after detach
                    {"op": "fork", "pid": 1},  # pid 6 (new session leader)
                    {"op": "setsid", "pid": 6},
                    {"op": "tiocsctty", "pid": 6, "tty": "tty0"},  # succeeds on freed tty0
                ],
            },
        ),
        CaseSpec(
            case_id="core_06_tcsetpgrp_switch_and_bg_sigttou",
            group="core",
            feature_area="tcsetpgrp",
            title="tcsetpgrp validates ENOTTY/EINVAL/EPERM, sends SIGTTOU to bg caller unless ignored/blocked",
            workload={
                "ttys": ["tty0", "tty1"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (shell)
                    {"op": "setsid", "pid": 2},
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},
                    {"op": "fork", "pid": 1},  # pid 3 (other session)
                    {"op": "setsid", "pid": 3},
                    {"op": "fork", "pid": 2},  # pid 4 (job A)
                    {"op": "setpgid", "caller": 2, "pid": 4, "pgid": 4},
                    {"op": "fork", "pid": 2},  # pid 5 (job B)
                    {"op": "setpgid", "caller": 2, "pid": 5, "pgid": 5},
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty1", "pgid": 4},  # ENOTTY
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 0},  # EINVAL
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 3},  # EPERM (other session)
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 4},  # OK -> fg=4
                    {"op": "tcsetpgrp", "pid": 5, "tty": "tty0", "pgid": 5},  # bg job B -> SIGTTOU stop
                    {"op": "sigprocmask", "pid": 2, "how": "BLOCK", "signals": ["SIGTTOU"]},
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 2},  # shell blocks SIGTTOU -> reclaims fg
                ],
            },
        ),
        CaseSpec(
            case_id="core_07_tty_keyboard_signals_fg_pgrp_only",
            group="core",
            feature_area="tty_signals",
            title="CTRL_C/CTRL_Z/CTRL_BACKSLASH deliver SIGINT/SIGTSTP/SIGQUIT to all live fg pgrp members only",
            workload={
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (shell)
                    {"op": "setsid", "pid": 2},
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},
                    {"op": "sigaction", "pid": 2, "signal": "SIGTTOU", "disposition": "SIG_IGN"},
                    {"op": "fork", "pid": 2},  # pid 3 (fg1)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "fork", "pid": 3},  # pid 4 (fg1 sibling)
                    {"op": "fork", "pid": 2},  # pid 5 (bg)
                    {"op": "setpgid", "caller": 2, "pid": 5, "pgid": 5},
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 3},
                    {"op": "tty_input", "tty": "tty0", "key": "CTRL_Z"},  # stops 3 and 4
                    {"op": "kill", "caller": 2, "target": -3, "signal": "SIGCONT"},
                    {"op": "sigaction", "pid": 3, "signal": "SIGINT", "disposition": "CATCH"},
                    {"op": "tty_input", "tty": "tty0", "key": "CTRL_C"},  # 3 catches, 4 dies
                    {"op": "tty_input", "tty": "tty0", "key": "CTRL_BACKSLASH"},  # 3 dies with SIGQUIT
                ],
            },
        ),
        CaseSpec(
            case_id="core_08_bg_tty_read_sigttin_and_eio_rules",
            group="core",
            feature_area="bg_io",
            title="Background tty_read sends SIGTTIN to entire pgrp; returns EIO if SIGTTIN ignored or blocked",
            workload={
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (shell)
                    {"op": "setsid", "pid": 2},
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},
                    {"op": "tty_feed", "tty": "tty0", "data": "top_secret"},
                    {"op": "fork", "pid": 2},  # pid 3 (bg pgrp 3)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "fork", "pid": 3},  # pid 4 (sibling in bg pgrp 3)
                    {"op": "tty_read", "pid": 3, "tty": "tty0"},  # SIGTTIN stops 3 & 4
                    {"op": "fork", "pid": 2},  # pid 5 (bg ignoring SIGTTIN)
                    {"op": "setpgid", "caller": 2, "pid": 5, "pgid": 5},
                    {"op": "sigaction", "pid": 5, "signal": "SIGTTIN", "disposition": "SIG_IGN"},
                    {"op": "tty_read", "pid": 5, "tty": "tty0"},  # EIO
                    {"op": "fork", "pid": 2},  # pid 6 (bg blocking SIGTTIN)
                    {"op": "setpgid", "caller": 2, "pid": 6, "pgid": 6},
                    {"op": "sigprocmask", "pid": 6, "how": "BLOCK", "signals": ["SIGTTIN"]},
                    {"op": "tty_read", "pid": 6, "tty": "tty0"},  # EIO
                    {"op": "tty_read", "pid": 2, "tty": "tty0"},  # fg shell reads intact "top_secret"
                ],
            },
        ),
        CaseSpec(
            case_id="core_09_bg_tty_read_orphaned_pgrp_eio",
            group="core",
            feature_area="bg_io",
            title="Background tty_read in orphaned pgrp fails immediately with EIO instead of SIGTTIN",
            workload={
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (shell)
                    {"op": "setsid", "pid": 2},
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},
                    {"op": "tty_feed", "tty": "tty0", "data": "fg_only"},
                    {"op": "fork", "pid": 2},  # pid 3 (fg job)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 3},
                    {"op": "is_pgrp_orphaned", "pgid": 2},  # True (session leader pgrp)
                    {"op": "tty_read", "pid": 2, "tty": "tty0"},  # EIO, stays RUNNING
                    {"op": "fork", "pid": 2},  # pid 4 (subparent)
                    {"op": "setpgid", "caller": 2, "pid": 4, "pgid": 4},
                    {"op": "fork", "pid": 4},  # pid 5 (bg child in pgrp 5)
                    {"op": "setpgid", "caller": 4, "pid": 5, "pgid": 5},
                    {"op": "exit", "pid": 4, "code": 0},  # orphans running pgrp 5
                    {"op": "is_pgrp_orphaned", "pgid": 5},  # True
                    {"op": "tty_read", "pid": 5, "tty": "tty0"},  # EIO, stays RUNNING
                ],
            },
        ),
        CaseSpec(
            case_id="core_10_bg_tty_write_tostop_off_vs_on",
            group="core",
            feature_area="bg_io",
            title="Background tty_write allowed when TOSTOP=False; SIGTTOU when TOSTOP=True unless ignored/blocked",
            workload={
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (shell)
                    {"op": "setsid", "pid": 2},
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},
                    {"op": "fork", "pid": 2},  # pid 3 (bg pgrp 3)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "fork", "pid": 3},  # pid 4 (sibling in bg pgrp 3)
                    {"op": "tty_write", "pid": 3, "tty": "tty0", "data": "tostop_off"},
                    {"op": "tty_set_tostop", "pid": 2, "tty": "tty0", "enabled": True},
                    {"op": "tty_write", "pid": 3, "tty": "tty0", "data": "blocked_write"},  # SIGTTOU stops 3 & 4
                    {"op": "fork", "pid": 2},  # pid 5 (ignores SIGTTOU)
                    {"op": "setpgid", "caller": 2, "pid": 5, "pgid": 5},
                    {"op": "sigaction", "pid": 5, "signal": "SIGTTOU", "disposition": "SIG_IGN"},
                    {"op": "tty_write", "pid": 5, "tty": "tty0", "data": "ign_ok"},
                    {"op": "fork", "pid": 2},  # pid 6 (blocks SIGTTOU)
                    {"op": "setpgid", "caller": 2, "pid": 6, "pgid": 6},
                    {"op": "sigprocmask", "pid": 6, "how": "BLOCK", "signals": ["SIGTTOU"]},
                    {"op": "tty_write", "pid": 6, "tty": "tty0", "data": "mask_ok"},
                ],
            },
        ),
        CaseSpec(
            case_id="core_11_bg_tty_write_tostop_orphaned_eio",
            group="core",
            feature_area="bg_io",
            title="Background tty_write with TOSTOP=True in orphaned pgrp fails EIO unless SIGTTOU ignored/blocked",
            workload={
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (shell)
                    {"op": "setsid", "pid": 2},
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},
                    {"op": "tty_set_tostop", "pid": 2, "tty": "tty0", "enabled": True},
                    {"op": "fork", "pid": 2},  # pid 3 (fg job)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 3},
                    # pid 2 is orphaned bg pgrp 2
                    {"op": "tty_write", "pid": 2, "tty": "tty0", "data": "denied"},  # EIO
                    {"op": "sigaction", "pid": 2, "signal": "SIGTTOU", "disposition": "SIG_IGN"},
                    {"op": "tty_write", "pid": 2, "tty": "tty0", "data": "allowed_ign"},  # OK
                ],
            },
        ),
        CaseSpec(
            case_id="core_12_orphan_pgrp_exit_sighup_sigcont",
            group="core",
            feature_area="orphan_pgrp",
            title="Parent exit newly orphaning a stopped pgrp immediately sends SIGHUP followed by SIGCONT",
            workload={
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (session leader)
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3 (parent in pgrp 3)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "fork", "pid": 3},  # pid 4 (child in pgrp 4)
                    {"op": "setpgid", "caller": 3, "pid": 4, "pgid": 4},
                    {"op": "kill", "caller": 2, "target": 4, "signal": "SIGTSTP"},
                    {"op": "is_pgrp_orphaned", "pgid": 4},  # False
                    {"op": "exit", "pid": 3, "code": 0},  # orphans stopped pgrp 4 -> SIGHUP+SIGCONT -> ZOMBIE(SIGHUP)
                    {"op": "waitpid", "caller": 1, "target": 4, "options": []},  # init reaps reparented child 4
                ],
            },
        ),
        CaseSpec(
            case_id="core_13_orphan_pgrp_running_only_no_sighup",
            group="core",
            feature_area="orphan_pgrp",
            title="Parent exit newly orphaning a RUNNING-only pgrp does NOT send SIGHUP or SIGCONT",
            workload={
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "fork", "pid": 3},  # pid 4 (RUNNING)
                    {"op": "setpgid", "caller": 3, "pid": 4, "pgid": 4},
                    {"op": "fork", "pid": 4},  # pid 5 (RUNNING sibling in pgrp 4)
                    {"op": "is_pgrp_orphaned", "pgid": 4},  # False
                    {"op": "exit", "pid": 3, "code": 0},
                    {"op": "is_pgrp_orphaned", "pgid": 4},  # True
                ],
            },
        ),
        CaseSpec(
            case_id="core_14_orphan_pgrp_triggered_by_setpgid",
            group="core",
            feature_area="orphan_pgrp",
            title="setpgid moving controlling parent into child's stopped pgrp triggers newly-orphaned SIGHUP+SIGCONT",
            workload={
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (session leader)
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3 (pgrp 3)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "fork", "pid": 3},  # pid 4 (pgrp 4)
                    {"op": "setpgid", "caller": 3, "pid": 4, "pgid": 4},
                    {"op": "exit", "pid": 2, "code": 0},  # reparents 3 to init (sid 1 != 2); 3 is RUNNING so survives
                    {"op": "kill", "caller": 3, "target": 4, "signal": "SIGSTOP"},
                    {"op": "is_pgrp_orphaned", "pgid": 4},  # False (parent 3 in sid 2, pgid 3 != 4)
                    {"op": "setpgid", "caller": 3, "pid": 0, "pgid": 4},  # 3 joins 4 -> newly orphaned & stopped!
                ],
            },
        ),
        CaseSpec(
            case_id="core_15_sigcont_resumes_and_clears_pending_stops",
            group="core",
            feature_area="signals",
            title="SIGCONT resumes even when blocked/ignored, clears pending stop signals; stops clear pending SIGCONT",
            workload={
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (shell)
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3 (non-orphaned pgrp 3)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "sigaction", "pid": 3, "signal": "SIGCONT", "disposition": "SIG_IGN"},
                    {"op": "sigprocmask", "pid": 3, "how": "BLOCK", "signals": ["SIGTSTP", "SIGTTIN", "SIGCONT"]},
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGTSTP"},  # queued
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGTTIN"},  # queued
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGSTOP"},  # stops 3
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGCONT"},  # resumes AND clears SIGTSTP/SIGTTIN!
                    {"op": "sigprocmask", "pid": 3, "how": "UNBLOCK", "signals": ["SIGTSTP", "SIGTTIN"]},
                    # Reverse: stop signal clears pending caught SIGCONT
                    {"op": "sigaction", "pid": 3, "signal": "SIGCONT", "disposition": "CATCH"},
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGCONT"},  # blocked -> pending SIGCONT
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGTSTP"},  # stops 3 AND clears pending SIGCONT!
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGCONT"},  # resumes (SIGCONT still blocked -> newly pending)
                    {"op": "sigprocmask", "pid": 3, "how": "UNBLOCK", "signals": ["SIGCONT"]},  # catches once
                ],
            },
        ),
        CaseSpec(
            case_id="core_16_waitpid_wuntraced_wcontinued_and_pgrp_targets",
            group="core",
            feature_area="waitpid",
            title="waitpid supports WUNTRACED, WCONTINUED, target=0 (own pgrp), target=-pgid, one-shot event consumption",
            workload={
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (shell)
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3 (pgrp 3)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "fork", "pid": 2},  # pid 4 (pgrp 2 = shell's pgrp)
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGTSTP"},
                    {"op": "waitpid", "caller": 2, "target": -3, "options": ["WNOHANG"]},  # no WUNTRACED -> NONE
                    {"op": "waitpid", "caller": 2, "target": 0, "options": ["WNOHANG", "WUNTRACED"]},  # only pgrp 2 -> NONE
                    {"op": "waitpid", "caller": 2, "target": -3, "options": ["WUNTRACED"]},  # STOPPED(SIGTSTP)
                    {"op": "waitpid", "caller": 2, "target": -3, "options": ["WNOHANG", "WUNTRACED"]},  # consumed -> NONE
                    {"op": "kill", "caller": 2, "target": -3, "signal": "SIGCONT"},
                    {"op": "waitpid", "caller": 2, "target": -3, "options": ["WNOHANG"]},  # no WCONTINUED -> NONE
                    {"op": "waitpid", "caller": 2, "target": -3, "options": ["WCONTINUED"]},  # CONTINUED
                    {"op": "waitpid", "caller": 2, "target": -3, "options": ["WNOHANG", "WCONTINUED"]},  # consumed -> NONE
                    {"op": "exit", "pid": 4, "code": 11},
                    {"op": "waitpid", "caller": 2, "target": 0, "options": []},  # reaps pid 4 (pgrp 2)
                    {"op": "waitpid", "caller": 2, "target": -99, "options": ["WNOHANG"]},  # ECHILD
                ],
            },
        ),
        # =====================================================================
        # EDGE (20 cases x 0.70 pts = 14.0 pts)
        # =====================================================================
        CaseSpec(
            case_id="edge_01_setsid_eperm_when_other_proc_holds_pid_as_pgid",
            group="edge",
            feature_area="setsid",
            title="setsid() fails with EPERM when another live process still has pgid == caller.pid",
            workload={
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (shell)
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "fork", "pid": 3},  # pid 4 in pgid 3
                    {"op": "fork", "pid": 2},  # pid 5
                    {"op": "setpgid", "caller": 2, "pid": 5, "pgid": 5},
                    {"op": "setpgid", "caller": 3, "pid": 0, "pgid": 5},  # pid 3 leaves pgid 3; pid 4 still in pgid 3!
                    {"op": "setsid", "pid": 3},  # EPERM (collision with pid 4's pgid=3)
                    {"op": "exit", "pid": 4, "code": 0},  # now pgid 3 has no live members
                    {"op": "setsid", "pid": 3},  # now succeeds!
                ],
            },
        ),
        CaseSpec(
            case_id="edge_02_setpgid_self_after_exec_allowed_parent_denied",
            group="edge",
            feature_area="setpgid",
            title="After child exec(), parent setpgid fails EACCES while child self setpgid succeeds",
            workload={
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3
                    {"op": "exec", "pid": 3, "program": "grep"},
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},  # EACCES
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 2},  # even no-op pgid fails EACCES after exec!
                    {"op": "setpgid", "caller": 3, "pid": 0, "pgid": 0},  # self OK -> pgid=3
                    {"op": "setpgid", "caller": 3, "pid": 3, "pgid": 2},  # self rejoining parent pgrp OK -> pgid=2
                ],
            },
        ),
        CaseSpec(
            case_id="edge_03_setpgid_after_child_setsid_and_exec_eperm",
            group="edge",
            feature_area="setpgid",
            title="Parent setpgid on child that called setsid() then exec() fails with EPERM (session before exec)",
            workload={
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3
                    {"op": "setsid", "pid": 3},
                    {"op": "exec", "pid": 3, "program": "daemon"},
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 2},  # EPERM (different session)
                ],
            },
        ),
        CaseSpec(
            case_id="edge_04_orphan_pgrp_partial_stopped_sends_to_all_members",
            group="edge",
            feature_area="orphan_pgrp",
            title="Newly orphaned pgrp with 1 RUNNING and 1 STOPPED member sends SIGHUP+SIGCONT to ALL members",
            workload={
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3 (parent)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "fork", "pid": 3},  # pid 4 (RUNNING member of pgrp 4)
                    {"op": "setpgid", "caller": 3, "pid": 4, "pgid": 4},
                    {"op": "fork", "pid": 4},  # pid 5 (STOPPED member of pgrp 4)
                    {"op": "sigaction", "pid": 4, "signal": "SIGHUP", "disposition": "CATCH"},
                    {"op": "kill", "caller": 2, "target": 5, "signal": "SIGSTOP"},
                    {"op": "exit", "pid": 3, "code": 0},  # 4 catches SIGHUP & survives; 5 wakes & dies from SIGHUP!
                ],
            },
        ),
        CaseSpec(
            case_id="edge_05_orphan_pgrp_stopped_member_ignores_or_catches_sighup",
            group="edge",
            feature_area="orphan_pgrp",
            title="Newly orphaned stopped members with SIGHUP=SIG_IGN or CATCH still wake via SIGCONT and survive",
            workload={
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3 (parent)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "fork", "pid": 3},  # pid 4 (SIGHUP=SIG_IGN)
                    {"op": "setpgid", "caller": 3, "pid": 4, "pgid": 4},
                    {"op": "sigaction", "pid": 4, "signal": "SIGHUP", "disposition": "SIG_IGN"},
                    {"op": "fork", "pid": 4},  # pid 5 (SIGHUP=CATCH)
                    {"op": "sigaction", "pid": 5, "signal": "SIGHUP", "disposition": "CATCH"},
                    {"op": "kill", "caller": 2, "target": -4, "signal": "SIGSTOP"},
                    {"op": "exit", "pid": 3, "code": 0},  # both 4 & 5 resume RUNNING; 5 catches SIGHUP
                ],
            },
        ),
        CaseSpec(
            case_id="edge_06_orphan_pgrp_stopped_member_blocks_sighup_then_unblocks",
            group="edge",
            feature_area="orphan_pgrp",
            title="Newly orphaned stopped member blocking SIGHUP wakes RUNNING with pending SIGHUP, dies on unblock",
            workload={
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3 (parent)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "fork", "pid": 3},  # pid 4 (blocks SIGHUP)
                    {"op": "setpgid", "caller": 3, "pid": 4, "pgid": 4},
                    {"op": "sigprocmask", "pid": 4, "how": "BLOCK", "signals": ["SIGHUP"]},
                    {"op": "kill", "caller": 2, "target": 4, "signal": "SIGSTOP"},
                    {"op": "exit", "pid": 3, "code": 0},  # 4 wakes RUNNING, SIGHUP stays pending
                    {"op": "sigprocmask", "pid": 4, "how": "UNBLOCK", "signals": ["SIGHUP"]},  # dies now!
                ],
            },
        ),
        CaseSpec(
            case_id="edge_07_orphan_pgrp_cascading_two_level_chain",
            group="edge",
            feature_area="orphan_pgrp",
            title="Two-level cascading orphan chain: grandparent exit kills stopped parent pgrp, cascading to stopped grandchild pgrp",
            workload={
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (session leader)
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3 (pgrp 3)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "fork", "pid": 3},  # pid 4 (pgrp 4)
                    {"op": "setpgid", "caller": 3, "pid": 4, "pgid": 4},
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGSTOP"},
                    {"op": "kill", "caller": 2, "target": 4, "signal": "SIGSTOP"},
                    {"op": "exit", "pid": 2, "code": 0},
                ],
            },
        ),
        CaseSpec(
            case_id="edge_08_orphan_pgrp_triggered_by_setsid",
            group="edge",
            feature_area="orphan_pgrp",
            title="Parent calling setsid() leaves session S, newly orphaning its stopped child's pgrp",
            workload={
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (session 2)
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3 (stays in pgid 2, NOT pgrp leader!)
                    {"op": "fork", "pid": 3},  # pid 4 (pgrp 4 in session 2)
                    {"op": "setpgid", "caller": 3, "pid": 4, "pgid": 4},
                    {"op": "exit", "pid": 2, "code": 0},  # pid 3 reparented to init, stays sid=2 pgid=2
                    {"op": "kill", "caller": 3, "target": 4, "signal": "SIGSTOP"},
                    {"op": "is_pgrp_orphaned", "pgid": 4},  # False (parent 3 in sid=2 pgid=2 != 4)
                    {"op": "setsid", "pid": 3},  # pid 3 moves to sid=3 -> pgrp 4 newly orphaned & stopped!
                ],
            },
        ),
        CaseSpec(
            case_id="edge_09_already_orphaned_pgrp_no_double_sighup",
            group="edge",
            feature_area="orphan_pgrp",
            title="Already-orphaned pgrp does NOT receive SIGHUP+SIGCONT when a sibling later exits",
            workload={
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (session 2)
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3 (parent)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "fork", "pid": 3},  # pid 4 (pgrp 4)
                    {"op": "setpgid", "caller": 3, "pid": 4, "pgid": 4},
                    {"op": "fork", "pid": 4},  # pid 5 (sibling in pgrp 4)
                    {"op": "exit", "pid": 3, "code": 0},  # orphans pgrp 4 while BOTH 4 & 5 are RUNNING
                    {"op": "is_pgrp_orphaned", "pgid": 4},  # True
                    {"op": "kill", "caller": 2, "target": 5, "signal": "SIGSTOP"},  # 5 stops later
                    {"op": "exit", "pid": 4, "code": 0},  # 4 exits; pgrp 4 was ALREADY orphaned -> NO SIGHUP!
                ],
            },
        ),
        CaseSpec(
            case_id="edge_10_orphaned_pgrp_discards_dfl_tty_stops_allows_sigstop_and_catch",
            group="edge",
            feature_area="orphan_pgrp",
            title="Orphaned pgrp discards SIG_DFL SIGTSTP/SIGTTIN/SIGTTOU, honors CATCH and SIGSTOP",
            workload={
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (session leader -> orphaned pgrp 2)
                    {"op": "setsid", "pid": 2},
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},
                    {"op": "tty_input", "tty": "tty0", "key": "CTRL_Z"},  # SIGTSTP discarded
                    {"op": "kill", "caller": 1, "target": 2, "signal": "SIGTTIN"},  # discarded
                    {"op": "kill", "caller": 1, "target": 2, "signal": "SIGTTOU"},  # discarded
                    {"op": "sigaction", "pid": 2, "signal": "SIGTSTP", "disposition": "CATCH"},
                    {"op": "tty_input", "tty": "tty0", "key": "CTRL_Z"},  # caught!
                    {"op": "kill", "caller": 1, "target": 2, "signal": "SIGSTOP"},  # stops!
                ],
            },
        ),
        CaseSpec(
            case_id="edge_11_pending_sigtstp_unblocked_after_becoming_orphaned",
            group="edge",
            feature_area="orphan_pgrp",
            title="Pending SIGTSTP queued while non-orphaned is discarded if unblocked after becoming orphaned",
            workload={
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3 (parent)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "fork", "pid": 3},  # pid 4 (child in pgrp 4)
                    {"op": "setpgid", "caller": 3, "pid": 4, "pgid": 4},
                    {"op": "sigprocmask", "pid": 4, "how": "BLOCK", "signals": ["SIGTSTP"]},
                    {"op": "kill", "caller": 2, "target": 4, "signal": "SIGTSTP"},  # pending while non-orphaned
                    {"op": "exit", "pid": 3, "code": 0},  # orphans RUNNING pid 4
                    {"op": "sigprocmask", "pid": 4, "how": "UNBLOCK", "signals": ["SIGTSTP"]},  # discarded!
                ],
            },
        ),
        CaseSpec(
            case_id="edge_12_multi_member_pgrp_kept_non_orphaned_by_one_member",
            group="edge",
            feature_area="orphan_pgrp",
            title="Multi-member pgrp stays non-orphaned while ANY member has a live parent in another pgrp of same session",
            workload={
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (session 2)
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3 (parent A, pgrp 3)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "fork", "pid": 2},  # pid 4 (parent B, pgrp 4)
                    {"op": "setpgid", "caller": 2, "pid": 4, "pgid": 4},
                    {"op": "fork", "pid": 3},  # pid 5 (child of A, forms pgrp 5)
                    {"op": "setpgid", "caller": 3, "pid": 5, "pgid": 5},
                    {"op": "fork", "pid": 4},  # pid 6 (child of B, joins pgrp 5!)
                    {"op": "setpgid", "caller": 4, "pid": 6, "pgid": 5},
                    {"op": "kill", "caller": 2, "target": 5, "signal": "SIGSTOP"},
                    {"op": "exit", "pid": 3, "code": 0},  # parent A exits, but pid 6's parent B is STILL alive in pgrp 4!
                    {"op": "is_pgrp_orphaned", "pgid": 5},  # STILL False! pid 5 still STOPPED!
                    {"op": "exit", "pid": 4, "code": 0},  # NOW parent B exits -> pgrp 5 newly orphaned -> SIGHUP+SIGCONT!
                ],
            },
        ),
        CaseSpec(
            case_id="edge_13_stopped_proc_defers_sigterm_until_sigcont_but_sigkill_immediate",
            group="edge",
            feature_area="signals",
            title="STOPPED process defers SIGTERM until SIGCONT, whereas SIGKILL terminates STOPPED process immediately",
            workload={
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3 (pgrp 3)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "fork", "pid": 2},  # pid 4 (pgrp 4)
                    {"op": "setpgid", "caller": 2, "pid": 4, "pgid": 4},
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGSTOP"},
                    {"op": "kill", "caller": 2, "target": 4, "signal": "SIGSTOP"},
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGTERM"},  # deferred!
                    {"op": "kill", "caller": 2, "target": 4, "signal": "SIGKILL"},  # immediate!
                    {"op": "waitpid", "caller": 2, "target": 3, "options": ["WNOHANG"]},  # still STOPPED -> NONE
                    {"op": "waitpid", "caller": 2, "target": 4, "options": ["WNOHANG"]},  # SIGNALED(SIGKILL)
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGCONT"},  # resumes -> dies from SIGTERM!
                    {"op": "waitpid", "caller": 2, "target": 3, "options": []},  # SIGNALED(SIGTERM)
                ],
            },
        ),
        CaseSpec(
            case_id="edge_14_sigaction_sigprocmask_uncatchable_and_ign_clears_pending",
            group="edge",
            feature_area="signals",
            title="SIGKILL/SIGSTOP cannot be caught/ignored/masked; setting SIG_IGN discards pending blocked signal",
            workload={
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "sigaction", "pid": 2, "signal": "SIGKILL", "disposition": "CATCH"},  # EINVAL
                    {"op": "sigaction", "pid": 2, "signal": "SIGSTOP", "disposition": "SIG_IGN"},  # EINVAL
                    {"op": "sigprocmask", "pid": 2, "how": "SETMASK", "signals": ["SIGKILL", "SIGSTOP", "SIGINT", "SIGTERM"]},
                    {"op": "kill", "caller": 1, "target": 2, "signal": "SIGINT"},  # pending
                    {"op": "kill", "caller": 1, "target": 2, "signal": "SIGTERM"},  # pending
                    {"op": "sigaction", "pid": 2, "signal": "SIGINT", "disposition": "SIG_IGN"},  # discards pending SIGINT
                    {"op": "sigaction", "pid": 2, "signal": "SIGTERM", "disposition": "CATCH"},
                    {"op": "sigprocmask", "pid": 2, "how": "UNBLOCK", "signals": ["SIGINT", "SIGTERM"]},  # catches SIGTERM only
                ],
            },
        ),
        CaseSpec(
            case_id="edge_15_session_leader_exit_with_stopped_fg_and_stopped_bg_and_running_bg",
            group="edge",
            feature_area="ctty",
            title="Session leader exit: stopped fg gets CTTY SIGHUP+SIGCONT, stopped bg gets orphan SIGHUP+SIGCONT, running bg survives",
            workload={
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (session leader)
                    {"op": "setsid", "pid": 2},
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},
                    {"op": "fork", "pid": 2},  # pid 3 (fg stopped)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "fork", "pid": 2},  # pid 4 (bg stopped)
                    {"op": "setpgid", "caller": 2, "pid": 4, "pgid": 4},
                    {"op": "fork", "pid": 2},  # pid 5 (bg running)
                    {"op": "setpgid", "caller": 2, "pid": 5, "pgid": 5},
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 3},
                    {"op": "tty_input", "tty": "tty0", "key": "CTRL_Z"},  # stops fg pid 3
                    {"op": "kill", "caller": 2, "target": 4, "signal": "SIGSTOP"},  # stops bg pid 4
                    {"op": "exit", "pid": 2, "code": 0},
                ],
            },
        ),
        CaseSpec(
            case_id="edge_16_tcsetpgrp_orphaned_bg_eio_and_shell_reclaim_idiom",
            group="edge",
            feature_area="tcsetpgrp",
            title="Orphaned bg shell gets EIO on tcsetpgrp unless SIGTTOU ignored/blocked; dead target pgid fails EPERM",
            workload={
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (shell)
                    {"op": "setsid", "pid": 2},
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},
                    {"op": "fork", "pid": 2},  # pid 3 (fg job)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 3},
                    {"op": "exit", "pid": 3, "code": 0},  # fg job exits; fg_pgid remains 3 until reclaimed
                    {"op": "tty_input", "tty": "tty0", "key": "CTRL_C"},  # targets=[]
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 2},  # orphaned bg shell -> EIO
                    {"op": "sigaction", "pid": 2, "signal": "SIGTTOU", "disposition": "SIG_IGN"},
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 3},  # EPERM (pgid 3 has no live procs)
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 2},  # succeeds -> reclaims tty0
                ],
            },
        ),
        CaseSpec(
            case_id="edge_17_bg_tty_set_tostop_triggers_sigttou",
            group="edge",
            feature_area="bg_io",
            title="Background tty_set_tostop on CTTY enforces POSIX tcsetattr SIGTTOU/EIO gate",
            workload={
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (shell)
                    {"op": "setsid", "pid": 2},
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},
                    {"op": "fork", "pid": 2},  # pid 3 (bg job)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "tty_set_tostop", "pid": 3, "tty": "tty0", "enabled": True},  # bg -> SIGTTOU stop
                    {"op": "tty_set_tostop", "pid": 1, "tty": "tty0", "enabled": True},  # PID 1 not attached -> OK
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 3},
                    {"op": "tty_set_tostop", "pid": 2, "tty": "tty0", "enabled": False},  # orphaned bg shell -> EIO
                    {"op": "sigaction", "pid": 2, "signal": "SIGTTOU", "disposition": "SIG_IGN"},
                    {"op": "tty_set_tostop", "pid": 2, "tty": "tty0", "enabled": False},  # allowed!
                ],
            },
        ),
        CaseSpec(
            case_id="edge_18_waitpid_stop_overwritten_by_continue_and_exit",
            group="edge",
            feature_area="waitpid",
            title="Unreaped STOPPED event is superseded by SIGCONT (CONTINUED) and then EXITED",
            workload={
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGTSTP"},  # wait_event=STOPPED
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGCONT"},  # supersedes -> CONTINUED
                    {"op": "waitpid", "caller": 2, "target": 3, "options": ["WNOHANG", "WUNTRACED"]},  # NONE!
                    {"op": "waitpid", "caller": 2, "target": 3, "options": ["WNOHANG", "WCONTINUED"]},  # CONTINUED!
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGSTOP"},
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGCONT"},
                    {"op": "exit", "pid": 3, "code": 42},  # supersedes CONTINUED -> EXITED(42)
                    {"op": "waitpid", "caller": 2, "target": 3, "options": ["WCONTINUED"]},  # reaps EXITED(42)
                ],
            },
        ),
        CaseSpec(
            case_id="edge_19_stopped_process_cannot_execute_syscalls_and_kill_zombie_ok",
            group="edge",
            feature_area="signals",
            title="STOPPED process cannot execute syscalls (EPROCESS_STOPPED); kill on ZOMBIE succeeds with targets=[], reaped fails ESRCH",
            workload={
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "kill", "caller": 1, "target": 2, "signal": "SIGSTOP"},
                    {"op": "fork", "pid": 2},  # EPROCESS_STOPPED
                    {"op": "tty_write", "pid": 2, "tty": "tty0", "data": "x"},  # EPROCESS_STOPPED
                    {"op": "exit", "pid": 2, "code": 0},  # EPROCESS_STOPPED
                    {"op": "kill", "caller": 1, "target": 2, "signal": "SIGCONT"},
                    {"op": "exit", "pid": 2, "code": 3},
                    {"op": "kill", "caller": 1, "target": 2, "signal": "SIGTERM"},  # zombie -> ok=True, targets=[]
                    {"op": "waitpid", "caller": 1, "target": 2, "options": []},
                    {"op": "kill", "caller": 1, "target": 2, "signal": "SIGTERM"},  # reaped -> ESRCH
                    {"op": "kill", "caller": 1, "target": -1, "signal": "SIGTERM"},  # EPERM
                ],
            },
        ),
        CaseSpec(
            case_id="edge_20_full_interactive_shell_job_control_lifecycle",
            group="edge",
            feature_area="end_to_end",
            title="End-to-end two-TTY interactive shell lifecycle: fg pipeline, CTRL_Z, bg SIGTTIN/SIGTTOU, fg resume, exit cleanup",
            workload={
                "ttys": ["tty0", "tty1"],
                "ops": [
                    # Boot shell S1 on tty0
                    {"op": "fork", "pid": 1},  # pid 2 (sh0)
                    {"op": "setsid", "pid": 2},
                    {"op": "exec", "pid": 2, "program": "sh"},
                    {"op": "sigaction", "pid": 2, "signal": "SIGTTOU", "disposition": "SIG_IGN"},
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},
                    {"op": "tty_set_tostop", "pid": 2, "tty": "tty0", "enabled": True},
                    # Launch foreground pipeline job J1 (pids 3 & 4 in pgid 3)
                    {"op": "fork", "pid": 2},  # pid 3
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "sigaction", "pid": 3, "signal": "SIGTTOU", "disposition": "SIG_DFL"},
                    {"op": "exec", "pid": 3, "program": "cat"},
                    {"op": "fork", "pid": 2},  # pid 4
                    {"op": "setpgid", "caller": 2, "pid": 4, "pgid": 3},
                    {"op": "sigaction", "pid": 4, "signal": "SIGTTOU", "disposition": "SIG_DFL"},
                    {"op": "exec", "pid": 4, "program": "wc"},
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 3},
                    # User presses CTRL_Z -> stops both 3 & 4
                    {"op": "tty_input", "tty": "tty0", "key": "CTRL_Z"},
                    {"op": "waitpid", "caller": 2, "target": -3, "options": ["WNOHANG", "WUNTRACED"]},
                    {"op": "waitpid", "caller": 2, "target": -3, "options": ["WNOHANG", "WUNTRACED"]},
                    # Shell reclaims foreground on tty0
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 2},
                    # Launch background job J2 (pid 5 in pgid 5) which attempts tty_write under TOSTOP -> SIGTTOU
                    {"op": "fork", "pid": 2},  # pid 5
                    {"op": "setpgid", "caller": 2, "pid": 5, "pgid": 5},
                    {"op": "sigaction", "pid": 5, "signal": "SIGTTOU", "disposition": "SIG_DFL"},
                    {"op": "exec", "pid": 5, "program": "bg_logger"},
                    {"op": "tty_write", "pid": 5, "tty": "tty0", "data": "bg_msg"},  # SIGTTOU stops 5
                    {"op": "waitpid", "caller": 2, "target": 5, "options": ["WUNTRACED"]},
                    # Bring J1 back to foreground (fg %1), feed input, read, write, finish
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 3},
                    {"op": "kill", "caller": 2, "target": -3, "signal": "SIGCONT"},
                    {"op": "waitpid", "caller": 2, "target": -3, "options": ["WCONTINUED"]},
                    {"op": "tty_feed", "tty": "tty0", "data": "payload\n"},
                    {"op": "tty_read", "pid": 3, "tty": "tty0"},
                    {"op": "tty_write", "pid": 4, "tty": "tty0", "data": "lines=1\n"},
                    {"op": "exit", "pid": 3, "code": 0},
                    {"op": "exit", "pid": 4, "code": 0},
                    {"op": "waitpid", "caller": 2, "target": -3, "options": []},
                    {"op": "waitpid", "caller": 2, "target": -3, "options": []},
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 2},
                    # Shell exits while J2 (pid 5) is still STOPPED in background -> newly orphaned SIGHUP+SIGCONT!
                    {"op": "exit", "pid": 2, "code": 0},
                    # Independent shell S2 acquires now-free tty0 and tty1
                    {"op": "fork", "pid": 1},  # pid 6
                    {"op": "setsid", "pid": 6},
                    {"op": "tiocsctty", "pid": 6, "tty": "tty0"},
                ],
            },
        ),
        # =====================================================================
        # LEGACY (6 cases: 2x2.0 + 4x1.5 = 10.0 pts)
        # =====================================================================
        CaseSpec(
            case_id="legacy_01_basic_fork_exec_exit_wait",
            group="legacy",
            feature_area="baseline",
            title="Baseline fork -> exec -> exit -> waitpid reaping",
            workload={
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},
                    {"op": "exec", "pid": 2, "program": "echo"},
                    {"op": "exit", "pid": 2, "code": 5},
                    {"op": "waitpid", "caller": 1, "target": -1, "options": []},
                ],
            },
        ),
        CaseSpec(
            case_id="legacy_02_waitpid_wnohang_eagain_echild",
            group="legacy",
            feature_area="baseline",
            title="Baseline waitpid WNOHANG/EAGAIN/ECHILD and specific-PID reap",
            workload={
                "ops": [
                    {"op": "waitpid", "caller": 1, "target": -1, "options": []},
                    {"op": "fork", "pid": 1},
                    {"op": "fork", "pid": 1},
                    {"op": "waitpid", "caller": 1, "target": -1, "options": ["WNOHANG"]},
                    {"op": "waitpid", "caller": 1, "target": 2, "options": []},
                    {"op": "exit", "pid": 3, "code": 9},
                    {"op": "waitpid", "caller": 1, "target": 3, "options": ["WNOHANG"]},
                    {"op": "exit", "pid": 2, "code": 0},
                    {"op": "waitpid", "caller": 1, "target": -1, "options": []},
                ],
            },
        ),
        CaseSpec(
            case_id="legacy_03_reparent_to_init_and_init_immortal",
            group="legacy",
            feature_area="baseline",
            title="Baseline child reparenting to PID 1 on parent exit and EPERM on init exit",
            workload={
                "ops": [
                    {"op": "exit", "pid": 1, "code": 0},
                    {"op": "fork", "pid": 1},
                    {"op": "fork", "pid": 2},
                    {"op": "exit", "pid": 2, "code": 0},
                    {"op": "exit", "pid": 3, "code": 4},
                    {"op": "waitpid", "caller": 1, "target": 3, "options": []},
                    {"op": "waitpid", "caller": 1, "target": 2, "options": []},
                ],
            },
        ),
        CaseSpec(
            case_id="legacy_04_basic_tty_feed_read_write_multi_tty",
            group="legacy",
            feature_area="baseline",
            title="Baseline multi-TTY FIFO feed/read/write without CTTY contention",
            workload={
                "ttys": ["tty0", "tty1"],
                "ops": [
                    {"op": "fork", "pid": 1},
                    {"op": "tty_read", "pid": 2, "tty": "tty0"},
                    {"op": "tty_feed", "tty": "tty0", "data": "a"},
                    {"op": "tty_feed", "tty": "tty0", "data": "b"},
                    {"op": "tty_read", "pid": 2, "tty": "tty0"},
                    {"op": "tty_write", "pid": 2, "tty": "tty1", "data": "out"},
                    {"op": "tty_feed", "tty": "tty9", "data": "bad"},
                ],
            },
        ),
        CaseSpec(
            case_id="legacy_05_exec_signal_disposition_inheritance",
            group="legacy",
            feature_area="baseline",
            title="Baseline fork inherits dispositions and exec resets CATCH to SIG_DFL while keeping SIG_IGN",
            workload={
                "ops": [
                    {"op": "fork", "pid": 1},
                    {"op": "sigaction", "pid": 2, "signal": "SIGINT", "disposition": "CATCH"},
                    {"op": "sigaction", "pid": 2, "signal": "SIGHUP", "disposition": "SIG_IGN"},
                    {"op": "fork", "pid": 2},  # pid 3 inherits both
                    {"op": "exec", "pid": 3, "program": "sub"},
                ],
            },
        ),
        CaseSpec(
            case_id="legacy_06_basic_kill_sigkill_and_reap",
            group="legacy",
            feature_area="baseline",
            title="Baseline kill(SIGKILL) terminates running child and waitpid reaps SIGNALED",
            workload={
                "ops": [
                    {"op": "fork", "pid": 1},
                    {"op": "kill", "caller": 1, "target": 2, "signal": "SIGKILL"},
                    {"op": "waitpid", "caller": 1, "target": 2, "options": []},
                    {"op": "kill", "caller": 1, "target": 999, "signal": "SIGTERM"},
                ],
            },
        ),
    ]
