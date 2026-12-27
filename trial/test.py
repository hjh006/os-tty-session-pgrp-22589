from __future__ import annotations

"""Comprehensive unit test suite for starter/engine.py."""

import ast
import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest

import engine


HERE = Path(__file__).resolve().parent


def _events_of(out: dict, kind: str) -> list:
    return [e for e in out["events"] if e["event"] == kind]


class TestPosixTeachingKernel(unittest.TestCase):
    def test_01_static_no_host_os_or_pty_imports(self) -> None:
        source = (HERE / "engine.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        forbidden = {"os", "pty", "termios", "fcntl", "subprocess", "multiprocessing", "signal"}
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & forbidden, set())

    def test_02_boot_init_immortality_and_caller_validation(self) -> None:
        out = engine.run(
            {
                "ops": [
                    {"op": "exit", "pid": 1, "code": 42},
                    {"op": "kill", "caller": 1, "target": 1, "signal": "SIGKILL"},
                    {"op": "kill", "caller": 1, "target": 1, "signal": "SIGSTOP"},
                    {"op": "kill", "caller": 1, "target": 1, "signal": "SIGTERM"},
                    {"op": "sigaction", "pid": 1, "signal": "SIGTERM", "disposition": "CATCH"},
                    {"op": "kill", "caller": 1, "target": 1, "signal": "SIGTERM"},
                    {"op": "fork", "pid": True},
                    {"op": "fork", "pid": 999},
                    {"op": "fork", "pid": 1},
                    {"op": "exit", "pid": 2, "code": 0},
                    {"op": "fork", "pid": 2},
                    {"op": "fork", "pid": 1},  # PID 3, never reuses PID 2
                    {"op": "kill", "caller": 1, "target": 3, "signal": "SIGSTOP"},
                    {"op": "fork", "pid": 3},
                    {"op": "setsid", "pid": 3},
                    {"op": "unknown_op"},
                ]
            }
        )
        r = out["results"]
        self.assertEqual(r[0]["errno"], "EPERM")
        self.assertTrue(r[1]["ok"])
        self.assertTrue(r[2]["ok"])
        self.assertTrue(r[3]["ok"])
        self.assertEqual(out["procs"]["1"]["state"], "RUNNING")
        self.assertEqual(_events_of(out, "signal_caught"), [{"event": "signal_caught", "pid": 1, "signal": "SIGTERM"}])
        self.assertEqual(r[6]["errno"], "ESRCH")
        self.assertEqual(r[7]["errno"], "ESRCH")
        self.assertEqual(r[8]["child_pid"], 2)
        self.assertEqual(r[10]["errno"], "ESRCH")
        self.assertEqual(r[11]["child_pid"], 3)
        self.assertEqual(r[13]["errno"], "EPROCESS_STOPPED")
        self.assertEqual(r[14]["errno"], "EPROCESS_STOPPED")
        self.assertEqual(r[15], {"op": "unknown_op", "ok": False, "errno": "ENOSYS"})

    def test_03_setsid_leader_collision_ctty_detach_and_orphan_sweep(self) -> None:
        out = engine.run(
            {
                "ttys": ["tty0"],
                "ops": [
                    {"op": "setsid", "pid": 1},  # leader -> EPERM
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "setsid", "pid": 2},  # sid=2, pgid=2
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},
                    {"op": "fork", "pid": 2},  # pid 3 inherits ctty=tty0, sid=2, pgid=2
                    {"op": "setsid", "pid": 3},  # pgid==2 != 3 -> ok! sid=3, pgid=3, ctty=None
                    {"op": "fork", "pid": 1},  # pid 4 (sid=1, pgid=1)
                    {"op": "setpgid", "caller": 4, "pid": 0, "pgid": 0},  # p4 pgid=4
                    {"op": "fork", "pid": 4},  # pid 5 (sid=1, pgid=4)
                    {"op": "setpgid", "caller": 4, "pid": 4, "pgid": 1},  # p4 leaves pgid 4 (p5 still holds pgid 4!)
                    {"op": "setsid", "pid": 4},  # non-leader, but p5 holds pgid==4 -> EPERM
                    {"op": "exit", "pid": 5, "code": 0},
                    {"op": "setsid", "pid": 4},  # p5 is zombie -> now succeeds!
                ],
            }
        )
        r = out["results"]
        self.assertEqual(r[0]["errno"], "EPERM")
        self.assertTrue(r[2]["ok"])
        self.assertEqual((r[2]["sid"], r[2]["pgid"]), (2, 2))
        self.assertTrue(r[5]["ok"])
        self.assertIsNone(out["procs"]["3"]["ctty"])
        self.assertEqual(out["ttys"]["tty0"]["session_id"], 2)  # unchanged by pid 3's setsid
        self.assertEqual(out["procs"]["2"]["ctty"], "tty0")
        self.assertEqual(r[10]["errno"], "EPERM")
        self.assertTrue(r[12]["ok"])
        self.assertEqual((r[12]["sid"], r[12]["pgid"]), (4, 4))

    def test_04_setsid_newly_orphans_stopped_child_pgrp(self) -> None:
        out = engine.run(
            {
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (sid=1, pgid=1)
                    {"op": "fork", "pid": 2},  # pid 3 (sid=1, pgid=1)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 0},  # pid 3 in pgid=3
                    {"op": "kill", "caller": 1, "target": 3, "signal": "SIGSTOP"},
                    {"op": "is_pgrp_orphaned", "pgid": 3},
                    {"op": "setsid", "pid": 2},  # p2 moves to sid=2, newly orphaning stopped pgid 3
                ]
            }
        )
        self.assertFalse(out["results"][4]["orphaned"])
        self.assertTrue(out["results"][5]["ok"])
        self.assertIn({"event": "pgrp_orphaned_stopped", "pgid": 3}, out["events"])
        self.assertEqual(out["procs"]["3"]["state"], "ZOMBIE")
        self.assertEqual(out["procs"]["3"]["term_signal"], "SIGHUP")

    def test_05_setpgid_validation_precedence_and_rules(self) -> None:
        out = engine.run(
            {
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "setsid", "pid": 2},  # sid=2, pgid=2
                    {"op": "fork", "pid": 2},  # pid 3
                    {"op": "fork", "pid": 2},  # pid 4
                    {"op": "fork", "pid": 3},  # pid 5 (grandchild of 2)
                    # EINVAL before ESRCH
                    {"op": "setpgid", "caller": 2, "pid": 999, "pgid": -1},
                    {"op": "setpgid", "caller": 2, "pid": True, "pgid": 0},
                    # ESRCH for nonexistent and non-child
                    {"op": "setpgid", "caller": 2, "pid": 999, "pgid": 0},
                    {"op": "setpgid", "caller": 2, "pid": 5, "pgid": 0},
                    # Child execs, then moves into own session -> EPERM before EACCES
                    {"op": "exec", "pid": 4, "program": "child"},
                    {"op": "setpgid", "caller": 2, "pid": 4, "pgid": 0},  # EACCES
                    {"op": "setpgid", "caller": 4, "pid": 0, "pgid": 0},  # self after exec -> ok
                    {"op": "exec", "pid": 3, "program": "child2"},
                    {"op": "setsid", "pid": 3},  # different session
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 0},  # EPERM (not EACCES)
                    # Session leader cannot change pgid
                    {"op": "setpgid", "caller": 2, "pid": 0, "pgid": 0},  # EPERM
                    # Nonexistent target pgid or cross-session pgid -> EPERM
                    {"op": "setpgid", "caller": 4, "pid": 0, "pgid": 999},  # EPERM
                    {"op": "setpgid", "caller": 4, "pid": 0, "pgid": 3},  # cross-session -> EPERM
                    # Join existing pgid in same session -> ok (and stopped child ok)
                    {"op": "kill", "caller": 2, "target": 5, "signal": "SIGSTOP"},
                    {"op": "setpgid", "caller": 3, "pid": 5, "pgid": 0},  # cross-session target -> EPERM? No, 5 is sid=2, 3 is sid=3!
                    # EPROCESS_STOPPED before EINVAL
                    {"op": "setpgid", "caller": 5, "pid": -1, "pgid": -1},
                ]
            }
        )
        r = out["results"]
        self.assertEqual(r[5]["errno"], "EINVAL")
        self.assertEqual(r[6]["errno"], "EINVAL")
        self.assertEqual(r[7]["errno"], "ESRCH")
        self.assertEqual(r[8]["errno"], "ESRCH")
        self.assertEqual(r[10]["errno"], "EACCES")
        self.assertTrue(r[11]["ok"])
        self.assertEqual(r[11]["pgid"], 4)
        self.assertEqual(r[14]["errno"], "EPERM")
        self.assertEqual(r[15]["errno"], "EPERM")
        self.assertEqual(r[16]["errno"], "EPERM")
        self.assertEqual(r[17]["errno"], "EPERM")
        self.assertEqual(r[19]["errno"], "EPERM")
        self.assertEqual(r[20]["errno"], "EPROCESS_STOPPED")

    def test_06_setpgid_parent_joining_child_pgrp_triggers_orphan_sweep(self) -> None:
        out = engine.run(
            {
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "setsid", "pid": 2},  # sid=2, pgid=2
                    {"op": "fork", "pid": 2},  # pid 3
                    {"op": "setpgid", "caller": 3, "pid": 0, "pgid": 0},  # pgid=3
                    {"op": "fork", "pid": 3},  # pid 4 (sid=2, pgid=3)
                    {"op": "setpgid", "caller": 4, "pid": 0, "pgid": 0},  # pgid=4
                    {"op": "exit", "pid": 2, "code": 0},  # p3 reparented to init (sid=1)
                    {"op": "kill", "caller": 1, "target": 4, "signal": "SIGSTOP"},
                    {"op": "is_pgrp_orphaned", "pgid": 4},  # False: parent p3 in sid=2, pgid=3!=4
                    {"op": "setpgid", "caller": 3, "pid": 0, "pgid": 4},  # p3 joins pgid 4 -> orphaned+stopped!
                ]
            }
        )
        self.assertFalse(out["results"][8]["orphaned"])
        self.assertTrue(out["results"][9]["ok"])
        self.assertIn({"event": "pgrp_orphaned_stopped", "pgid": 4}, out["events"])
        self.assertEqual(out["procs"]["3"]["state"], "ZOMBIE")
        self.assertEqual(out["procs"]["3"]["term_signal"], "SIGHUP")
        self.assertEqual(out["procs"]["4"]["state"], "ZOMBIE")
        self.assertEqual(out["procs"]["4"]["term_signal"], "SIGHUP")

    def test_07_tiocsctty_tcgetpgrp_tcsetpgrp_and_steal_denied(self) -> None:
        out = engine.run(
            {
                "ttys": ["tty0", "tty1"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},  # non-leader -> EPERM
                    {"op": "setsid", "pid": 2},
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0", "steal": "no"},  # EINVAL
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},  # acquire
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},  # idempotent
                    {"op": "tiocsctty", "pid": 2, "tty": "tty1"},  # already has tty0 -> EPERM
                    {"op": "fork", "pid": 2},  # pid 3 inherits ctty=tty0
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 0},  # p3 pgid=3
                    {"op": "tcgetpgrp", "pid": 3, "tty": "tty0"},
                    {"op": "tcgetpgrp", "pid": 3, "tty": "tty1"},  # ENOTTY
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 0},  # EINVAL
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 99},  # EPERM
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 3},  # ok
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},  # idempotent returns fg_pgid=3
                    # Second session cannot steal tty0 even with steal=True
                    {"op": "fork", "pid": 1},  # pid 4
                    {"op": "setsid", "pid": 4},
                    {"op": "tiocsctty", "pid": 4, "tty": "tty0", "steal": True},  # EPERM
                    {"op": "tcgetpgrp", "pid": 4, "tty": "tty0"},  # ENOTTY
                    # Foreground pid 3 tries cross-session pgid 4 -> EPERM
                    {"op": "tcsetpgrp", "pid": 3, "tty": "tty0", "pgid": 4},
                    # Orphaned background pid 2 hits SIGTTOU gate (EIO) BEFORE target pgid EPERM
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 99},
                    # Non-orphaned background pid 5 hits SIGTTOU gate (EINTR) BEFORE target pgid EPERM
                    {"op": "fork", "pid": 2},  # pid 5
                    {"op": "setpgid", "caller": 2, "pid": 5, "pgid": 0},
                    {"op": "tcsetpgrp", "pid": 5, "tty": "tty0", "pgid": 99},
                ],
            }
        )
        r = out["results"]
        self.assertEqual(r[1]["errno"], "EPERM")
        self.assertEqual(r[3]["errno"], "EINVAL")
        self.assertTrue(r[4]["ok"])
        self.assertTrue(r[5]["ok"])
        self.assertEqual(len(_events_of(out, "ctty_acquired")), 1)
        self.assertEqual(r[6]["errno"], "EPERM")
        self.assertEqual(r[9]["fg_pgid"], 2)
        self.assertEqual(r[10]["errno"], "ENOTTY")
        self.assertEqual(r[11]["errno"], "EINVAL")
        self.assertEqual(r[12]["errno"], "EPERM")
        self.assertEqual(r[13]["fg_pgid"], 3)
        self.assertEqual(r[14]["fg_pgid"], 3)
        self.assertEqual(r[17]["errno"], "EPERM")
        self.assertEqual(r[18]["errno"], "ENOTTY")
        self.assertEqual(r[19]["errno"], "EPERM")
        self.assertEqual(r[20]["errno"], "EIO")
        self.assertEqual(r[23], {"op": "tcsetpgrp", "ok": False, "errno": "EINTR", "signal": "SIGTTOU"})
        self.assertEqual(out["procs"]["5"]["state"], "STOPPED")
        self.assertEqual(out["procs"]["5"]["stop_signal"], "SIGTTOU")
        self.assertEqual(out["ttys"]["tty0"]["fg_pgid"], 3)

    def test_08_background_tty_read_write_tostop_and_asymmetry(self) -> None:
        out = engine.run(
            {
                "ttys": ["tty0", "tty1"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 shell leader
                    {"op": "setsid", "pid": 2},
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},
                    {"op": "fork", "pid": 2},  # pid 3 fg job
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 0},
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 3},
                    {"op": "fork", "pid": 2},  # pid 4 bg job leader
                    {"op": "setpgid", "caller": 2, "pid": 4, "pgid": 0},
                    {"op": "fork", "pid": 4},  # pid 5 bg job sibling
                    {"op": "tty_feed", "tty": "tty0", "data": "secret\n"},
                    # Background tty_write allowed when tostop=False
                    {"op": "tty_write", "pid": 4, "tty": "tty0", "data": "ok-no-tostop"},
                    # Background tty_set_tostop on CTTY fails with SIGTTOU
                    {"op": "tty_set_tostop", "pid": 4, "tty": "tty0", "enabled": True},
                    # Resume p4 & p5; verify tostop is still False (bg write still succeeds!)
                    {"op": "kill", "caller": 2, "target": -4, "signal": "SIGCONT"},
                    {"op": "tty_write", "pid": 4, "tty": "tty0", "data": "still-no-tostop"},
                    # Non-CTTY tty_set_tostop allowed
                    {"op": "tty_set_tostop", "pid": 4, "tty": "tty1", "enabled": True},
                    # Foreground enables tostop on tty0
                    {"op": "tty_set_tostop", "pid": 3, "tty": "tty0", "enabled": True},
                    # Background tty_write with tostop=True and SIG_DFL -> EINTR + stops whole pgrp
                    {"op": "tty_write", "pid": 4, "tty": "tty0", "data": "blocked-write"},
                    {"op": "kill", "caller": 2, "target": -4, "signal": "SIGCONT"},
                    # Ignore SIGTTOU -> write allowed, tcsetpgrp allowed
                    {"op": "sigaction", "pid": 4, "signal": "SIGTTOU", "disposition": "SIG_IGN"},
                    {"op": "tty_write", "pid": 4, "tty": "tty0", "data": "allowed-ign"},
                    # Block SIGTTOU on p5 -> write allowed
                    {"op": "sigprocmask", "pid": 5, "how": "BLOCK", "signals": ["SIGTTOU"]},
                    {"op": "tty_write", "pid": 5, "tty": "tty0", "data": "allowed-blk"},
                    # Catch SIGTTOU on p5 (after unblocking) -> EINTR + signal_caught, no write
                    {"op": "sigaction", "pid": 5, "signal": "SIGTTOU", "disposition": "CATCH"},
                    {"op": "sigprocmask", "pid": 5, "how": "UNBLOCK", "signals": ["SIGTTOU"]},
                    {"op": "tty_write", "pid": 5, "tty": "tty0", "data": "caught-write"},
                    # Background tty_read with SIG_DFL -> EINTR + stops whole pgrp, input preserved
                    {"op": "tty_read", "pid": 4, "tty": "tty0"},
                    {"op": "kill", "caller": 2, "target": -4, "signal": "SIGCONT"},
                    # Ignore SIGTTIN -> EIO (read-vs-write asymmetry!)
                    {"op": "sigaction", "pid": 4, "signal": "SIGTTIN", "disposition": "SIG_IGN"},
                    {"op": "tty_read", "pid": 4, "tty": "tty0"},
                    # Block SIGTTIN -> EIO
                    {"op": "sigprocmask", "pid": 5, "how": "BLOCK", "signals": ["SIGTTIN"]},
                    {"op": "tty_read", "pid": 5, "tty": "tty0"},
                    # Catch SIGTTIN (unblocked) -> EINTR + signal_caught, input preserved
                    {"op": "sigaction", "pid": 4, "signal": "SIGTTIN", "disposition": "CATCH"},
                    {"op": "tty_read", "pid": 4, "tty": "tty0"},
                    # Foreground reads queued data intact
                    {"op": "tty_read", "pid": 3, "tty": "tty0"},
                ],
            }
        )
        r = out["results"]
        self.assertTrue(r[10]["ok"])
        self.assertEqual(r[11], {"op": "tty_set_tostop", "ok": False, "errno": "EINTR", "signal": "SIGTTOU"})
        self.assertTrue(r[13]["ok"])  # proves tty0.tostop remained False after r[11]
        self.assertTrue(r[14]["ok"])
        self.assertTrue(out["ttys"]["tty1"]["tostop"])
        self.assertTrue(r[15]["ok"])
        self.assertEqual(r[16], {"op": "tty_write", "ok": False, "errno": "EINTR", "signal": "SIGTTOU"})
        self.assertEqual(out["procs"]["5"]["state"], "RUNNING")
        self.assertTrue(r[19]["ok"])
        self.assertTrue(r[21]["ok"])
        self.assertEqual(r[24], {"op": "tty_write", "ok": False, "errno": "EINTR", "signal": "SIGTTOU"})
        self.assertEqual(r[25], {"op": "tty_read", "ok": False, "errno": "EINTR", "signal": "SIGTTIN"})
        self.assertEqual(r[28]["errno"], "EIO")
        self.assertEqual(r[30]["errno"], "EIO")
        self.assertEqual(r[32], {"op": "tty_read", "ok": False, "errno": "EINTR", "signal": "SIGTTIN"})
        self.assertEqual(r[33]["data"], "secret\n")
        self.assertEqual(
            out["ttys"]["tty0"]["output_log"],
            ["ok-no-tostop", "still-no-tostop", "allowed-ign", "allowed-blk"],
        )
        self.assertIn({"event": "signal_caught", "pid": 5, "signal": "SIGTTOU"}, out["events"])
        self.assertIn({"event": "signal_caught", "pid": 4, "signal": "SIGTTIN"}, out["events"])

    def test_09_orphaned_bg_io_returns_eio_and_tty_stop_signals_discarded(self) -> None:
        out = engine.run(
            {
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 leader
                    {"op": "setsid", "pid": 2},
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},
                    {"op": "tty_set_tostop", "pid": 2, "tty": "tty0", "enabled": True},
                    {"op": "fork", "pid": 2},  # pid 3 fg
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 0},
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 3},
                    # pid 2 (session leader, pgid=2) is orphaned AND background!
                    {"op": "tty_read", "pid": 2, "tty": "tty0"},
                    {"op": "tty_write", "pid": 2, "tty": "tty0", "data": "x"},
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 2},
                    {"op": "tty_set_tostop", "pid": 2, "tty": "tty0", "enabled": False},
                    # CTRL_Z to orphaned pgrp? First test SIGTSTP discarded on orphaned pgrp 2
                    {"op": "kill", "caller": 1, "target": 2, "signal": "SIGTSTP"},
                    # SIGSTOP is NOT discarded even in orphaned pgrp 2
                    {"op": "kill", "caller": 1, "target": 2, "signal": "SIGSTOP"},
                ],
            }
        )
        r = out["results"]
        self.assertEqual(r[7]["errno"], "EIO")
        self.assertEqual(r[8]["errno"], "EIO")
        self.assertEqual(r[9]["errno"], "EIO")
        self.assertEqual(r[10]["errno"], "EIO")
        self.assertIn({"event": "signal_discarded_orphaned", "pid": 2, "signal": "SIGTSTP"}, out["events"])
        self.assertEqual(out["procs"]["2"]["state"], "STOPPED")
        self.assertEqual(out["procs"]["2"]["stop_signal"], "SIGSTOP")

    def test_10_session_leader_exit_hangup_fg_and_orphan_bg_sweep(self) -> None:
        out = engine.run(
            {
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 leader
                    {"op": "setsid", "pid": 2},
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},
                    {"op": "tty_set_tostop", "pid": 2, "tty": "tty0", "enabled": True},
                    {"op": "tty_feed", "tty": "tty0", "data": "keepme"},
                    # Foreground group 3: pid 3 (RUNNING, catches SIGHUP & SIGCONT), pid 4 (STOPPED, default SIGHUP)
                    {"op": "fork", "pid": 2},  # pid 3
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 0},
                    {"op": "fork", "pid": 3},  # pid 4 (in pgid 3)
                    {"op": "sigaction", "pid": 3, "signal": "SIGHUP", "disposition": "CATCH"},
                    {"op": "sigaction", "pid": 3, "signal": "SIGCONT", "disposition": "CATCH"},
                    {"op": "kill", "caller": 2, "target": 4, "signal": "SIGSTOP"},
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 3},
                    # Background group 5: pid 5 (STOPPED, default SIGHUP)
                    {"op": "fork", "pid": 2},  # pid 5
                    {"op": "setpgid", "caller": 2, "pid": 5, "pgid": 0},
                    {"op": "kill", "caller": 2, "target": 5, "signal": "SIGSTOP"},
                    # Background group 6: pid 6 (RUNNING, not stopped -> no orphan SIGHUP)
                    {"op": "fork", "pid": 2},  # pid 6
                    {"op": "setpgid", "caller": 2, "pid": 6, "pgid": 0},
                    # Session leader exits!
                    {"op": "exit", "pid": 2, "code": 0},
                    # Another session can acquire detached tty0
                    {"op": "fork", "pid": 1},  # pid 7
                    {"op": "setsid", "pid": 7},
                    {"op": "tiocsctty", "pid": 7, "tty": "tty0"},
                    {"op": "tcgetpgrp", "pid": 3, "tty": "tty0"},  # ENOTTY
                ],
            }
        )
        # tty0 detached, preserving tostop and input_queue
        self.assertIn({"event": "ctty_detached", "tty": "tty0", "sid": 2, "fg_pgid": 3}, out["events"])
        self.assertTrue(out["ttys"]["tty0"]["tostop"])
        self.assertEqual(out["ttys"]["tty0"]["input_queue"], ["keepme"])
        # Foreground RUNNING pid 3 caught SIGHUP and did NOT get SIGCONT
        self.assertIn({"event": "signal_caught", "pid": 3, "signal": "SIGHUP"}, out["events"])
        self.assertNotIn({"event": "signal_caught", "pid": 3, "signal": "SIGCONT"}, out["events"])
        self.assertIsNone(out["procs"]["3"]["ctty"])
        self.assertEqual(out["procs"]["3"]["state"], "RUNNING")
        # Foreground STOPPED pid 4 got SIGHUP then SIGCONT -> terminated by SIGHUP (no pgrp_orphaned_stopped for 3)
        self.assertEqual(out["procs"]["4"]["state"], "ZOMBIE")
        self.assertEqual(out["procs"]["4"]["term_signal"], "SIGHUP")
        self.assertNotIn({"event": "pgrp_orphaned_stopped", "pgid": 3}, out["events"])
        # Background STOPPED pgrp 5 triggered pgrp_orphaned_stopped
        self.assertIn({"event": "pgrp_orphaned_stopped", "pgid": 5}, out["events"])
        self.assertEqual(out["procs"]["5"]["state"], "ZOMBIE")
        self.assertEqual(out["procs"]["5"]["term_signal"], "SIGHUP")
        # Background RUNNING pgrp 6 survived untouched
        self.assertEqual(out["procs"]["6"]["state"], "RUNNING")
        self.assertNotIn({"event": "pgrp_orphaned_stopped", "pgid": 6}, out["events"])
        # Session 7 acquired tty0; survivor 3 gets ENOTTY
        self.assertEqual(out["ttys"]["tty0"]["session_id"], 7)
        self.assertEqual(out["results"][-1]["errno"], "ENOTTY")

    def test_11_cascading_orphan_chain_and_ign_breaks_cascade(self) -> None:
        out = engine.run(
            {
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 leader
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 0},
                    {"op": "fork", "pid": 3},  # pid 4
                    {"op": "setpgid", "caller": 3, "pid": 4, "pgid": 0},
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGSTOP"},
                    {"op": "kill", "caller": 2, "target": 4, "signal": "SIGSTOP"},
                    {"op": "exit", "pid": 2, "code": 0},  # orphans 3 -> kills 3 -> orphans 4 -> kills 4!
                ]
            }
        )
        orphan_events = [e["pgid"] for e in _events_of(out, "pgrp_orphaned_stopped")]
        self.assertEqual(orphan_events, [3, 4])
        self.assertEqual(out["procs"]["3"]["term_signal"], "SIGHUP")
        self.assertEqual(out["procs"]["4"]["term_signal"], "SIGHUP")

        # Now ignore SIGHUP on middle process -> stops cascade!
        out2 = engine.run(
            {
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 0},
                    {"op": "sigaction", "pid": 3, "signal": "SIGHUP", "disposition": "SIG_IGN"},
                    {"op": "fork", "pid": 3},  # pid 4
                    {"op": "setpgid", "caller": 3, "pid": 4, "pgid": 0},
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGSTOP"},
                    {"op": "kill", "caller": 2, "target": 4, "signal": "SIGSTOP"},
                    {"op": "exit", "pid": 2, "code": 0},
                ]
            }
        )
        self.assertEqual([e["pgid"] for e in _events_of(out2, "pgrp_orphaned_stopped")], [3])
        self.assertEqual(out2["procs"]["3"]["state"], "RUNNING")
        self.assertEqual(out2["procs"]["4"]["state"], "STOPPED")

    def test_12_tty_input_ctrl_c_z_backslash(self) -> None:
        out = engine.run(
            {
                "ttys": ["tty0", "tty1"],
                "ops": [
                    {"op": "tty_input", "tty": "tty1", "key": "CTRL_C"},  # unattached -> targets=[]
                    {"op": "tty_input", "tty": "tty0", "key": "CTRL_X"},  # EINVAL
                    {"op": "tty_input", "tty": "tty0", "key": ["bad"]},  # unhashable -> EINVAL
                    {"op": "fork", "pid": 1},  # pid 2 leader
                    {"op": "setsid", "pid": 2},
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},
                    {"op": "fork", "pid": 2},  # pid 3
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 0},
                    {"op": "fork", "pid": 3},  # pid 4 (pgid=3)
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 3},
                    {"op": "tty_input", "tty": "tty0", "key": "CTRL_Z"},
                    {"op": "kill", "caller": 2, "target": -3, "signal": "SIGCONT"},
                    {"op": "sigaction", "pid": 3, "signal": "SIGINT", "disposition": "CATCH"},
                    {"op": "tty_input", "tty": "tty0", "key": "CTRL_C"},
                    {"op": "tty_input", "tty": "tty0", "key": "CTRL_BACKSLASH"},
                ],
            }
        )
        r = out["results"]
        self.assertEqual(r[0]["targets"], [])
        self.assertEqual(r[1]["errno"], "EINVAL")
        self.assertEqual(r[2]["errno"], "EINVAL")
        self.assertEqual(r[10]["targets"], [3, 4])
        self.assertEqual(r[11]["targets"], [3, 4])
        self.assertIn({"event": "proc_continued", "pid": 3, "signal": "SIGCONT"}, out["events"])
        self.assertIn({"event": "proc_continued", "pid": 4, "signal": "SIGCONT"}, out["events"])
        self.assertEqual(r[13]["targets"], [3, 4])
        self.assertIn({"event": "signal_caught", "pid": 3, "signal": "SIGINT"}, out["events"])
        self.assertEqual(out["procs"]["4"]["term_signal"], "SIGINT")
        self.assertEqual(r[14]["targets"], [3])
        self.assertEqual(out["procs"]["3"]["term_signal"], "SIGQUIT")

    def test_13_signal_state_machine_cont_stop_mask_order_and_exec(self) -> None:
        out = engine.run(
            {
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 0},
                    # Reject SIGKILL/SIGSTOP in sigaction
                    {"op": "sigaction", "pid": 3, "signal": "SIGKILL", "disposition": "SIG_IGN"},
                    {"op": "sigaction", "pid": 3, "signal": "SIGSTOP", "disposition": "CATCH"},
                    # sigprocmask silently strips SIGKILL/SIGSTOP
                    {"op": "sigprocmask", "pid": 3, "how": "BLOCK", "signals": ["SIGKILL", "SIGSTOP", "SIGTERM", "SIGHUP", "SIGCONT", "SIGTSTP"]},
                    # Catch SIGHUP & SIGCONT, queue SIGHUP, SIGTERM, SIGCONT, SIGTSTP while blocked
                    {"op": "sigaction", "pid": 3, "signal": "SIGHUP", "disposition": "CATCH"},
                    {"op": "sigaction", "pid": 3, "signal": "SIGCONT", "disposition": "CATCH"},
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGTERM"},
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGHUP"},
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGCONT"},
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGTSTP"},  # clears pending SIGCONT!
                    # Setting SIGTERM to SIG_IGN clears it from pending
                    {"op": "sigaction", "pid": 3, "signal": "SIGTERM", "disposition": "SIG_IGN"},
                    # SIGSTOP stops even though blocked; repeated SIGSTOP doesn't duplicate event
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGSTOP"},
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGSTOP"},
                    # Unblock SIGHUP/SIGCONT/SIGTSTP? Wait - p3 is stopped, send SIGCONT (even though SIGCONT blocked!)
                    # SIGCONT clears pending SIGTSTP, resumes p3, queues SIGCONT (still blocked)
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGCONT"},
                    # Exec resets CATCH (SIGHUP, SIGCONT) to SIG_DFL, preserves SIG_IGN (SIGTERM), mask, and pending
                    {"op": "exec", "pid": 3, "program": "worker"},
                    # Now setmask [] unblocks SIGHUP(1) and SIGCONT(18); SIGHUP is now SIG_DFL so kills p3!
                    {"op": "sigprocmask", "pid": 3, "how": "SETMASK", "signals": []},
                ]
            }
        )
        r = out["results"]
        self.assertEqual(r[4]["errno"], "EINVAL")
        self.assertEqual(r[5]["errno"], "EINVAL")
        self.assertEqual(r[6]["mask"], ["SIGHUP", "SIGTERM", "SIGCONT", "SIGTSTP"])
        self.assertEqual(len(_events_of(out, "proc_stopped")), 1)
        self.assertEqual(len(_events_of(out, "proc_continued")), 1)
        self.assertEqual(out["procs"]["3"]["state"], "ZOMBIE")
        self.assertEqual(out["procs"]["3"]["term_signal"], "SIGHUP")
        self.assertEqual(out["procs"]["3"]["sig_dispositions"], {"SIGTERM": "SIG_IGN"})

    def test_14_sigcont_catch_drained_after_lower_pending_signals(self) -> None:
        out = engine.run(
            {
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 0},
                    {"op": "sigaction", "pid": 3, "signal": "SIGCONT", "disposition": "CATCH"},
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGSTOP"},
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGTERM"},  # deferred while STOPPED
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGCONT"},  # TERM(15) fires before CONT(18)!
                ]
            }
        )
        self.assertEqual(out["procs"]["3"]["state"], "ZOMBIE")
        self.assertEqual(out["procs"]["3"]["term_signal"], "SIGTERM")
        self.assertEqual(_events_of(out, "signal_caught"), [])
        self.assertEqual(_events_of(out, "proc_continued"), [{"event": "proc_continued", "pid": 3, "signal": "SIGCONT"}])

    def test_15_waitpid_wuntraced_wcontinued_pgid_targets_and_kill_groups(self) -> None:
        out = engine.run(
            {
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 0},
                    {"op": "fork", "pid": 3},  # pid 4 (still child of 3)
                    {"op": "fork", "pid": 2},  # pid 5 (same pgrp as 2)
                    # kill -1 -> EPERM; kill -999 -> ESRCH; kill zombie -> targets=[]
                    {"op": "kill", "caller": 2, "target": -1, "signal": "SIGTERM"},
                    {"op": "kill", "caller": 2, "target": -999, "signal": "SIGTERM"},
                    # Stop pid 3
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGTSTP"},
                    # waitpid without WUNTRACED skips stopped child 3 -> EAGAIN / NONE
                    {"op": "waitpid", "caller": 2, "target": -3, "options": ["WNOHANG"]},
                    {"op": "waitpid", "caller": 2, "target": -3, "options": []},
                    # With WUNTRACED reports STOPPED once, consumes wait_event
                    {"op": "waitpid", "caller": 2, "target": -3, "options": ["WUNTRACED"]},
                    {"op": "waitpid", "caller": 2, "target": -3, "options": ["WUNTRACED", "WNOHANG"]},
                    # Continue pid 3 and reap CONTINUED once
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGCONT"},
                    {"op": "waitpid", "caller": 2, "target": 3, "options": ["WCONTINUED"]},
                    {"op": "waitpid", "caller": 2, "target": 3, "options": ["WCONTINUED", "WNOHANG"]},
                    # Exit pid 5 (in caller's pgid=2), waitpid target=0 reaps pid 5
                    {"op": "exit", "pid": 5, "code": 11},
                    {"op": "waitpid", "caller": 2, "target": 0, "options": []},
                    {"op": "waitpid", "caller": 2, "target": 0, "options": []},  # ECHILD (pid 3 is in pgid 3)
                    # Kill zombie pid 3 after exit
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGKILL"},
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGTERM"},
                ]
            }
        )
        r = out["results"]
        self.assertEqual(r[6]["errno"], "EPERM")
        self.assertEqual(r[7]["errno"], "ESRCH")
        self.assertEqual(r[9]["status"], "NONE")
        self.assertEqual(r[10]["errno"], "EAGAIN")
        self.assertEqual((r[11]["status"], r[11]["reaped_pid"], r[11]["signal"]), ("STOPPED", 3, "SIGTSTP"))
        self.assertEqual(r[12]["status"], "NONE")
        self.assertEqual((r[14]["status"], r[14]["reaped_pid"], r[14]["signal"]), ("CONTINUED", 3, "SIGCONT"))
        self.assertEqual(r[15]["status"], "NONE")
        self.assertEqual((r[17]["status"], r[17]["reaped_pid"], r[17]["exit_code"]), ("EXITED", 5, 11))
        self.assertEqual(r[18]["errno"], "ECHILD")
        self.assertEqual(r[19]["targets"], [3])
        self.assertEqual(r[20]["targets"], [])

    def test_16_stopped_killed_immediately_by_sigkill_and_reparent_zombie(self) -> None:
        out = engine.run(
            {
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 0},
                    {"op": "fork", "pid": 2},  # pid 4 (zombie child of 2)
                    {"op": "exit", "pid": 4, "code": 5},
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGSTOP"},
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGKILL"},
                    {"op": "exit", "pid": 2, "code": 0},
                    {"op": "waitpid", "caller": 1, "target": 4, "options": []},
                    {"op": "waitpid", "caller": 1, "target": 3, "options": []},
                ]
            }
        )
        r = out["results"]
        self.assertEqual(out["events"][-2]["event"], "proc_reparented")
        self.assertIn({"event": "proc_reparented", "pid": 4, "old_ppid": 2, "new_ppid": 1}, out["events"])
        self.assertEqual((r[9]["status"], r[9]["exit_code"]), ("EXITED", 5))
        self.assertEqual((r[10]["status"], r[10]["signal"]), ("SIGNALED", "SIGKILL"))

    def test_17_drain_stops_when_stopped_and_canonical_order(self) -> None:
        out = engine.run(
            {
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3 (non-orphaned)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 0},
                    {"op": "sigprocmask", "pid": 3, "how": "BLOCK", "signals": ["SIGTSTP", "SIGTTIN", "SIGINT"]},
                    {"op": "sigaction", "pid": 3, "signal": "SIGINT", "disposition": "CATCH"},
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGTTIN"},  # 21
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGTSTP"},  # 20
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGINT"},   # 2
                    {"op": "sigprocmask", "pid": 3, "how": "UNBLOCK", "signals": ["SIGTTIN", "SIGTSTP", "SIGINT"]},
                ]
            }
        )
        # SIGINT(2) caught, SIGTSTP(20) stops p3, SIGTTIN(21) remains pending!
        self.assertEqual(_events_of(out, "signal_caught"), [{"event": "signal_caught", "pid": 3, "signal": "SIGINT"}])
        self.assertEqual(out["procs"]["3"]["state"], "STOPPED")
        self.assertEqual(out["procs"]["3"]["stop_signal"], "SIGTSTP")
        self.assertEqual(out["procs"]["3"]["pending_signals"], ["SIGTTIN"])

    def test_18_orphan_sweep_sends_sigcont_to_running_member_and_deferred_tstp(self) -> None:
        out = engine.run(
            {
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 leader
                    {"op": "setsid", "pid": 2},
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},
                    {"op": "fork", "pid": 2},  # pid 3 (RUNNING member of pgid 3)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 0},
                    {"op": "fork", "pid": 3},  # pid 4 (STOPPED member of pgid 3)
                    {"op": "sigaction", "pid": 3, "signal": "SIGHUP", "disposition": "SIG_IGN"},
                    {"op": "sigaction", "pid": 3, "signal": "SIGCONT", "disposition": "CATCH"},
                    {"op": "sigaction", "pid": 4, "signal": "SIGTSTP", "disposition": "CATCH"},
                    {"op": "kill", "caller": 2, "target": 4, "signal": "SIGSTOP"},
                    # Deferred caught SIGTSTP while STOPPED (queued, cleared by SIGCONT!)
                    {"op": "kill", "caller": 2, "target": 4, "signal": "SIGTSTP"},
                    # SIGTSTP SIG_DFL while already STOPPED on pid 5 is no-op
                    {"op": "fork", "pid": 2},  # pid 5
                    {"op": "setpgid", "caller": 2, "pid": 5, "pgid": 0},
                    {"op": "kill", "caller": 2, "target": 5, "signal": "SIGSTOP"},
                    {"op": "kill", "caller": 2, "target": 5, "signal": "SIGTSTP"},
                    # Session leader exits -> pgid 3 and pgid 5 swept in ascending order
                    {"op": "exit", "pid": 2, "code": 0},
                    # Orphaned query validation checks
                    {"op": "is_pgrp_orphaned", "pgid": 0},
                    {"op": "is_pgrp_orphaned", "pgid": True},
                    {"op": "is_pgrp_orphaned", "pgid": 999},
                ],
            }
        )
        self.assertEqual([e["pgid"] for e in _events_of(out, "pgrp_orphaned_stopped")], [3, 5])
        # RUNNING member pid 3 in pgid 3 received SIGCONT (unlike fg hangup!)
        self.assertIn({"event": "signal_caught", "pid": 3, "signal": "SIGCONT"}, out["events"])
        # pid 4's queued SIGTSTP was cleared by SIGCONT, then SIGHUP killed it
        self.assertEqual(out["procs"]["4"]["term_signal"], "SIGHUP")
        self.assertNotIn({"event": "signal_caught", "pid": 4, "signal": "SIGTSTP"}, out["events"])
        # pid 5 had only 1 proc_stopped event (SIGTSTP while stopped was no-op)
        self.assertEqual(len([e for e in _events_of(out, "proc_stopped") if e["pid"] == 5]), 1)
        self.assertEqual(out["results"][-3]["errno"], "EINVAL")
        self.assertEqual(out["results"][-2]["errno"], "EINVAL")
        self.assertEqual(out["results"][-1]["errno"], "ESRCH")

    def test_19_all_11_canonical_events_and_tty_ctrl_z_orphan(self) -> None:
        out = engine.run(
            {
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 leader
                    {"op": "setsid", "pid": 2},
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},
                    # CTRL_Z on orphaned foreground leader p2 -> signal_discarded_orphaned
                    {"op": "tty_input", "tty": "tty0", "key": "CTRL_Z"},
                    {"op": "fork", "pid": 2},  # pid 3
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 0},
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 3},
                    {"op": "fork", "pid": 2},  # pid 4 (stopped bg job)
                    {"op": "setpgid", "caller": 2, "pid": 4, "pgid": 0},
                    {"op": "kill", "caller": 2, "target": 4, "signal": "SIGSTOP"},
                    {"op": "sigaction", "pid": 3, "signal": "SIGINT", "disposition": "CATCH"},
                    {"op": "tty_input", "tty": "tty0", "key": "CTRL_C"},
                    {"op": "exit", "pid": 2, "code": 0},
                ],
            }
        )
        seen = {e["event"] for e in out["events"]}
        expected = {
            "proc_exited",
            "proc_signaled",
            "proc_stopped",
            "proc_continued",
            "proc_reparented",
            "signal_caught",
            "signal_discarded_orphaned",
            "ctty_acquired",
            "ctty_detached",
            "fg_pgrp_changed",
            "pgrp_orphaned_stopped",
        }
        self.assertEqual(seen, expected)

    def test_20_running_sigcont_catch_and_stopped_event_overwrite(self) -> None:
        out = engine.run(
            {
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 0},
                    {"op": "sigaction", "pid": 3, "signal": "SIGCONT", "disposition": "CATCH"},
                    # Catch SIGCONT while RUNNING fires immediately
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGCONT"},
                    # Stop then continue before WUNTRACED -> STOPPED overwritten by CONTINUED
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGSTOP"},
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGCONT"},
                    {"op": "waitpid", "caller": 2, "target": 3, "options": ["WUNTRACED", "WNOHANG"]},
                    {"op": "waitpid", "caller": 2, "target": 3, "options": ["WCONTINUED", "WNOHANG"]},
                ]
            }
        )
        self.assertEqual(len(_events_of(out, "signal_caught")), 2)
        self.assertEqual(out["results"][8]["status"], "NONE")
        self.assertEqual(out["results"][9]["status"], "CONTINUED")

    def test_21_waitpid_skips_unwanted_stopped_and_ctrl_c_leader_same_pgrp(self) -> None:
        out = engine.run(
            {
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "setsid", "pid": 2},
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},
                    {"op": "fork", "pid": 2},  # pid 3 (stopped, pgid 3)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 0},
                    {"op": "fork", "pid": 2},  # pid 4 (zombie, pgid 2)
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGSTOP"},
                    {"op": "exit", "pid": 4, "code": 9},
                    # Without WUNTRACED, skips stopped pid 3 and reaps zombie pid 4
                    {"op": "waitpid", "caller": 2, "target": -1, "options": []},
                    # Sibling pid 5 stays in leader's fg pgrp 2; CTRL_C kills 2 -> hangup kills 5 once
                    {"op": "fork", "pid": 2},  # pid 5 (same pgrp 2)
                    {"op": "tty_input", "tty": "tty0", "key": "CTRL_C"},
                ],
            }
        )
        r = out["results"]
        self.assertEqual((r[8]["reaped_pid"], r[8]["status"], r[8]["exit_code"]), (4, "EXITED", 9))
        self.assertEqual(r[10]["targets"], [2, 5])
        self.assertEqual(out["procs"]["2"]["term_signal"], "SIGINT")
        self.assertEqual(out["procs"]["5"]["term_signal"], "SIGHUP")
        self.assertEqual(len([e for e in _events_of(out, "proc_signaled") if e["pid"] == 5]), 1)
        self.assertIn({"event": "pgrp_orphaned_stopped", "pgid": 3}, out["events"])


if __name__ == "__main__":
    unittest.main()
