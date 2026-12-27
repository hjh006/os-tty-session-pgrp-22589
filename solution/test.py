from __future__ import annotations

"""Comprehensive regression tests for POSIX sessions, pgrps, CTTY, job control, and signals."""

import unittest

import engine


class TestPosixSessionPgrpJobControl(unittest.TestCase):
    def test_01_setsid_creates_session_detaches_ctty_and_rejects_leader(self) -> None:
        out = engine.run(
            {
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},
                    {"op": "setsid", "pid": 2},
                    {"op": "setsid", "pid": 2},  # already leader -> EPERM
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},
                    {"op": "fork", "pid": 2},
                    {"op": "setsid", "pid": 3},  # detaches from tty0 without touching tty0
                    {"op": "tcgetpgrp", "pid": 3, "tty": "tty0"},
                ],
            }
        )
        r = out["results"]
        self.assertTrue(r[1]["ok"])
        self.assertFalse(r[2]["ok"])
        self.assertEqual(r[2]["errno"], "EPERM")
        self.assertTrue(r[5]["ok"])
        self.assertEqual(out["procs"]["3"]["sid"], 3)
        self.assertEqual(out["procs"]["3"]["pgid"], 3)
        self.assertIsNone(out["procs"]["3"]["ctty"])
        self.assertEqual(out["ttys"]["tty0"]["session_id"], 2)
        self.assertFalse(r[6]["ok"])
        self.assertEqual(r[6]["errno"], "ENOTTY")

    def test_02_setsid_rejects_pgid_collision_with_other_process(self) -> None:
        out = engine.run(
            {
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (shell)
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "fork", "pid": 3},  # pid 4 in pgid 3
                    {"op": "fork", "pid": 2},  # pid 5
                    {"op": "setpgid", "caller": 2, "pid": 5, "pgid": 5},
                    {"op": "setpgid", "caller": 3, "pid": 0, "pgid": 5},  # pid 3 moves to pgid 5; pid 4 still has pgid 3
                    {"op": "setsid", "pid": 3},  # EPERM because pid 4 holds pgid 3
                ]
            }
        )
        r = out["results"]
        self.assertTrue(r[7]["ok"])
        self.assertFalse(r[8]["ok"])
        self.assertEqual(r[8]["errno"], "EPERM")

    def test_03_setpgid_eacces_after_child_exec_but_self_allowed(self) -> None:
        out = engine.run(
            {
                "ops": [
                    {"op": "fork", "pid": 1},
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3
                    {"op": "exec", "pid": 3, "program": "job"},
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},  # EACCES
                    {"op": "setpgid", "caller": 3, "pid": 0, "pgid": 0},  # self OK
                ]
            }
        )
        r = out["results"]
        self.assertFalse(r[4]["ok"])
        self.assertEqual(r[4]["errno"], "EACCES")
        self.assertTrue(r[5]["ok"])
        self.assertEqual(out["procs"]["3"]["pgid"], 3)

    def test_04_setpgid_eperm_esrch_einval_checks(self) -> None:
        out = engine.run(
            {
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3
                    {"op": "fork", "pid": 3},  # pid 4 (grandchild of 2)
                    {"op": "setpgid", "caller": 2, "pid": 4, "pgid": 4},  # ESRCH (not direct child)
                    {"op": "setpgid", "caller": 2, "pid": 0, "pgid": 2},  # EPERM (session leader)
                    {"op": "setpgid", "caller": 3, "pid": 0, "pgid": 999},  # EPERM (no such pgrp in session)
                    {"op": "setpgid", "caller": 3, "pid": 0, "pgid": -5},  # EINVAL
                    {"op": "setsid", "pid": 3},
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 2},  # EPERM (different session)
                ]
            }
        )
        r = out["results"]
        self.assertEqual(r[4]["errno"], "ESRCH")
        self.assertEqual(r[5]["errno"], "EPERM")
        self.assertEqual(r[6]["errno"], "EPERM")
        self.assertEqual(r[7]["errno"], "EINVAL")
        self.assertEqual(r[9]["errno"], "EPERM")

    def test_05_tiocsctty_rules_and_steal_denied(self) -> None:
        out = engine.run(
            {
                "ttys": ["tty0", "tty1"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3 (non-leader)
                    {"op": "tiocsctty", "pid": 3, "tty": "tty0"},  # EPERM (not session leader)
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},  # OK
                    {"op": "tiocsctty", "pid": 2, "tty": "tty1"},  # EPERM (already has CTTY)
                    {"op": "fork", "pid": 1},  # pid 4
                    {"op": "setsid", "pid": 4},
                    {"op": "tiocsctty", "pid": 4, "tty": "tty0", "steal": True},  # EPERM
                    {"op": "tiocsctty", "pid": 4, "tty": "tty1"},  # OK
                ],
            }
        )
        r = out["results"]
        self.assertEqual(r[3]["errno"], "EPERM")
        self.assertTrue(r[4]["ok"])
        self.assertEqual(r[5]["errno"], "EPERM")
        self.assertEqual(r[8]["errno"], "EPERM")
        self.assertTrue(r[9]["ok"])

    def test_06_session_leader_exit_hangs_up_fg_and_frees_tty(self) -> None:
        out = engine.run(
            {
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (session leader)
                    {"op": "setsid", "pid": 2},
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},
                    {"op": "fork", "pid": 2},  # pid 3 (fg job)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "fork", "pid": 2},  # pid 4 (running bg job)
                    {"op": "setpgid", "caller": 2, "pid": 4, "pgid": 4},
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 3},
                    {"op": "tty_input", "tty": "tty0", "key": "CTRL_Z"},  # stops pid 3
                    {"op": "exit", "pid": 2, "code": 0},
                    {"op": "fork", "pid": 1},  # pid 5 (new session)
                    {"op": "setsid", "pid": 5},
                    {"op": "tiocsctty", "pid": 5, "tty": "tty0"},  # re-acquires freed tty0
                ],
            }
        )
        self.assertEqual(out["procs"]["3"]["state"], "ZOMBIE")
        self.assertEqual(out["procs"]["3"]["term_signal"], "SIGHUP")
        self.assertEqual(out["procs"]["4"]["state"], "RUNNING")
        self.assertIsNone(out["procs"]["4"]["ctty"])
        self.assertTrue(out["results"][12]["ok"])
        self.assertEqual(out["ttys"]["tty0"]["session_id"], 5)

    def test_07_tcsetpgrp_bg_sigttou_and_shell_reclaim(self) -> None:
        out = engine.run(
            {
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (shell)
                    {"op": "setsid", "pid": 2},
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},
                    {"op": "fork", "pid": 2},  # pid 3 (fg job)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "fork", "pid": 2},  # pid 4 (bg job)
                    {"op": "setpgid", "caller": 2, "pid": 4, "pgid": 4},
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 3},
                    {"op": "tcsetpgrp", "pid": 4, "tty": "tty0", "pgid": 4},  # bg -> SIGTTOU stop
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 2},  # orphaned shell without ign -> EIO
                    {"op": "sigaction", "pid": 2, "signal": "SIGTTOU", "disposition": "SIG_IGN"},
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 2},  # succeeds
                ],
            }
        )
        r = out["results"]
        self.assertFalse(r[8]["ok"])
        self.assertEqual(r[8]["errno"], "EINTR")
        self.assertEqual(r[8]["signal"], "SIGTTOU")
        self.assertEqual(out["procs"]["4"]["state"], "STOPPED")
        self.assertFalse(r[9]["ok"])
        self.assertEqual(r[9]["errno"], "EIO")
        self.assertTrue(r[11]["ok"])
        self.assertEqual(out["ttys"]["tty0"]["fg_pgid"], 2)

    def test_08_tty_keyboard_signals_target_fg_pgrp_only(self) -> None:
        out = engine.run(
            {
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "setsid", "pid": 2},
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},
                    {"op": "fork", "pid": 2},  # pid 3
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "fork", "pid": 3},  # pid 4 (same fg pgrp 3)
                    {"op": "fork", "pid": 2},  # pid 5 (bg pgrp 5)
                    {"op": "setpgid", "caller": 2, "pid": 5, "pgid": 5},
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 3},
                    {"op": "tty_input", "tty": "tty0", "key": "CTRL_C"},
                ],
            }
        )
        self.assertEqual(out["results"][9]["targets"], [3, 4])
        self.assertEqual(out["procs"]["3"]["state"], "ZOMBIE")
        self.assertEqual(out["procs"]["3"]["term_signal"], "SIGINT")
        self.assertEqual(out["procs"]["4"]["state"], "ZOMBIE")
        self.assertEqual(out["procs"]["5"]["state"], "RUNNING")

    def test_09_bg_tty_read_sigttin_ign_block_and_orphaned_eio(self) -> None:
        out = engine.run(
            {
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (shell)
                    {"op": "setsid", "pid": 2},
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},
                    {"op": "tty_feed", "tty": "tty0", "data": "secret"},
                    {"op": "fork", "pid": 2},  # pid 3 (bg pgrp 3)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "fork", "pid": 3},  # pid 4 (sibling in bg pgrp 3)
                    {"op": "tty_read", "pid": 3, "tty": "tty0"},  # stops both 3 and 4 with SIGTTIN
                    {"op": "fork", "pid": 2},  # pid 5 (bg pgrp 5 ignoring SIGTTIN)
                    {"op": "setpgid", "caller": 2, "pid": 5, "pgid": 5},
                    {"op": "sigaction", "pid": 5, "signal": "SIGTTIN", "disposition": "SIG_IGN"},
                    {"op": "tty_read", "pid": 5, "tty": "tty0"},  # EIO
                ],
            }
        )
        r = out["results"]
        self.assertEqual(r[7]["errno"], "EINTR")
        self.assertEqual(r[7]["signal"], "SIGTTIN")
        self.assertEqual(out["procs"]["3"]["state"], "STOPPED")
        self.assertEqual(out["procs"]["4"]["state"], "STOPPED")
        self.assertEqual(r[11]["errno"], "EIO")
        self.assertEqual(out["ttys"]["tty0"]["input_queue"], ["secret"])

    def test_10_bg_tty_write_tostop_and_sigttou_asymmetry(self) -> None:
        out = engine.run(
            {
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "setsid", "pid": 2},
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},
                    {"op": "fork", "pid": 2},  # pid 3 (bg)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "tty_write", "pid": 3, "tty": "tty0", "data": "a"},  # TOSTOP off -> OK
                    {"op": "tty_set_tostop", "pid": 2, "tty": "tty0", "enabled": True},
                    {"op": "tty_write", "pid": 3, "tty": "tty0", "data": "b"},  # TOSTOP on -> SIGTTOU
                    {"op": "fork", "pid": 2},  # pid 4 (bg blocking SIGTTOU)
                    {"op": "setpgid", "caller": 2, "pid": 4, "pgid": 4},
                    {"op": "sigprocmask", "pid": 4, "how": "BLOCK", "signals": ["SIGTTOU"]},
                    {"op": "tty_write", "pid": 4, "tty": "tty0", "data": "c"},  # allowed!
                ],
            }
        )
        r = out["results"]
        self.assertTrue(r[5]["ok"])
        self.assertFalse(r[7]["ok"])
        self.assertEqual(r[7]["signal"], "SIGTTOU")
        self.assertEqual(out["procs"]["3"]["state"], "STOPPED")
        self.assertTrue(r[11]["ok"])
        self.assertEqual(out["ttys"]["tty0"]["output_log"], ["a", "c"])

    def test_11_orphaned_bg_tty_write_tostop_eio_vs_ignored_allowed(self) -> None:
        out = engine.run(
            {
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (shell)
                    {"op": "setsid", "pid": 2},
                    {"op": "tiocsctty", "pid": 2, "tty": "tty0"},
                    {"op": "tty_set_tostop", "pid": 2, "tty": "tty0", "enabled": True},
                    {"op": "fork", "pid": 2},  # pid 3 (fg job)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "tcsetpgrp", "pid": 2, "tty": "tty0", "pgid": 3},
                    # pid 2 is now in orphaned background pgrp 2
                    {"op": "tty_write", "pid": 2, "tty": "tty0", "data": "nope"},  # EIO
                    {"op": "sigaction", "pid": 2, "signal": "SIGTTOU", "disposition": "SIG_IGN"},
                    {"op": "tty_write", "pid": 2, "tty": "tty0", "data": "ok"},  # allowed!
                ],
            }
        )
        r = out["results"]
        self.assertEqual(r[7]["errno"], "EIO")
        self.assertTrue(r[9]["ok"])
        self.assertEqual(out["ttys"]["tty0"]["output_log"], ["ok"])

    def test_12_newly_orphaned_stopped_pgrp_receives_sighup_and_sigcont(self) -> None:
        out = engine.run(
            {
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (session leader)
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3 (parent in pgrp 3)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "fork", "pid": 3},  # pid 4 (child in pgrp 4)
                    {"op": "setpgid", "caller": 3, "pid": 4, "pgid": 4},
                    {"op": "kill", "caller": 2, "target": 4, "signal": "SIGSTOP"},
                    {"op": "is_pgrp_orphaned", "pgid": 4},  # False
                    {"op": "exit", "pid": 3, "code": 0},  # orphans stopped pgrp 4 -> SIGHUP+SIGCONT!
                ]
            }
        )
        self.assertFalse(out["results"][7]["orphaned"])
        self.assertEqual(out["procs"]["4"]["state"], "ZOMBIE")
        self.assertEqual(out["procs"]["4"]["term_signal"], "SIGHUP")
        self.assertIn({"event": "pgrp_orphaned_stopped", "pgid": 4}, out["events"])
        self.assertIn({"event": "proc_continued", "pid": 4, "signal": "SIGCONT"}, out["events"])

    def test_13_newly_orphaned_running_only_pgrp_no_sighup(self) -> None:
        out = engine.run(
            {
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "fork", "pid": 3},  # pid 4 (RUNNING)
                    {"op": "setpgid", "caller": 3, "pid": 4, "pgid": 4},
                    {"op": "exit", "pid": 3, "code": 0},
                    {"op": "is_pgrp_orphaned", "pgid": 4},  # True
                ]
            }
        )
        self.assertTrue(out["results"][7]["orphaned"])
        self.assertEqual(out["procs"]["4"]["state"], "RUNNING")
        self.assertFalse(any(e["event"] == "pgrp_orphaned_stopped" for e in out["events"]))

    def test_14_newly_orphaned_via_setpgid_triggers_sighup_sigcont(self) -> None:
        out = engine.run(
            {
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (session leader)
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "fork", "pid": 3},  # pid 4
                    {"op": "setpgid", "caller": 3, "pid": 4, "pgid": 4},
                    {"op": "exit", "pid": 2, "code": 0},  # pid 3 reparented to init (sid 1 != 2)
                    {"op": "kill", "caller": 3, "target": 4, "signal": "SIGSTOP"},
                    {"op": "is_pgrp_orphaned", "pgid": 4},  # False (parent 3 in sid 2, pgid 3 != 4)
                    {"op": "setpgid", "caller": 3, "pid": 0, "pgid": 4},  # pid 3 joins pgid 4 -> newly orphaned!
                ]
            }
        )
        self.assertFalse(out["results"][8]["orphaned"])
        self.assertEqual(out["procs"]["3"]["state"], "ZOMBIE")
        self.assertEqual(out["procs"]["3"]["term_signal"], "SIGHUP")
        self.assertEqual(out["procs"]["4"]["state"], "ZOMBIE")
        self.assertEqual(out["procs"]["4"]["term_signal"], "SIGHUP")

    def test_15_orphaned_pgrp_discards_dfl_sigtstp_but_allows_sigstop_and_catch(self) -> None:
        out = engine.run(
            {
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (session leader -> orphaned pgrp 2)
                    {"op": "setsid", "pid": 2},
                    {"op": "kill", "caller": 1, "target": 2, "signal": "SIGTSTP"},  # discarded!
                    {"op": "sigaction", "pid": 2, "signal": "SIGTSTP", "disposition": "CATCH"},
                    {"op": "kill", "caller": 1, "target": 2, "signal": "SIGTSTP"},  # caught!
                    {"op": "kill", "caller": 1, "target": 2, "signal": "SIGSTOP"},  # stops!
                ]
            }
        )
        self.assertIn({"event": "signal_discarded_orphaned", "pid": 2, "signal": "SIGTSTP"}, out["events"])
        self.assertIn({"event": "signal_caught", "pid": 2, "signal": "SIGTSTP"}, out["events"])
        self.assertEqual(out["procs"]["2"]["state"], "STOPPED")
        self.assertEqual(out["procs"]["2"]["stop_signal"], "SIGSTOP")

    def test_16_sigcont_ignores_mask_and_clears_pending_stop(self) -> None:
        out = engine.run(
            {
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3 (non-orphaned pgrp 3)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "sigprocmask", "pid": 3, "how": "BLOCK", "signals": ["SIGTSTP", "SIGCONT"]},
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGTSTP"},  # pending
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGSTOP"},  # stops pid 3
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGCONT"},  # resumes AND clears pending SIGTSTP!
                    {"op": "sigprocmask", "pid": 3, "how": "UNBLOCK", "signals": ["SIGTSTP"]},
                ]
            }
        )
        p3 = out["procs"]["3"]
        self.assertEqual(p3["state"], "RUNNING")
        self.assertEqual(p3["pending_signals"], [])

    def test_17_waitpid_wuntraced_wcontinued_and_pgrp_filter(self) -> None:
        out = engine.run(
            {
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (shell)
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3 (pgrp 3)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "fork", "pid": 2},  # pid 4 (pgrp 2)
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGTSTP"},
                    {"op": "waitpid", "caller": 2, "target": 0, "options": ["WNOHANG", "WUNTRACED"]},  # pgrp 2 only -> NONE
                    {"op": "waitpid", "caller": 2, "target": -3, "options": ["WUNTRACED"]},  # reports STOPPED once
                    {"op": "waitpid", "caller": 2, "target": -3, "options": ["WNOHANG", "WUNTRACED"]},  # already consumed -> NONE
                    {"op": "kill", "caller": 2, "target": -3, "signal": "SIGCONT"},
                    {"op": "waitpid", "caller": 2, "target": -3, "options": ["WCONTINUED"]},  # reports CONTINUED once
                    {"op": "waitpid", "caller": 2, "target": -3, "options": ["WNOHANG", "WCONTINUED"]},  # NONE
                ]
            }
        )
        r = out["results"]
        self.assertEqual(r[6]["status"], "NONE")
        self.assertEqual(r[7]["status"], "STOPPED")
        self.assertEqual(r[7]["signal"], "SIGTSTP")
        self.assertEqual(r[8]["status"], "NONE")
        self.assertEqual(r[10]["status"], "CONTINUED")
        self.assertEqual(r[10]["signal"], "SIGCONT")
        self.assertEqual(r[11]["status"], "NONE")

    def test_18_cascading_two_level_orphan_chain(self) -> None:
        out = engine.run(
            {
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2 (session leader)
                    {"op": "setsid", "pid": 2},
                    {"op": "fork", "pid": 2},  # pid 3 (pgrp 3)
                    {"op": "setpgid", "caller": 2, "pid": 3, "pgid": 3},
                    {"op": "fork", "pid": 3},  # pid 4 (pgrp 4)
                    {"op": "setpgid", "caller": 3, "pid": 4, "pgid": 4},
                    {"op": "kill", "caller": 2, "target": 3, "signal": "SIGSTOP"},
                    {"op": "kill", "caller": 2, "target": 4, "signal": "SIGSTOP"},
                    {"op": "exit", "pid": 2, "code": 0},  # orphans 3 -> kills 3 -> orphans 4 -> kills 4!
                ]
            }
        )
        self.assertEqual(out["procs"]["3"]["state"], "ZOMBIE")
        self.assertEqual(out["procs"]["3"]["term_signal"], "SIGHUP")
        self.assertEqual(out["procs"]["4"]["state"], "ZOMBIE")
        self.assertEqual(out["procs"]["4"]["term_signal"], "SIGHUP")
        self.assertIn({"event": "pgrp_orphaned_stopped", "pgid": 3}, out["events"])
        self.assertIn({"event": "pgrp_orphaned_stopped", "pgid": 4}, out["events"])

    def test_19_stopped_proc_defers_sigterm_until_sigcont_sigkill_immediate(self) -> None:
        out = engine.run(
            {
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "fork", "pid": 1},  # pid 3
                    {"op": "kill", "caller": 1, "target": 2, "signal": "SIGSTOP"},
                    {"op": "kill", "caller": 1, "target": 3, "signal": "SIGSTOP"},
                    {"op": "kill", "caller": 1, "target": 2, "signal": "SIGTERM"},  # deferred while stopped!
                    {"op": "kill", "caller": 1, "target": 3, "signal": "SIGKILL"},  # immediate!
                    {"op": "fork", "pid": 2},  # stopped caller -> EPROCESS_STOPPED
                ]
            }
        )
        self.assertEqual(out["procs"]["2"]["state"], "STOPPED")
        self.assertEqual(out["procs"]["2"]["pending_signals"], ["SIGTERM"])
        self.assertEqual(out["procs"]["3"]["state"], "ZOMBIE")
        self.assertEqual(out["procs"]["3"]["term_signal"], "SIGKILL")
        self.assertEqual(out["results"][6]["errno"], "EPROCESS_STOPPED")

    def test_20_uncatchable_sigaction_and_sigprocmask_plus_ign_clears_pending(self) -> None:
        out = engine.run(
            {
                "ops": [
                    {"op": "fork", "pid": 1},  # pid 2
                    {"op": "sigaction", "pid": 2, "signal": "SIGKILL", "disposition": "SIG_IGN"},
                    {"op": "sigaction", "pid": 2, "signal": "SIGSTOP", "disposition": "CATCH"},
                    {"op": "sigprocmask", "pid": 2, "how": "BLOCK", "signals": ["SIGKILL", "SIGSTOP", "SIGTERM"]},
                    {"op": "kill", "caller": 1, "target": 2, "signal": "SIGTERM"},  # queued pending
                    {"op": "sigaction", "pid": 2, "signal": "SIGTERM", "disposition": "SIG_IGN"},  # clears pending
                    {"op": "sigprocmask", "pid": 2, "how": "UNBLOCK", "signals": ["SIGTERM"]},
                ]
            }
        )
        r = out["results"]
        self.assertEqual(r[1]["errno"], "EINVAL")
        self.assertEqual(r[2]["errno"], "EINVAL")
        self.assertTrue(r[3]["ok"])
        self.assertEqual(r[3]["mask"], ["SIGTERM"])
        self.assertEqual(out["procs"]["2"]["state"], "RUNNING")
        self.assertEqual(out["procs"]["2"]["pending_signals"], [])


if __name__ == "__main__":
    unittest.main()
