from __future__ import annotations

"""Baseline smoke tests for starter/engine.py (must remain 100% PASS)."""

import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest

import engine


HERE = Path(__file__).resolve().parent


class TestBaselineTeachingKernel(unittest.TestCase):
    def test_01_cli_and_sample_immutability(self) -> None:
        sample_path = HERE / "sample.json"
        raw = sample_path.read_text(encoding="utf-8")
        workload = json.loads(raw)
        before = copy.deepcopy(workload)

        api_out = engine.run(workload)
        self.assertEqual(workload, before)

        proc = subprocess.run(
            [sys.executable, str(HERE / "engine.py"), str(sample_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        cli_out = json.loads(proc.stdout)
        self.assertEqual(cli_out, api_out)
        self.assertEqual(sample_path.read_text(encoding="utf-8"), raw)
        self.assertEqual(api_out["results"][-1]["status"], "EXITED")
        self.assertEqual(api_out["results"][-1]["reaped_pid"], 2)
        self.assertEqual(api_out["ttys"]["tty0"]["output_log"], ["ack:hello\n"])

    def test_02_boot_init_and_basic_fork_exec_exit_wait(self) -> None:
        out = engine.run(
            {
                "ttys": ["tty0"],
                "ops": [
                    {"op": "fork", "pid": 1},
                    {"op": "exec", "pid": 2, "program": "sh"},
                    {"op": "exit", "pid": 2, "code": 7},
                    {"op": "waitpid", "caller": 1, "target": -1, "options": []},
                ],
            }
        )
        self.assertTrue(all(r["ok"] for r in out["results"]))
        self.assertEqual(out["results"][0]["child_pid"], 2)
        self.assertEqual(out["results"][3]["reaped_pid"], 2)
        self.assertEqual(out["results"][3]["status"], "EXITED")
        self.assertEqual(out["results"][3]["exit_code"], 7)
        self.assertEqual(list(out["procs"].keys()), ["1"])
        self.assertEqual(out["procs"]["1"]["program"], "init")

    def test_03_waitpid_wnohang_eagain_and_echild(self) -> None:
        out = engine.run(
            {
                "ops": [
                    {"op": "waitpid", "caller": 1, "target": -1, "options": []},
                    {"op": "fork", "pid": 1},
                    {"op": "waitpid", "caller": 1, "target": -1, "options": ["WNOHANG"]},
                    {"op": "waitpid", "caller": 1, "target": -1, "options": []},
                    {"op": "exit", "pid": 2, "code": 0},
                    {"op": "waitpid", "caller": 1, "target": 2, "options": ["WNOHANG"]},
                    {"op": "waitpid", "caller": 1, "target": -1, "options": ["WNOHANG"]},
                ]
            }
        )
        r = out["results"]
        self.assertFalse(r[0]["ok"])
        self.assertEqual(r[0]["errno"], "ECHILD")
        self.assertTrue(r[2]["ok"])
        self.assertEqual(r[2]["reaped_pid"], 0)
        self.assertEqual(r[2]["status"], "NONE")
        self.assertFalse(r[3]["ok"])
        self.assertEqual(r[3]["errno"], "EAGAIN")
        self.assertTrue(r[5]["ok"])
        self.assertEqual(r[5]["reaped_pid"], 2)
        self.assertFalse(r[6]["ok"])
        self.assertEqual(r[6]["errno"], "ECHILD")

    def test_04_waitpid_specific_pid_and_ascending_reap_order(self) -> None:
        out = engine.run(
            {
                "ops": [
                    {"op": "fork", "pid": 1},
                    {"op": "fork", "pid": 1},
                    {"op": "exit", "pid": 3, "code": 30},
                    {"op": "exit", "pid": 2, "code": 20},
                    {"op": "waitpid", "caller": 1, "target": 3, "options": []},
                    {"op": "waitpid", "caller": 1, "target": -1, "options": []},
                ]
            }
        )
        r = out["results"]
        self.assertEqual(r[4]["reaped_pid"], 3)
        self.assertEqual(r[4]["exit_code"], 30)
        self.assertEqual(r[5]["reaped_pid"], 2)
        self.assertEqual(r[5]["exit_code"], 20)
        self.assertNotIn("2", out["procs"])
        self.assertNotIn("3", out["procs"])

    def test_05_reparent_to_init_and_init_cannot_exit(self) -> None:
        out = engine.run(
            {
                "ops": [
                    {"op": "exit", "pid": 1, "code": 0},
                    {"op": "fork", "pid": 1},
                    {"op": "fork", "pid": 2},
                    {"op": "exit", "pid": 2, "code": 0},
                ]
            }
        )
        r = out["results"]
        self.assertFalse(r[0]["ok"])
        self.assertEqual(r[0]["errno"], "EPERM")
        self.assertEqual(out["procs"]["3"]["ppid"], 1)
        self.assertEqual(out["procs"]["2"]["state"], "ZOMBIE")
        self.assertIn(
            {"event": "proc_reparented", "pid": 3, "old_ppid": 2, "new_ppid": 1},
            out["events"],
        )

    def test_06_multi_tty_feed_read_write_and_empty_read(self) -> None:
        out = engine.run(
            {
                "ttys": ["tty0", "tty1"],
                "ops": [
                    {"op": "fork", "pid": 1},
                    {"op": "tty_read", "pid": 2, "tty": "tty0"},
                    {"op": "tty_feed", "tty": "tty0", "data": "line1"},
                    {"op": "tty_feed", "tty": "tty1", "data": "line2"},
                    {"op": "tty_read", "pid": 2, "tty": "tty0"},
                    {"op": "tty_write", "pid": 2, "tty": "tty1", "data": "out1"},
                    {"op": "tty_read", "pid": 2, "tty": "tty9"},
                ],
            }
        )
        r = out["results"]
        self.assertEqual(r[1]["data"], "")
        self.assertEqual(r[4]["data"], "line1")
        self.assertEqual(r[5]["bytes"], 4)
        self.assertFalse(r[6]["ok"])
        self.assertEqual(r[6]["errno"], "ENOTTY")
        self.assertEqual(out["ttys"]["tty0"]["input_queue"], [])
        self.assertEqual(out["ttys"]["tty1"]["input_queue"], ["line2"])
        self.assertEqual(out["ttys"]["tty1"]["output_log"], ["out1"])

    def test_07_exec_resets_caught_preserves_ignored_signal_disposition(self) -> None:
        out = engine.run(
            {
                "ops": [
                    {"op": "fork", "pid": 1},
                    {"op": "sigaction", "pid": 2, "signal": "SIGINT", "disposition": "CATCH"},
                    {"op": "sigaction", "pid": 2, "signal": "SIGTERM", "disposition": "SIG_IGN"},
                    {"op": "exec", "pid": 2, "program": "worker"},
                ]
            }
        )
        p2 = out["procs"]["2"]
        self.assertTrue(p2["execed"])
        self.assertEqual(p2["program"], "worker")
        self.assertNotIn("SIGINT", p2["sig_dispositions"])
        self.assertEqual(p2["sig_dispositions"].get("SIGTERM"), "SIG_IGN")

    def test_08_basic_kill_sigkill_and_reap(self) -> None:
        out = engine.run(
            {
                "ops": [
                    {"op": "fork", "pid": 1},
                    {"op": "kill", "caller": 1, "target": 2, "signal": "SIGKILL"},
                    {"op": "waitpid", "caller": 1, "target": 2, "options": []},
                ]
            }
        )
        r = out["results"]
        self.assertTrue(r[1]["ok"])
        self.assertEqual(r[1]["targets"], [2])
        self.assertTrue(r[2]["ok"])
        self.assertEqual(r[2]["status"], "SIGNALED")
        self.assertEqual(r[2]["signal"], "SIGKILL")
        self.assertIsNone(r[2]["exit_code"])


if __name__ == "__main__":
    unittest.main()
