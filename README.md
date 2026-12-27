# `os-tty-session-pgrp-22589` — In-Memory POSIX Teaching-Kernel Simulator

ClawHunt B6 Feature Implementation Benchmark (Order `#22589` · OS Kernel · Expert).

## Overview
Implements and evaluates a pure in-memory POSIX teaching-kernel simulator covering:
1. **Terminal Sessions (`setsid`) & Process Groups (`setpgid`)** — leader/collision `EPERM`, `0`-aliases, post-`exec` child `EACCES`, cross-session/leader/invalid-pgrp `EPERM`, non-child `ESRCH`.
2. **Controlling TTY (`TIOCSCTTY`) & Foreground Switching (`tcsetpgrp`/`tcgetpgrp`)** — free-TTY acquisition, steal denial, session-leader exit hangup (`SIGHUP` + `SIGCONT` to stopped fg pgrp), and background `SIGTTOU` / shell-reclaim semantics.
3. **Terminal Job-Control Signals (`SIGINT`/`SIGTSTP`/`SIGQUIT`, `SIGTTIN`, `SIGTTOU` + `TOSTOP`)** — foreground pgrp keyboard broadcasts and exact POSIX background read-vs-write asymmetry (`EIO` on ignored/blocked/orphaned read vs allowed write on ignored/blocked `SIGTTOU` with `TOSTOP`).
4. **Orphaned Process Group Semantics (`SIGHUP` + `SIGCONT`)** — formal POSIX §3.264 predicate, newly-orphaned stopped pgrp detection across `exit`, fatal signals, `setpgid`, `setsid`, and multi-level cascading chains, plus `SIG_DFL` TTY-stop discard in orphaned groups.
5. **Signal & `waitpid(WUNTRACED|WCONTINUED)` State Machine** — `SIGCONT` unblockable/unignorable resume & pending-stop clearing, `STOPPED` deferral of non-`SIGKILL` signals, reparenting to PID 1, and one-shot wait events with pgrp target filters (`0`, `-pgid`).

## Repository Layout
```text
os-tty-session-pgrp-22589/
├── README.md                  # Benchmark overview
├── task.md                    # Complete task specification
├── instruction.md             # Identical Harbor instruction copy of task.md
├── task.toml                  # Harbor benchmark metadata & verifier config
├── ENVIRONMENT.md             # Local & container runtime documentation
├── RUBRIC.md                  # 60-pt automated + 40-pt structured review rubric
├── BLOCKING.md                # Hard blocking gates (B0–B4)
├── SOURCES.md                 # Provenance, MIT + unrestricted AI training/eval grant
├── verify.py                  # Self-contained offline verifier (--all/--candidate/--case/--list/--json)
├── environment/Dockerfile     # python:3.12-slim Harbor environment
├── starter/                   # Candidate starting workspace (8/8 baseline tests pass)
├── solution/                  # Reference solution, 20 unit tests, answer.patch, solve.sh, review.json
└── tests/                     # 100% independent POSIX oracle, 42 hidden cases, mutation, runner, test.sh
```

## Quick Verification
```bash
# List all 42 hidden cases
python3 verify.py --list

# Run full offline self-verification (starter, solution, mutant, and trial if present)
python3 verify.py --all --skip-frozen

# Evaluate a specific candidate workspace with strict B4 scope checks
python3 verify.py --candidate ./starter --skip-frozen
```
