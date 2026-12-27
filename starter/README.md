# Starter Workspace — `os-tty-session-pgrp-22589`

This workspace contains the starter teaching-kernel simulator (`engine.py`), baseline smoke tests (`test_base.py`), and a sample workload (`sample.json`).

## Quick Commands
```bash
python3 -m unittest -v test_base.py
python3 engine.py sample.json
```

## Task Summary
Implement full POSIX terminal session (`setsid`), process group (`setpgid`), controlling terminal (`TIOCSCTTY`), foreground job switching (`tcsetpgrp`/`tcgetpgrp`), background job control (`SIGTTIN`/`SIGTTOU` + `TOSTOP`), orphaned process group detection (`SIGHUP` + `SIGCONT`), and signal/`waitpid(WUNTRACED|WCONTINUED)` state machine semantics inside `engine.py` (pure Python 3.9+ standard library only, zero host OS process/pty calls).

See `../task.md` for the complete specification.
