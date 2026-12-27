# Environment Specification (`os-tty-session-pgrp-22589`)

## Runtime Requirements
- **Python**: `>= 3.9` (verified on macOS Python 3.9.6 and Linux `python:3.12-slim`)
- **Dependencies**: **Python standard library only** (`0` third-party packages)
- **Simulation Isolation**: 100% pure in-memory simulation — zero host OS `os.fork`, `os.setsid`, `os.setpgid`, `os.tcsetpgrp`, `os.kill`, `pty`, `termios`, or `fcntl` calls; runs identically on macOS and Linux.
- **Assertions**: Must run without `-O` (`__debug__` enabled).

## Local Execution
```bash
# Run baseline smoke tests inside starter workspace
cd starter
python3 -m unittest -v test_base.py
python3 engine.py sample.json

# Run self-contained offline verifier from repository root (no Docker required)
cd ..
python3 verify.py --list
python3 verify.py --all --skip-frozen
python3 verify.py --all --skip-frozen --json
python3 verify.py --candidate ./solution --skip-frozen
```

## Harbor Container Build & Run
```bash
docker build -f environment/Dockerfile -t os-tty-session-pgrp-22589 .
docker run --rm os-tty-session-pgrp-22589
```
The container copies `starter/` into `/workspace` and sets `WORKDIR /workspace`. Harbor invokes `solution/solve.sh /workspace` for the reference pass and `tests/test.sh /workspace` to evaluate a candidate workspace.
