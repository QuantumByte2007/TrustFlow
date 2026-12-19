"""The operator's shell (manual mode): bash on a real terminal, bridged to the console stream, and recorded.

Core runs `docker exec -i <box> trustflow-sandbox shell`. Its stdin and stdout are pipes, so this process gives
bash a pseudo-terminal of its own and copies bytes both ways: completion, colours, full-screen programs (vim,
less, top) and Ctrl-C work as in any terminal. The browser's terminal size arrives in-band, as
`ESC ] tf;resize;<cols>;<rows> BEL`; it is applied to the pseudo-terminal and never reaches bash.

Everything bash prints is also written to the session's recording, an asciicast v2 file (asciinema's format) in
<work>/recordings/, so the whole session can be replayed. Keystrokes are not recorded: the terminal echoes what
is typed anyway, and a password typed at a prompt is not echoed, so it stays out of the recording.
"""
from __future__ import annotations

import codecs
import json
import os
import re
import select
import signal
import struct
import sys
import time
from pathlib import Path

RESIZE = re.compile(rb"\x1b\]tf;resize;(\d{1,4});(\d{1,4})\x07")
PREFIX = b"\x1b]tf;"
DEFAULT_SIZE = (120, 32)


def split_controls(buf: bytes) -> tuple[bytes, list[tuple[int, int]], bytes]:
    """Input from the browser -> (bytes for bash, resizes, an unfinished control sequence kept for the next read)."""
    sizes = [(int(c), int(r)) for c, r in RESIZE.findall(buf)]
    data = RESIZE.sub(b"", buf)
    keep = b""
    start = data.rfind(PREFIX)
    if start != -1 and b"\x07" not in data[start:] and len(data) - start < 32:
        data, keep = data[:start], data[start:]          # a resize cut in two by the pipe: wait for the rest
    else:                                                # or just its first bytes (not a lone Esc: vim needs it now)
        for n in range(len(PREFIX) - 1, 2, -1):
            if data.endswith(PREFIX[:n]):
                data, keep = data[:-n], data[-n:]
                break
    return data, sizes, keep


class Recorder:
    """asciicast v2: a JSON header line, then [seconds, "o", text] for output and [seconds, "r", "COLSxROWS"]."""

    def __init__(self, path: Path, size: tuple[int, int], title: str):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.f = path.open("a", encoding="utf-8")
        self.t0 = time.monotonic()
        self.decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._line({"version": 2, "width": size[0], "height": size[1], "timestamp": int(time.time()),
                    "title": title, "env": {"SHELL": "/bin/bash", "TERM": "xterm-256color"}})

    def _line(self, obj) -> None:
        self.f.write(json.dumps(obj, ensure_ascii=False) + "\n")
        self.f.flush()

    def output(self, data: bytes) -> None:
        text = self.decoder.decode(data)
        if text:
            self._line([round(time.monotonic() - self.t0, 4), "o", text])

    def resize(self, cols: int, rows: int) -> None:
        self._line([round(time.monotonic() - self.t0, 4), "r", f"{cols}x{rows}"])

    def close(self) -> None:
        self.f.close()


def next_recording(work_dir: Path, session_id: str) -> Path:
    d = work_dir / "recordings"
    n = len(list(d.glob(f"{session_id}-*.cast"))) + 1 if d.is_dir() else 1
    return d / f"{session_id}-{n:03d}.cast"


def _set_size(fd: int, cols: int, rows: int) -> None:
    import fcntl
    import termios
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


def run(session_id: str, work_dir: Path, *, argv: list[str] | None = None, stdin_fd: int = 0,
        stdout=None) -> int:
    """Bridge until bash exits (or the browser goes away: stdin ends). Returns bash's exit status."""
    import pty

    out = stdout or sys.stdout.buffer
    env = {**os.environ, "TERM": "xterm-256color", "SHELL": "/bin/bash", "TRUSTFLOW_SESSION": session_id}
    pid, master = pty.fork()
    if pid == 0:                                         # the child: bash, on the pseudo-terminal
        os.execvpe((argv or ["bash"])[0], argv or ["bash", "-l"], env)
    _set_size(master, *DEFAULT_SIZE)
    rec = Recorder(next_recording(work_dir, session_id), DEFAULT_SIZE, f"session {session_id}")
    keep = b""
    try:
        while True:
            try:
                ready, _, _ = select.select([stdin_fd, master], [], [])
            except InterruptedError:
                continue
            if master in ready:
                try:
                    data = os.read(master, 65536)
                except OSError:                          # EIO: bash is gone
                    data = b""
                if not data:
                    break
                out.write(data)
                out.flush()
                rec.output(data)
            if stdin_fd in ready:
                chunk = os.read(stdin_fd, 65536)
                if not chunk:                            # the browser side closed: hang up on bash
                    os.kill(pid, signal.SIGHUP)
                    break
                data, sizes, keep = split_controls(keep + chunk)
                for cols, rows in sizes:
                    _set_size(master, cols, rows)        # the kernel tells bash (SIGWINCH)
                    rec.resize(cols, rows)
                if data:
                    os.write(master, data)
    finally:
        rec.close()
        try:
            os.close(master)
        except OSError:
            pass
    try:
        _, status = os.waitpid(pid, 0)
        return os.waitstatus_to_exitcode(status)
    except ChildProcessError:
        return 0
