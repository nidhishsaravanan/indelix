"""S1 file-effect sensor (inotify) for paths that are not tailed line-by-line:
the agent's own store, /etc/ld.so.preload (snoopy), shell history, and any other file in log dirs.

Bursts (e.g. `rm -rf /var/lib/indelix/*` deleting thousands of files) are aggregated into ONE
receipt per directory per 150 ms window, so the agent never floods or stalls.
Linux only; on other platforms the sensor is a no-op (the tailer still detects effects on logs).
"""
from __future__ import annotations

import logging
import os
import threading
import time
from typing import Callable

log = logging.getLogger("indelix.s1")

try:
    from inotify_simple import INotify, flags
except Exception:  # pragma: no cover - non-Linux dev machines
    INotify = None
    flags = None

WINDOW = 0.15


class S1Sensor(threading.Thread):
    def __init__(self, watch: list[str], ignore_paths: set[str], emit: Callable[[str, dict], None],
                 on_tailed_unlink: Callable[[str], None] | None = None):
        super().__init__(name="s1-sensor", daemon=True)
        self.on_tailed_unlink = on_tailed_unlink  # tells the tailer "this exact file was unlinked"
        self.watch = [w for w in watch if w]
        self.ignore = ignore_paths  # files handled by the tailer
        self.emit = emit
        self.wds: dict[int, str] = {}
        self.pending: dict[tuple[str, str], dict] = {}
        self.enabled = INotify is not None

    def _kind_for(self, path: str, op: str) -> str | None:
        if path == "/etc/ld.so.preload" or path.startswith("/etc/snoopy") or path.startswith("/etc/rsyslog"):
            return "SENSOR_DISABLE"
        base = os.path.basename(path)
        if base in (".bash_history", ".zsh_history"):
            return "HISTORY_CLEAR"
        if path.startswith("/etc/"):
            return None  # other /etc churn is not evidence-relevant
        if op in ("DELETE", "MOVED_FROM", "DELETE_SELF"):
            return "LOG_DELETE"
        if op == "TRUNCATE":
            return "LOG_TRUNCATE"
        return None

    def _ensure_watches(self, ino) -> None:
        watched = set(self.wds.values())
        mask = (flags.DELETE | flags.MOVED_FROM | flags.DELETE_SELF | flags.MODIFY | flags.CLOSE_WRITE
                | flags.ATTRIB | flags.MOVED_TO | flags.CREATE)
        for d in self.watch:
            if d not in watched and os.path.isdir(d):
                try:
                    self.wds[ino.add_watch(d, mask)] = d
                except OSError:
                    pass

    def _queue(self, kind: str, directory: str, name: str, op: str) -> None:
        key = (kind, directory)
        p = self.pending.setdefault(key, {"first": time.time(), "names": [], "ops": set()})
        p["ops"].add(op)
        if len(p["names"]) < 2000:
            p["names"].append(name)

    def _flush(self, force: bool = False) -> None:
        now = time.time()
        for key in list(self.pending):
            p = self.pending[key]
            if force or now - p["first"] >= WINDOW:
                kind, directory = key
                names = p["names"]
                detail = {"event": "IN_" + "|".join(sorted(p["ops"])), "path": directory if len(names) != 1 else os.path.join(directory, names[0]),
                          "files": len(names), "sample": names[:6], "sensor": "S1-inotify"}
                self.emit(kind, detail)
                del self.pending[key]

    def run(self) -> None:
        if not self.enabled:
            log.warning("inotify unavailable — S1 directory sensor disabled (tailer still detects log effects)")
            return
        ino = INotify()
        sizes: dict[str, int] = {}
        last_check = 0.0
        while True:
            if time.time() - last_check > 1:
                self._ensure_watches(ino)
                last_check = time.time()
            try:
                events = ino.read(timeout=50)
            except OSError:
                events = []
            # A rename inside watched dirs (MOVED_FROM + MOVED_TO with the same cookie) is not a deletion —
            # e.g. `sed -i` writes a temp file and renames it over the log; the tailer records that as LOG_EDIT.
            renamed = {ev.cookie for ev in events if ev.mask & flags.MOVED_TO and ev.cookie}
            for ev in events:
                if ev.mask & flags.MOVED_FROM and ev.cookie in renamed:
                    continue
                directory = self.wds.get(ev.wd)
                if directory is None:
                    continue
                if ev.mask & flags.IGNORED:
                    self.wds.pop(ev.wd, None)
                    continue
                name = ev.name or ""
                path = os.path.join(directory, name) if name else directory
                if path in self.ignore:
                    # tailed files: the tailer emits the receipt; we only hand it the unlink signal
                    if ev.mask & flags.DELETE and self.on_tailed_unlink:
                        self.on_tailed_unlink(path)
                    continue
                if name.startswith(".tmp") or name.endswith(".tmp") or name.startswith(".state"):
                    continue
                op = None
                if ev.mask & flags.DELETE_SELF:
                    op = "DELETE_SELF"
                elif ev.mask & flags.DELETE:
                    op = "DELETE"
                elif ev.mask & flags.MOVED_FROM:
                    op = "MOVED_FROM"
                elif ev.mask & (flags.MODIFY | flags.CLOSE_WRITE | flags.MOVED_TO | flags.ATTRIB | flags.CREATE):
                    kind = self._kind_for(path, "MODIFY")
                    if kind == "SENSOR_DISABLE":
                        self._queue(kind, directory, name, "MODIFY")
                    elif kind == "HISTORY_CLEAR":
                        try:
                            sz = os.path.getsize(path)
                        except OSError:
                            sz = 0
                        if sz < sizes.get(path, 0) or sz == 0:
                            self._queue(kind, directory, name, "TRUNCATE")
                        sizes[path] = sz
                    continue
                kind = self._kind_for(path, op)
                if kind:
                    self._queue(kind, directory, name or os.path.basename(directory), op)
            self._flush()
