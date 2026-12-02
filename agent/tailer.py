"""Inode-aware log tailer with built-in file-effect detection (part of sensor S1).

Per tailed file we keep (inode, offset, H(last ≤4 KB before offset)). Every poll detects:
  * file gone                          → LOG_DELETE
  * same inode, size < offset           → LOG_TRUNCATE
  * same inode, sealed prefix changed   → LOG_EDIT (in-place rewrite)
  * new inode, old one at <path>.1      → rotation (MAINTENANCE); finish the old inode first
  * new inode, sealed content not kept  → LOG_EDIT (e.g. `sed -i` writes a new file and renames it)
Sealing is per line read, so rotation never changes an anchored root.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from typing import Callable

TAIL_WINDOW = 4096
MAX_READ = 1 << 20
VERDICT_WAIT = 0.4  # seconds to wait for the inotify verdict on an identity change


@dataclass
class TailState:
    path: str
    src: str
    inode: int | None = None
    offset: int = 0
    digest: str = ""
    last_seq: int | None = None
    gen_first_seq: int | None = None  # first seq sealed from the current file generation (inode)
    missing: bool = False
    partial: bytes = field(default=b"", repr=False)

    def to_json(self) -> dict:
        return {"path": self.path, "src": self.src, "inode": self.inode, "offset": self.offset,
                "digest": self.digest, "last_seq": self.last_seq, "gen_first_seq": self.gen_first_seq, "missing": self.missing}

    @classmethod
    def from_json(cls, d: dict) -> "TailState":
        return cls(**{k: d.get(k) for k in ("path", "src", "inode", "offset", "digest", "last_seq", "gen_first_seq", "missing") if k in d})


def _window_digest(f, end: int) -> str:
    start = max(0, end - TAIL_WINDOW)
    f.seek(start)
    return hashlib.sha256(f.read(end - start)).hexdigest()


class Tailer:
    """Polls one file. `emit_line(src, line_text)` returns the seq assigned; `emit_receipt(kind, detail)` records S1 effects."""

    def __init__(self, state: TailState, emit_line: Callable[[str, str], int], emit_receipt: Callable[[str, dict], None],
                 start_at_end: bool = False, s1_active: bool = False):
        self.s = state
        self.emit_line = emit_line
        self.emit_receipt = emit_receipt
        self.start_at_end = start_at_end
        self.s1_active = s1_active  # an inotify sensor watches this file's directory and will report unlinks
        self.change_seen = None
        self.deleted_hint = 0.0  # set by the S1 inotify sensor when it sees this path unlinked
        self.fh = None  # pinned handle on the current inode (POSIX)

    def hint_deleted(self) -> None:
        self.deleted_hint = time.time()

    def _awaiting_verdict(self) -> bool:
        """With inotify active, wait up to VERDICT_WAIT for an unlink hint before classifying an identity change."""
        if not self.s1_active or time.time() - self.deleted_hint < 3:
            self.change_seen = None
            return False
        if self.change_seen is None:
            self.change_seen = time.time()
        if time.time() - self.change_seen < VERDICT_WAIT:
            return True
        self.change_seen = None
        return False

    def _was_deleted(self, st) -> bool:
        if time.time() - self.deleted_hint < 3:
            return True  # the kernel told us: this path was unlinked
        # No inotify (e.g. non-Linux): fall back to "the replacement is a tiny fraction of what was sealed".
        return not self.s1_active and self.s.offset > 0 and st.st_size < self.s.offset / 10

    # ───────── helpers ─────────
    def _effect(self, kind: str, event: str, **kw) -> None:
        detail = {"event": event, "path": self.s.path, "src": self.s.src, "inode": self.s.inode, "size": self.s.offset,
                  "gen_first_seq": self.s.gen_first_seq, "last_sealed_seq": self.s.last_seq, "sensor": "S1-tailer", **kw}
        self.emit_receipt(kind, detail)

    def poll(self) -> None:
        self._poll()
        self._pin()

    def _pin(self) -> None:
        """Keep the tailed inode open (like `tail -F`). While we hold it, the kernel cannot hand the same inode
        number to a recreated file — so `rm log; <writer recreates log>` always shows up as a NEW file.
        POSIX only: on Windows an open handle would block the deletion itself."""
        if os.name != "posix" or self.s.inode is None:
            return
        if self.fh is not None:
            try:
                if os.fstat(self.fh.fileno()).st_ino == self.s.inode:
                    return
            except OSError:
                pass
            self.fh.close()
            self.fh = None
        try:
            f = open(self.s.path, "rb")
            if os.fstat(f.fileno()).st_ino == self.s.inode:
                self.fh = f
            else:
                f.close()
        except OSError:
            self.fh = None

    def _poll(self) -> None:
        s = self.s
        try:
            st = os.stat(s.path)
        except FileNotFoundError:
            if s.inode is not None and not s.missing:
                s.missing = True
                self.deleted_hint = 0.0
                self._effect("LOG_DELETE", "DELETED")
            return
        except OSError:
            return

        if s.inode is None:  # first sight of this file
            s.inode, s.missing = st.st_ino, False
            if self.start_at_end:
                s.offset = st.st_size
                with open(s.path, "rb") as f:
                    s.digest = _window_digest(f, s.offset)
        elif s.missing:  # recreated after a deletion that was already receipted
            s.inode, s.offset, s.digest, s.missing, s.partial = st.st_ino, 0, "", False, b""
            s.gen_first_seq = None
        elif st.st_ino != s.inode:
            rotated = s.path + ".1"
            try:
                rot_ino = os.stat(rotated).st_ino
            except OSError:
                rot_ino = None
            if rot_ino == s.inode:
                # Rotation: finish the old inode, then follow the new path.
                self._drain(rotated)
                self._effect("MAINTENANCE", "ROTATED", new_inode=st.st_ino, rotated_to=rotated)
                s.inode, s.offset, s.digest, s.partial = st.st_ino, 0, "", b""
                s.gen_first_seq = None
            elif self._awaiting_verdict():
                return  # new identity at this path: give the inotify sensor a moment to say "unlinked" vs "renamed onto"
            elif self._was_deleted(st):
                # rm + the writer recreated the file before we polled. (sed -i / a regenerated file are renames
                # ONTO the path — inotify reports MOVED_TO, not DELETE — and fall through to LOG_EDIT below.)
                self._effect("LOG_DELETE", "DELETED", new_inode=st.st_ino, note="file deleted (writer recreated it)")
                s.inode, s.offset, s.digest, s.partial = st.st_ino, 0, "", b""
                s.gen_first_seq = None
                self.deleted_hint = 0.0
            else:
                kept = False
                if st.st_size >= s.offset and s.offset > 0:
                    try:
                        with open(s.path, "rb") as f:
                            kept = _window_digest(f, s.offset) == s.digest
                    except OSError:
                        pass
                if not kept:
                    self._effect("LOG_EDIT", "REPLACED", new_inode=st.st_ino, new_size=st.st_size,
                                 note="file replaced; previously sealed content changed (e.g. sed -i)")
                    s.offset = st.st_size  # never re-seal pre-existing (possibly doctored) content as new
                    s.partial = b""
                    s.gen_first_seq = None
                s.inode = st.st_ino
                try:
                    with open(s.path, "rb") as f:
                        s.digest = _window_digest(f, s.offset)
                except OSError:
                    pass
                return
        else:
            if st.st_size < s.offset:
                self._effect("LOG_TRUNCATE", "TRUNCATED", new_size=st.st_size)
                s.offset, s.partial = st.st_size, b""
                s.gen_first_seq = None
                try:
                    with open(s.path, "rb") as f:
                        s.digest = _window_digest(f, s.offset)
                except OSError:
                    pass
                return
            if s.offset > 0 and s.digest:
                try:
                    with open(s.path, "rb") as f:
                        if _window_digest(f, s.offset) != s.digest:
                            self._effect("LOG_EDIT", "MODIFIED_IN_PLACE", note="sealed region rewritten")
                            s.digest = _window_digest(f, s.offset)
                except OSError:
                    return
        self._drain(s.path)

    def _drain(self, path: str) -> None:
        s = self.s
        try:
            with open(path, "rb") as f:
                size = os.fstat(f.fileno()).st_size
                if size <= s.offset:
                    return
                f.seek(s.offset)
                data = f.read(min(size - s.offset, MAX_READ))
                cut = data.rfind(b"\n")
                if cut < 0:
                    return  # no complete line yet
                chunk = data[: cut + 1]
                for raw in chunk.split(b"\n")[:-1]:
                    text = raw.decode("utf-8", "replace").rstrip("\r")
                    if text:
                        s.last_seq = self.emit_line(s.src, text)
                        if s.gen_first_seq is None:
                            s.gen_first_seq = s.last_seq
                s.offset += len(chunk)
                s.digest = _window_digest(f, s.offset)
        except OSError:
            return


def receipt_line(detail: dict) -> str:
    return json.dumps(detail, sort_keys=True, separators=(",", ":"))
