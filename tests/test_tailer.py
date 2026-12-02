"""Phase 2 unit tests — inode-aware tailer and S1 file-effect detection."""
import os

from agent.tailer import Tailer, TailState


class Sink:
    def __init__(self):
        self.lines, self.receipts, self.seq = [], [], 0

    def line(self, src, text):
        self.seq += 1
        self.lines.append((self.seq, src, text))
        return self.seq

    def receipt(self, kind, detail):
        self.receipts.append((kind, detail))


def mk(tmp_path):
    p = tmp_path / "app.log"
    sink = Sink()
    t = Tailer(TailState(path=str(p), src="app"), sink.line, sink.receipt)
    return p, sink, t


def write(p, text, mode="a"):
    with open(p, mode, newline="\n") as f:
        f.write(text)


def test_reads_complete_lines_only_and_tracks_generation(tmp_path):
    p, sink, t = mk(tmp_path)
    write(p, "one\ntwo\npart")
    t.poll()
    assert [l[2] for l in sink.lines] == ["one", "two"]
    write(p, "ial\nthree\n")
    t.poll()
    assert [l[2] for l in sink.lines] == ["one", "two", "partial", "three"]
    assert t.s.gen_first_seq == 1 and t.s.last_seq == 4
    assert sink.receipts == []


def test_truncate_emits_log_truncate_with_range(tmp_path):
    p, sink, t = mk(tmp_path)
    write(p, "a\nb\nc\n")
    t.poll()
    with open(p, "r+") as f:
        f.truncate(0)
    t.poll()
    kind, d = sink.receipts[-1]
    assert kind == "LOG_TRUNCATE" and d["gen_first_seq"] == 1 and d["last_sealed_seq"] == 3
    write(p, "d\n")
    t.poll()
    assert sink.lines[-1][2] == "d" and t.s.gen_first_seq == 4


def test_sed_style_replace_emits_log_edit_and_does_not_reseal(tmp_path):
    p, sink, t = mk(tmp_path)
    write(p, "x 203.0.113.9 bad\ngood\nx 203.0.113.9 bad2\nmore\n")
    t.poll()
    n = len(sink.lines)
    tmp = tmp_path / "sedXYZ"
    write(tmp, "good\nmore\n", "w")
    os.replace(tmp, p)  # what `sed -i` does: new inode renamed over the path
    t.poll()
    assert sink.receipts[-1][0] == "LOG_EDIT" and sink.receipts[-1][1]["event"] == "REPLACED"
    assert len(sink.lines) == n  # pre-existing (doctored) content is never sealed as new
    write(p, "new line\n")
    t.poll()
    assert sink.lines[-1][2] == "new line"


def test_in_place_modification_detected(tmp_path):
    p, sink, t = mk(tmp_path)
    write(p, "alpha\nbeta\n")
    t.poll()
    with open(p, "r+b") as f:
        f.write(b"ALPHA")
    t.poll()
    assert sink.receipts[-1][0] == "LOG_EDIT" and sink.receipts[-1][1]["event"] == "MODIFIED_IN_PLACE"


def test_delete_then_recreate(tmp_path):
    p, sink, t = mk(tmp_path)
    write(p, "a\n")
    t.poll()
    os.remove(p)
    t.poll()
    t.poll()  # only one receipt per deletion
    assert [k for k, _ in sink.receipts] == ["LOG_DELETE"]
    write(p, "after\n")
    t.poll()
    assert sink.lines[-1][2] == "after"


def test_delete_with_instant_recreate_is_still_a_delete(tmp_path):
    """Race: the writer recreates the file before the tailer polls. Must be LOG_DELETE, not an edit."""
    p, sink, t = mk(tmp_path)
    write(p, "".join(f"line {i} with some padding text\n" for i in range(50)))
    t.poll()
    os.remove(p)
    write(p, "fresh line\n", "w")  # recreated immediately — tailer never saw it missing
    t.poll()
    assert sink.receipts[-1][0] == "LOG_DELETE"
    assert sink.lines[-1][2] == "fresh line"  # the new file is sealed from its start


def test_inotify_unlink_hint_marks_delete(tmp_path):
    p, sink, t = mk(tmp_path)
    write(p, "a\nb\n")
    t.poll()
    t.hint_deleted()  # S1 saw the unlink
    os.remove(p)
    write(p, "a\nb\nc\n", "w")  # even a same-size recreation is a deletion when inotify says so
    t.poll()
    assert sink.receipts[-1][0] == "LOG_DELETE"


def test_sed_style_replace_keeps_most_content_is_edit(tmp_path):
    p, sink, t = mk(tmp_path)
    write(p, "".join(f"keep {i}\n" for i in range(40)) + "x 203.0.113.9 bad\n")
    t.poll()
    tmp = tmp_path / "sedABC"
    write(tmp, "".join(f"keep {i}\n" for i in range(40)), "w")
    os.replace(tmp, p)
    t.poll()
    assert sink.receipts[-1][0] == "LOG_EDIT"


def test_with_inotify_a_small_regenerated_file_is_an_edit_not_a_delete(tmp_path):
    """a09: a plausible fake log renamed onto the path (no unlink event) must stay LOG_EDIT even if tiny."""
    import time as _t
    p = tmp_path / "app.log"
    sink = Sink()
    t = Tailer(TailState(path=str(p), src="app"), sink.line, sink.receipt, s1_active=True)
    write(p, "".join(f"real line {i} ............\n" for i in range(200)))
    t.poll()
    tmp = tmp_path / "regen"
    write(tmp, "fake 1\nfake 2\n", "w")
    os.replace(tmp, p)
    t.poll()                     # waits for the inotify verdict
    assert not sink.receipts
    _t.sleep(0.45)
    t.poll()
    assert sink.receipts[-1][0] == "LOG_EDIT"


def test_with_inotify_unlink_then_recreate_is_a_delete(tmp_path):
    p = tmp_path / "auth.log"
    sink = Sink()
    t = Tailer(TailState(path=str(p), src="auth"), sink.line, sink.receipt, s1_active=True)
    write(p, "".join(f"auth {i}\n" for i in range(50)))
    t.poll()
    os.remove(p)
    write(p, "new\n", "w")
    t.hint_deleted()             # S1 saw IN_DELETE for this path
    t.poll()
    assert sink.receipts[-1][0] == "LOG_DELETE"


def test_rotation_is_maintenance_and_drains_old_inode(tmp_path):
    p, sink, t = mk(tmp_path)
    write(p, "1\n2\n")
    t.poll()
    write(p, "3\n")  # written but not yet read when logrotate runs
    os.replace(p, str(p) + ".1")
    write(p, "4\n", "w")
    t.poll()
    assert sink.receipts[-1][0] == "MAINTENANCE"
    t.poll()
    assert [l[2] for l in sink.lines] == ["1", "2", "3", "4"]
