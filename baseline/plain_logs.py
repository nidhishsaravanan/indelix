"""B0 — plain logs, no protection at all (README §16). Also the shared verdict shape for every baseline."""
from __future__ import annotations

from .world import Host


def verdict(**kw) -> dict:
    return {"detect": False, "locate": False, "attribute": False, "recover": False, "located": set(), "notes": [], **kw}


class B0Plain:
    name = "B0"

    def start(self, host: Host): ...
    def on_line(self, host, ln, t): ...
    def tick(self, host, t): ...
    def command(self, host, cmd, t): ...
    def file_effect(self, host, kind, t): ...

    def verify(self, host, gateway, truth, t_end):
        return verdict()
