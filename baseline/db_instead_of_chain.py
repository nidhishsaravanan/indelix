"""B3 — Indelix with the blockchain replaced by a company-owned database (README §6.3, §16 E9).

Identical agent, sealing, receipts, vault and verifier — the ONLY change is the anchor store: a PostgreSQL-style
table the company controls (it can UPDATE rows, replace the genesis commitment and its own vault copy), with the
company's clock instead of consensus time. This is the literal "remove the blockchain" test of the Track 02 rule.
"""
from __future__ import annotations

from .indelix_sim import CompanyDB, IndelixSim


def B3NoChain(seed: int = 0) -> IndelixSim:
    return IndelixSim("db", seed)


__all__ = ["B3NoChain", "CompanyDB"]
