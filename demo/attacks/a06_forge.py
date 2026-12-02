"""A6: with root, read the agent's CURRENT chain key K_t and try to rewrite an EARLIER epoch so it hides the
attacker. HMAC cannot run backwards: the attacker can only seal with keys derived from K_t, never S_E (E < t)."""
from _common import STORE, epoch_files, read, steal_state, write
from indelix_core import crypto as C

st = steal_state()
t, K_t = st["t"], bytes.fromhex(st["K"])
print(f"  stole K_{t} from {STORE}/state.enc : {K_t.hex()[:16]}…  (current epoch {t})")
target = None
for p in reversed(epoch_files()):
    e = int(p.rsplit("-", 1)[1].split(".")[0])
    if e >= t - 5:
        continue
    recs = read(p)
    if any("203.0.113.9" in r["line"] for r in recs) or (target is None and len(recs) >= 2 and e < t - 15):
        target = (p, e, recs)
        if any("203.0.113.9" in r["line"] for r in recs):
            break
p, e, recs = target
changed = 0
for r in recs:
    if "203.0.113.9" in r["line"]:
        r["line"] = r["line"].replace("203.0.113.9", "10.0.0.77")
        changed += 1
if not changed:
    recs[0]["line"] = recs[0]["line"] + " (benign)"
    changed = 1
s_forged = C.seal_key(K_t, e)  # best the attacker can do: S_E itself was destroyed when epoch E closed
forged = [dict(C.seal_record(s_forged, r), epoch=e) for r in recs]
write(p, forged)
print(f"  rewrote epoch {e}: {changed} line(s) changed, all {len(forged)} records re-salted/re-tagged with a key derived from K_{t}")
print(f"  → {p} now looks internally consistent to anyone who only has on-box keys.")
