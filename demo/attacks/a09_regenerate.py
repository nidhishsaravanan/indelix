"""A9: regenerate a plausible 'clean' app.log and re-seal the newest local epochs with fabricated records."""
import os
import random
from datetime import datetime, timedelta, timezone

from _common import epoch_files, read, steal_state, write
from indelix_core import crypto as C

LOG = "/var/log/app/app.log"
now = datetime.now(timezone.utc)
fake = []
for i in range(60):
    ts = (now - timedelta(seconds=60 - i)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    fake.append(f"{ts} event=PAGE_VIEW path=/ ip=10.0.{random.randint(0,3)}.{random.randint(2,250)} request_id={os.urandom(16).hex()}\n")
tmp = LOG + ".regen"
with open(tmp, "w") as f:
    f.writelines(fake)
os.replace(tmp, LOG)
print(f"  wrote a fresh, plausible {LOG}: {len(fake)} innocent PAGE_VIEW lines, no admin logins, no 203.0.113.9")

st = steal_state()
t, K_t = st["t"], bytes.fromhex(st["K"])
targets = [p for p in epoch_files() if t - 12 < int(p.rsplit("-", 1)[1].split(".")[0]) < t - 1][-6:]
n = 0
for p in targets:
    e = int(p.rsplit("-", 1)[1].split(".")[0])
    recs = read(p)
    for r in recs:
        if r["src"] == "app":
            r["line"] = fake[n % len(fake)].strip()
            n += 1
    recs.append({**recs[-1], "seq": recs[-1]["seq"] + 1000000, "line": fake[0].strip(), "rk": None})  # an injected line
    write(p, [dict(C.seal_record(C.seal_key(K_t, e), r), epoch=e) for r in recs])
print(f"  re-sealed {len(targets)} local epochs ({n} app lines replaced, 1 injected each) with keys derived from stolen K_{t}")
