"""SYNTHETIC auth-log generator for the victim host (/var/log/auth.log). Every line is labelled [SYNTHETIC]."""
from __future__ import annotations

import os
import random
import time
from datetime import datetime

LOG = os.environ.get("AUTH_LOG", "/var/log/auth.log")
HOST = os.environ.get("HOSTNAME_LABEL", "victim-01")

USERS = ["deploy", "alice", "bob", "priya", "rahul", "backup"]
NETS = ["10.0.0.", "10.0.1.", "192.168.10."]
EVENTS = [
    (0.45, "sshd[{pid}]: Accepted publickey for {user} from {ip} port {port} ssh2"),
    (0.20, "sshd[{pid}]: Failed password for invalid user {bad} from {ip} port {port} ssh2"),
    (0.15, "sudo: {user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND=/usr/bin/systemctl status app"),
    (0.10, "sshd[{pid}]: pam_unix(sshd:session): session closed for user {user}"),
    (0.10, "CRON[{pid}]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)"),
]


def line() -> str:
    r, acc = random.random(), 0.0
    tpl = EVENTS[0][1]
    for p, t in EVENTS:
        acc += p
        if r <= acc:
            tpl = t
            break
    ts = datetime.now().strftime("%b %d %H:%M:%S")
    msg = tpl.format(pid=random.randint(1000, 40000), user=random.choice(USERS), bad=random.choice(["oracle", "test", "pi", "ftp"]),
                     ip=random.choice(NETS) + str(random.randint(2, 250)), port=random.randint(30000, 65000))
    return f"{ts} {HOST} {msg} [SYNTHETIC]\n"


def main() -> None:
    while True:
        try:
            with open(LOG, "a") as f:
                f.write(line())
        except FileNotFoundError:
            os.makedirs(os.path.dirname(LOG), exist_ok=True)
        except OSError:
            pass
        time.sleep(random.uniform(0.6, 1.8))


if __name__ == "__main__":
    main()
