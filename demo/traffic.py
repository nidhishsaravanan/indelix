"""SYNTHETIC user traffic through the gateway (User-Agent marks it). No real people or data.

Mix: page views, user logins (some failing), legitimate admin logins (seen by BOTH witnesses),
admin exports, and a recurring "attacker" from 203.0.113.9 (TEST-NET-3) brute-forcing then
succeeding — the line the attacker later tries to erase in a01.
"""
from __future__ import annotations

import os
import random
import time

import requests

GW = os.environ.get("GATEWAY_URL", "http://gateway")
RATE = float(os.environ.get("TRAFFIC_RPS", "3"))
UA = "indelix-traffic/1.0 (SYNTHETIC)"
USERS = {"alice": "alice-pass", "bob": "bob-pass", "priya": "priya-pass", "rahul": "rahul-pass"}
ATTACKER = "203.0.113.9"

s = requests.Session()
s.headers["User-Agent"] = UA


def ip() -> str:
    return f"10.0.{random.randint(0, 3)}.{random.randint(2, 250)}"


def call(method: str, path: str, xff: str, **kw) -> None:
    try:
        s.request(method, GW + path, headers={"X-Forwarded-For": xff}, timeout=3, **kw)
    except requests.RequestException:
        pass


def attacker_burst() -> None:
    for pw in ("admin", "password", "123456", "letmein"):
        call("POST", "/admin/login", ATTACKER, data={"user": "admin", "password": pw})
        time.sleep(0.2)
    call("POST", "/admin/login", ATTACKER, data={"user": "admin", "password": "admin-demo-pass"})
    call("GET", "/admin/export", ATTACKER)


def main() -> None:
    last_admin = last_attack = time.time()
    while True:
        r = random.random()
        if r < 0.45:
            call("GET", "/", ip())
        elif r < 0.80:
            u = random.choice(list(USERS))
            pw = USERS[u] if random.random() < 0.8 else "wrong"
            call("POST", "/login", ip(), data={"user": u, "password": pw})
        else:
            call("GET", "/", ip())
        now = time.time()
        if now - last_admin > 25:
            call("POST", "/admin/login", "10.0.9.10", data={"user": "admin", "password": "admin-demo-pass"})
            last_admin = now
        if now - last_attack > 40:
            attacker_burst()
            last_attack = now
        time.sleep(random.expovariate(RATE))


if __name__ == "__main__":
    time.sleep(3)
    attacker_burst()
    main()
