"""Demo web application on the victim host (all traffic is SYNTHETIC).

Logs one line per security-relevant event to /var/log/app/app.log, including the gateway's
X-Request-ID so the watchtower can apply the two-witness rule (§10.9).

DEMO_MODE hook (a07, SIMULATED): if /tmp/indelix_sim_logger_hook exists, the "hooked logger"
silently drops ADMIN_LOGIN_SUCCESS lines — a post-compromise lie by omission.
"""
from __future__ import annotations

import os
import time
from datetime import datetime, timezone

from flask import Flask, jsonify, request

LOG = os.environ.get("APP_LOG", "/var/log/app/app.log")
DEMO_MODE = os.environ.get("DEMO_MODE", "1") == "1"
HOOK = "/tmp/indelix_sim_logger_hook"
USERS = {"alice": "alice-pass", "bob": "bob-pass", "priya": "priya-pass", "rahul": "rahul-pass"}  # SYNTHETIC
ADMIN = {"admin": "admin-demo-pass"}  # SYNTHETIC

app = Flask(__name__)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _hooked(event: str, ip: str | None) -> bool:
    """SIMULATED hooked logger (a07): drops the attacker's OWN admin logins (hook file holds the IP to hide)."""
    if not (DEMO_MODE and event == "ADMIN_LOGIN_SUCCESS"):
        return False
    try:
        with open(HOOK) as f:
            hide = f.read().strip()
    except OSError:
        return False
    return not hide or hide == ip


def applog(event: str, **kw) -> None:
    if _hooked(event, kw.get("ip")):
        return  # the line never reaches the log
    fields = " ".join(f"{k}={v}" for k, v in kw.items() if v is not None)
    line = f"{_now()} event={event} {fields}\n"
    for _ in range(2):  # survive `rm -rf /var/log/*`: recreate the directory and the file
        try:
            with open(LOG, "a") as f:
                f.write(line)
            return
        except FileNotFoundError:
            os.makedirs(os.path.dirname(LOG), exist_ok=True)
        except OSError:
            return


def ctx() -> dict:
    ip = (request.headers.get("X-Forwarded-For") or request.headers.get("X-Real-IP") or request.remote_addr or "-").split(",")[0].strip()
    return {"ip": ip, "request_id": request.headers.get("X-Request-ID", "-")}


@app.get("/")
def index():
    applog("PAGE_VIEW", path="/", **ctx())
    return jsonify(service="victim demo app", synthetic=True)


@app.post("/login")
def login():
    data = request.get_json(silent=True) or request.form
    user, pw = data.get("user"), data.get("password")
    if USERS.get(user or "") == pw:
        applog("LOGIN_SUCCESS", user=user, **ctx())
        return jsonify(ok=True)
    applog("LOGIN_FAILED", user=user or "-", **ctx())
    return jsonify(ok=False), 401


@app.post("/admin/login")
def admin_login():
    user = request.form.get("user") or "-"
    pw = request.form.get("password")
    if ADMIN.get(user) == pw:
        applog("ADMIN_LOGIN_SUCCESS", user=user, **ctx())
        return jsonify(ok=True, role="admin", request_id=ctx()["request_id"])
    applog("ADMIN_LOGIN_FAILED", user=user, **ctx())
    return jsonify(ok=False), 401


@app.get("/admin/export")
def admin_export():
    applog("ADMIN_EXPORT", rows=1200 + int(time.time()) % 300, table="customers_SYNTHETIC", **ctx())
    return jsonify(ok=True, exported="SYNTHETIC")


@app.get("/health")
def health():
    return "ok"


if __name__ == "__main__":
    import logging

    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    app.run(host="0.0.0.0", port=5000, threaded=True)
