#!/usr/bin/env python3
"""End-to-end check against a running stack (docker compose or anything else).

    SD_URL=http://localhost:8080 SD_PASSWORD=<demo password> python scripts/smoke_test.py

alice and bob enroll fresh keys, bob listens on his stream, alice sends a DM and
a room message, bob must receive both, decrypt them and verify the signatures.
carol, who is not in #devops, must be refused.
"""

from __future__ import annotations

import os
import sys
import tempfile
import threading
import time
from pathlib import Path

import requests

from securediscord.cli import Client

URL = os.environ.get("SD_URL", "http://localhost:8080")
PASSWORD = os.environ["SD_PASSWORD"]


def wait_for_web(timeout: float = 90) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if requests.get(f"{URL}/healthz", timeout=3).ok:
                return
        except requests.RequestException:
            pass
        time.sleep(2)
    sys.exit("web never became healthy")


def main() -> int:
    wait_for_web()
    state = Path(tempfile.mkdtemp())
    alice, bob, carol = (Client(URL, u, state / u) for u in ("alice", "bob", "carol"))

    # The CA may still be starting; enrollment is the first thing that needs it.
    for _attempt in range(20):
        try:
            for c in (alice, bob, carol):
                c.login(PASSWORD)
            break
        except SystemExit as exc:
            print(f"waiting for the CA ({exc})")
            time.sleep(3)
    else:
        sys.exit("could not log in and enroll")

    received: list[dict] = []
    done = threading.Event()

    def listen():
        for msg in bob.listen():
            if not msg["text"].startswith("smoke test:"):
                continue  # anything older still sitting in bob's inbox
            received.append(msg)
            if len(received) >= 2:
                done.set()
                return

    threading.Thread(target=listen, daemon=True).start()
    time.sleep(1.5)

    alice.send("smoke test: direct message", to="bob")
    alice.send("smoke test: room message", room="devops")

    if not done.wait(30):
        sys.exit(f"bob only got {len(received)} message(s): {received}")

    texts = {m["text"] for m in received}
    assert texts == {"smoke test: direct message", "smoke test: room message"}, texts
    assert all(m["verified"] for m in received), received
    print("bob received and verified:", sorted(texts))

    r = carol.http.get(f"{URL}/api/rooms/devops/members", timeout=10)
    assert r.status_code == 403, r.status_code
    print("carol is kept out of #devops: 403")

    r = requests.post(
        f"{URL}/api/login", json={"username": "alice", "password": ""}, timeout=10, headers={"X-SecureDiscord": "1"}
    )
    assert r.status_code == 401, r.status_code
    print("empty-password bind is refused: 401")

    print("SMOKE TEST PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
