#!/usr/bin/env python3
"""Searches a long time in the background and prints the days with matches.

    ORISOC_URL=https://soc.example.com ORISOC_TOKEN=orik_… python3 long_search.py 'dst_ip:203.0.113.9' 90
"""

import json
import os
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import UTC, datetime, timedelta

URL, TOKEN = os.environ["ORISOC_URL"].rstrip("/") + "/api/v1", os.environ["ORISOC_TOKEN"]


def ask(method: str, path: str, body: object = None, **headers: str) -> dict:
    request = urllib.request.Request(URL + path, None if body is None else json.dumps(body).encode(), method=method,
                                     headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json", **headers})
    for attempt in range(5):
        try:
            with urllib.request.urlopen(request, timeout=30) as answer:
                return json.load(answer)
        except urllib.error.HTTPError as error:
            problem = json.load(error).get("error", {})
            if error.code not in (429, 503) or attempt == 4:
                raise SystemExit(f"{problem.get('message')} (request {problem.get('request_id')})") from error
            time.sleep(float(error.headers.get("Retry-After", 2**attempt)))
    raise SystemExit("OriSOC did not answer.")


end = datetime.now(UTC)
query, days = sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 30
# The key stays the same for every try, so a broken connection does not begin a second search.
job = ask("POST", "/jobs", {"query": query, "start": (end - timedelta(days=days)).isoformat(), "end": end.isoformat()}, **{"Idempotency-Key": str(uuid.uuid4())})
try:
    while job["status"] in ("queued", "running"):
        time.sleep(0.5)
        job = ask("GET", f"/jobs/{job['id']}")
except KeyboardInterrupt:
    job = ask("POST", f"/jobs/{job['id']}/cancel")
if job["status"] != "done":
    raise SystemExit(f"The search is {job['status']}. {job['problem']}")
for day in job["result"]["days"]:
    print(day["day"], day["events"])
print("all", job["result"]["events"])
