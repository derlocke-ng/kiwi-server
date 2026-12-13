#!/usr/bin/env python3
"""Start a job on a control node from inside its own container, as a phone's button does: log in as the controller
"control" with the control node's own key (control/auto.key, on its encrypted disk), POST /api/jobs, follow its log.

For drills on a test network, when nobody is at a phone: `podman exec -i kn-control python3 - update < this file`,
or with machines: `… - apply crumble`. Nothing is printed of the key or the token. The audit log names "control".
"""
import json
import os
import sys
import time

sys.path.insert(0, os.environ.get("KIWI_SERVER_HOME", "/opt/kiwi-server") + "/lib")
from kiwiserver import controlsync, util  # noqa: E402

FLEET = "/fleet/fleet.yaml"
URL = "http://127.0.0.1:8740"


def main(argv):
    if not argv:
        sys.exit("which action? update, apply MACHINE…, status …")
    action, hosts = argv[0], argv[1:]
    key = util.read_text(os.path.join(os.path.dirname(FLEET), "control", "auto.key")).strip()
    api = controlsync.Api(URL)
    api.timeout = 30
    api.login("control", key, "/run/kiwi-drill")
    code, out = api.call("POST", "/api/jobs", {"action": action, "hosts": hosts})
    if code != 200 or not out.get("job"):
        sys.exit("refused (%s): %s" % (code, json.dumps(out)[:300]))
    job = out["job"]
    print("job %s started" % job, flush=True)
    off, state = 0, "waiting"
    end = time.time() + 7200
    while time.time() < end:
        try:
            code, got = api.call("GET", "/api/jobs/%s/log?offset=%d" % (job, off))
        except util.KiwiError as e:          # the control node restarts during its own update: wait for it
            print("(the control page is away: %s)" % str(e).splitlines()[-1][:80], flush=True)
            time.sleep(15)
            try:
                api.login("control", key, "/run/kiwi-drill")
            except util.KiwiError:
                pass
            continue
        if code == 401:
            api.login("control", key, "/run/kiwi-drill")
            continue
        if code != 200:
            time.sleep(5)
            continue
        sys.stdout.write(got.get("text") or "")
        sys.stdout.flush()
        off, state = got.get("offset", off), got.get("state") or state
        if state in ("ok", "failed", "restarted"):
            print("\njob %s: %s" % (job, state))
            return 0 if state == "ok" else 1
        time.sleep(3)
    print("\njob %s still %s after two hours" % (job, state))
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
