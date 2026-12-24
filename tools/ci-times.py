#!/usr/bin/env python3
"""ci-times.py RUN [RUN…]: tests/times.json from finished runs of the workflow "ci" (`gh run list -w ci`): the seconds of every test
that took 2 s or more, the longest of the runs and jobs asked. tests/run-parallel.py deals the tests out by it. Once a month, or
when the parts of a run end far apart."""
import json
import os
import re
import subprocess
import sys

REPO = os.environ.get("KIWI_REPO", "derlocke-ng/kiwi-server")


def gh(*args):
    return subprocess.run(["gh", "api"] + list(args), check=True, capture_output=True, text=True).stdout


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    times, logs = {}, 0
    for run in sys.argv[1:]:
        for job in json.loads(gh("repos/%s/actions/runs/%s/jobs?per_page=100" % (REPO, run)))["jobs"]:
            log = gh("--allow-escape-sequences", "repos/%s/actions/jobs/%d/logs" % (REPO, job["id"]))
            for line in re.findall(r"^\S+ times (\{.*\})\s*$", log, re.M):
                logs += 1
                for name, s in json.loads(line).items():
                    times[name] = max(s, times.get(name, 0))
    if not times:
        sys.exit("no times in these runs")
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests", "times.json")
    with open(path, "w") as fh:
        fh.write("{\n%s\n}\n" % ",\n".join('  %s: %s' % (json.dumps(k), round(times[k])) for k in sorted(times)))
    print("%d tests from %d jobs, %d s" % (len(times), logs, sum(times.values())))


main()
