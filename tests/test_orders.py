"""Orders for the machines' agents (docs/design/scale.md, "Takes orders"): the agent's script run for
real against stand-ins of curl, systemctl and systemd-run; the signature both sides make; what it
refuses (a signature that is not the control node's, an order done before, too old, a service
outside the stack, anything but the four kinds), and what it tells with the report after."""
import os
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from kiwiserver import machineagent as agent, unitsh  # noqa: E402
from test_run_apart import AS_SYSTEMD  # noqa: E402

KEY = "a-machine-key-of-the-test"


# The curl stand-ins sign the whole answer to a report once they have written it.
REPLY = unitsh.HMAC + r"""
report_headers() {
    while [ $# -gt 0 ]; do
        case $1 in
            -D) headers=$2; shift ;;
            -o) answer=$2; shift ;;
            "X-Kiwi-Sign: "*) nonce=${1#*: } ;;
            "X-Kiwi-Host: "*) host=${1#*: } ;;
        esac
        shift
    done
}
sign_reply() {
    local t=${0%/bin/curl}
    [ ! -e "$t/replay" ] || nonce=earlier
    sum=$(sha256sum < "$answer" | cut -d' ' -f1)
    reply=$(printf 'report-is\n%s\n%s\n%s' "$host" "$nonce" "$sum" | kiwi_hmac "$t/agent/key")
    printf 'X-KIWI-REPLY:\t%s \r\n' "$reply" > "$headers"
}
case ${!#} in */api/report) report_headers "$@"; trap sign_reply EXIT ;; esac
"""


class TestAgentOrders(unittest.TestCase):
    def setUp(self):
        self.t = self.enterContext(tempfile.TemporaryDirectory())
        for d in ("agent", "state", "bin", "etc", "run"):
            os.makedirs(os.path.join(self.t, d))
        def w(p, text, mode=0o644):
            with open(os.path.join(self.t, p), "w") as f:
                f.write(text)
            os.chmod(os.path.join(self.t, p), mode)
        self.w = w
        w("agent/conf", "URL=https://control.test\nNAME=quince\n")
        w("agent/key", KEY, 0o600)
        w("agent/ca.pem", "")
        w("no-kiwi-stack", "#!/bin/bash\nexit 0\n", 0o755)
        w("agent/facts.sh", "echo facts of quince\n")
        w("etc/stack.env", 'STACK_SERVICES="kn-nginx kn-vault"\n')
        stubs = {
            # curl: keeps what was sent, answers what the test put into `answer`, says 200
            "curl": 'o=; b=; while [ $# -gt 0 ]; do case $1 in -o) o=$2; shift ;; --data-binary) b=${2#@}; shift ;; esac; shift; done\n'
                    'n=$(ls %(t)s/run | grep -c sent); cp "$b" %(t)s/run/sent.$n; cp %(t)s/answer "$o" 2>/dev/null || : > "$o"; '
                    'if [ -f %(t)s/hold ]; then printf 503; else printf 200; fi\n',
            "systemctl": 'echo "systemctl $*" >> %(t)s/said\n',
            "systemd-run": 'echo "systemd-run $*" >> %(t)s/said\nwhile [[ $1 == -* ]]; do shift; done\n'
                           # (what systemd does with the command first: test_run_apart.AS_SYSTEMD)
                           'mapfile -d "" -t cmd < <(' + AS_SYSTEMD.replace("%", "%%") + '"$@")\n"${cmd[@]}"\nexit 0\n',
            "logger": 'echo "logger $*" >> %(t)s/logged\n',
            "flock": 'exit 0\n',
        }
        for name, body in stubs.items():
            w("bin/" + name, "#!/bin/bash\n" + (REPLY if name == "curl" else "") + body % {"t": self.t}, 0o755)
        self.script = (agent.SCRIPT.replace("/etc/kiwi-server/agent", self.t + "/agent")
                       .replace("/run/kiwi-server/going-down", self.t + "/run/going-down")     # (not what another test left there)
                       .replace("/var/lib/kiwi-server/agent", self.t + "/state")
                       .replace("/etc/kiwi-server/stack.env", self.t + "/etc/stack.env")
                       .replace("/run/kiwi-agent", self.t + "/run/kiwi-agent"))

    def order(self, oid, what, target, at=None, key=KEY):
        at = int(at or time.time())
        return "order %s %s %s %d %s\n" % (oid, what, target, at, agent.order_signature(key, "quince", oid, what, target, at))

    def run_agent(self):
        path = os.path.join(self.t, "bin", "kiwi-agent")        # as systemd runs it: by its path, so it can report again
        with open(path, "w") as f:
            f.write(self.script)
        os.chmod(path, 0o755)
        r = subprocess.run([path], env=dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"], KIWI_AGENT_RUN=self.t + "/run",
                                            KIWI_ENGINE_DIR=self.t + "/engine", KIWI_STACK_BIN=self.t + "/no-kiwi-stack"),
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)

    def said(self):
        p = os.path.join(self.t, "said")
        if not os.path.exists(p):
            return []
        with open(p) as f:
            out = f.read().splitlines()
        os.remove(p)
        return [x for x in out if x != self.CLEARS]

    CLEARS = "systemctl reset-failed session-*.scope"       # (each run: test_logins_that_ended_at_once_are_cleared)

    def test_logins_that_ended_at_once_are_cleared(self):
        """Backlog 712: they pile up as failed units. Only the sessions' scopes, never what a person has to see, and whatever it says."""
        self.w("bin/systemctl", 'echo "systemctl $*" >> %s/said\nexit 1\n' % self.t, 0o755)
        self.run_agent()
        with open(os.path.join(self.t, "said")) as f:
            self.assertEqual([x for x in f.read().splitlines() if "reset-failed" in x], [self.CLEARS])
        self.assertIn(b"facts of quince", self.sent(0))

    def sent(self, n):
        with open(os.path.join(self.t, "run", "sent.%d" % n), "rb") as f:
            return f.read()

    def test_daily_disk_check_only_uses_stdin_and_reports_what_happened(self):
        import base64
        import hashlib
        from kiwiserver import pieces, util
        password = b"  a 'private' key $*  "
        sealed = base64.b64encode(pieces.seal(KEY, password)).decode()
        tag = "a" * 64
        self.w("answer", self.order("first", "start", "kn-vault") + "disk-check %s %s\n" % (tag, sealed))
        self.w("bin/findmnt", "#!/bin/sh\necho /dev/root\n", 0o755)
        self.w("bin/lsblk", "#!/bin/sh\necho '/dev/root crypt'\necho '/dev/system part'\n", 0o755)
        self.w("bin/cryptsetup", """#!/bin/sh
grep -q 'systemctl start kn-vault' {t}/said || exit 4
echo "$*" >> {t}/calls
[ "$(sha256sum | cut -c1-64)" = {digest} ] || exit 4
echo "diagnostic" >&2
exit "$(cat {t}/rc)"
""".format(t=self.t, digest=hashlib.sha256(password).hexdigest()), 0o755)
        self.w("replay", "")
        self.run_agent()
        self.assertIn(b"kiwi-engine disk-check\n", self.sent(0))
        self.assertFalse(os.path.exists(self.t + "/calls"))
        os.remove(self.t + "/replay")
        for i, (code, result) in enumerate([(0, "yes"), (2, "no"), (4, "unknown")]):
            self.w("rc", str(code))
            self.w("state/disk.at", str(int(time.time()) - 86401) + "\n")
            self.run_agent()
            self.assertIn(b"kiwi-engine disk-check\n", self.sent(1 + i * 2))
            body = self.sent(2 + i * 2)
            self.assertNotIn(b"kiwi-engine disk-check\n", body)
            self.assertIn(("kiwi-engine disk-tried %s %s " % (tag, result)).encode(), body)
        self.w("bin/lsblk", "#!/bin/sh\necho '/dev/root crypt\n/dev/sda part\n/dev/root crypt\n/dev/sdb part'\n", 0o755)
        self.w("state/disk.at", "0\n")
        self.run_agent()
        self.assertIn(("kiwi-engine disk-tried %s unknown " % tag).encode(), self.sent(8))
        self.assertEqual(util.read_text(self.t + "/calls").splitlines(), ["open --test-passphrase --key-file=- /dev/system"] * 3)
        for folder, _, files in os.walk(self.t):
            for name in files:
                data = util.read_bytes(os.path.join(folder, name))
                self.assertNotIn(password, data)
                if name != "cryptsetup":
                    self.assertNotIn(b"diagnostic", data)

    def test_piece_headers_use_the_last_signature_regardless_of_case(self):
        fetch = agent.SCRIPT[agent.SCRIPT.index("fetch() {"):agent.SCRIPT.index("\nin_window() {")]
        code = agent.WAYS + fetch + r"""
sig() { cat >/dev/null; echo signed; }
curl() {
    printf 'X-Kiwi-Sign: earlier\r\nX-KIWI-SIGN:\tsigned \r\n' > "$out.head"
    echo ok > "$out.got"
    printf 200
}
fetch plain "$(echo ok | sha256sum | cut -d' ' -f1)" "$1"
"""
        subprocess.run(["bash", "-c", code, "test", self.t + "/piece"], check=True)

    def test_the_answer_to_another_report_cannot_take_results_or_give_orders(self):
        self.w("answer", self.order("new", "restart", "kn-vault"))
        self.w("state/told", "kiwi-done old 0 ok\n")
        self.w("state/update-u.done", "kiwi-done u 1 failed\n")
        self.w("replay", "")
        self.run_agent()
        self.assertEqual(self.said(), [])
        self.assertTrue(os.path.exists(self.t + "/state/update-u.done"))
        os.remove(self.t + "/replay")
        self.run_agent()
        self.assertEqual(agent.done_lines(self.sent(1)), agent.done_lines(self.sent(0)))
        self.assertIn("systemctl restart kn-vault.service", self.said())
        self.assertFalse(os.path.exists(self.t + "/state/update-u.done"))

    def test_a_hold_keeps_both_kinds_of_result_until_the_next_report(self):
        self.w("agent/facts.sh", "printf uptime=7")
        self.w("state/told", "kiwi-done old 0 ok\n")
        self.w("state/update-u.done", "kiwi-done u 1 failed\n")
        self.w("hold", "")
        self.run_agent()
        self.assertTrue(os.path.exists(self.t + "/state/update-u.done"))
        os.remove(self.t + "/hold")
        self.run_agent()
        self.assertEqual(sorted(agent.done_lines(self.sent(1))), [("old", 0, "ok"), ("u", 1, "failed")])
        self.run_agent()
        self.assertEqual(agent.done_lines(self.sent(2)), [])

    def test_the_agent_runs_only_what_the_control_node_signed_and_says_what_came_of_it(self):
        with open(os.path.join(self.t, "answer"), "w") as f:
            f.write(self.order("o1", "restart", "kn-vault")
                    + self.order("o2", "restart", "kn-nginx", key="not-the-machines-key")      # not the control node's
                    + self.order("o3", "restart", "sshd")                                    # not a service of the stack
                    + self.order("o4", "update", "-")
                    + self.order("o5", "stop", "kn-nginx", at=time.time() - 2 * agent.ORDER_AGE)   # too old
                    + self.order("o6", "rm", "kn-vault")                                     # not an order it takes
                    + "order o7 restart kn-vault 1 forged\n")                                # no signature at all
        self.run_agent()
        said = self.said()
        self.assertEqual([x for x in said if x.startswith("systemctl")], ["systemctl restart kn-vault.service"])
        self.assertEqual(len([x for x in said if x.startswith("systemd-run")]), 1)
        self.assertIn("--unit=kiwi-order-o4", [x for x in said if x.startswith("systemd-run")][0])
        self.assertIn(b"facts of quince", self.sent(0))
        # what came of them goes at once, in a second report (the same answer there runs nothing twice)
        self.assertEqual(sorted(os.listdir(os.path.join(self.t, "run"))), ["kiwi-agent.last", "kiwi-agent.lock", "sent.0", "sent.1"])
        done = {oid: (rc, text) for oid, rc, text in agent.done_lines(self.sent(1))}
        self.assertEqual(sorted(done), ["o1", "o3", "o4", "o5", "o6"])
        self.assertEqual(done["o1"][0], 0)
        self.assertEqual(done["o4"], (0, ""))
        self.assertEqual(done["o3"], (2, "no such service here: sshd"))
        self.assertEqual(done["o5"], (2, "too old"))
        self.assertEqual(done["o6"][0], 2)
        self.assertNotIn("o2", done)                      # never heard of: refused without a word to the sender
        with open(os.path.join(self.t, "logged")) as f:
            self.assertIn("o2 is not signed by the control node", f.read())
        # told once, and nothing ran twice: the minute's report after has none of them again
        self.run_agent()
        self.assertEqual([x for x in self.said() if x.startswith("systemctl")], [])
        self.assertEqual(agent.done_lines(self.sent(2)), [])
        self.assertFalse(os.path.exists(os.path.join(self.t, "run", "sent.3")))     # and no second report for nothing

    def test_an_update_reports_its_result(self):
        with open(os.path.join(self.t, "answer"), "w") as f:
            f.write(self.order("o1", "update", "-"))
        with open(os.path.join(self.t, "no-kiwi-stack"), "w") as f:
            f.write('#!/bin/bash\necho logging; echo "images: a=new b=no-space"; exit 75\n')
        os.chmod(os.path.join(self.t, "no-kiwi-stack"), 0o755)
        self.run_agent()
        self.run_agent()
        self.assertEqual(agent.done_lines(self.sent(1)), [("o1", 75, "images: a=new b=no-space")])

    def test_an_order_and_a_report_cannot_pass_for_each_other(self):
        self.assertNotEqual(agent.order_signature(KEY, "quince", "1", "2", "3", "4"),
                            agent.signature(KEY, "quince", "1", "2", b"3"))
        self.assertNotIn("%(", agent.SCRIPT)              # the script goes into %-formatted installs as a value only


if __name__ == "__main__":
    unittest.main()
