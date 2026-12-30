"""docs/first-network.md against the code, as far as text can be compared: every name it gives in italics stands
somewhere in kiwi-server's source (not that it is on the screen the guide means), the command line's parser takes every
command in it (not that it does what the guide says), some name in italics stands beside each command, and the numbers
listed below are the code's. The order of its steps and its prose are checked by nobody here."""
from pathlib import Path
import re
import shlex
import sys
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
from kiwiserver import cli, config, control, starter, targets  # noqa: E402

# what the guide names that kiwi-server does not show: the words it defines, and Kiwi's own (the Android app)
NOT_OURS = {"master", "node", "control node", "gateway", "This phone", "Add this phone", "Start a network", "Scan its QR code"}
NAMES = ("papaya", "lychee", "sorbet", "netcup")         # the example machines and the provider, "%s" in the code


def guide():
    """The guide, read by each test (a test that reads docs/ is one of tests/run-parallel.py's DOCS_TESTS: not on loading)."""
    return (ROOT / "docs" / "first-network.md").read_text()


def code():
    """Every text the product shows: kiwi-server's modules, the app, the roles' and the apps' titles and pages."""
    files = list((ROOT / "lib" / "kiwiserver").rglob("*.py")) + [ROOT / "gui" / "kiwi-server-gui"] + \
        list(ROOT.glob("roles/*/role.yaml")) + list(ROOT.glob("modules/*/module.yaml")) + list(ROOT.glob("modules/*/*.j2"))
    return "\n".join(f.read_text() for f in files)


def blocks():
    """The guide's paragraphs, list items and table rows: where a command and its button stand together."""
    out = []
    for part in re.split(r"\n\s*\n", guide()):
        out += [b for b in re.split(r"\n(?=\s*(?:[-|]|\d+\.) )", part) if b.strip()]
    return out


class FirstNetwork(unittest.TestCase):
    def test_every_name_it_gives_is_shown_by_the_product(self):
        shown = code()
        names = {n.strip() for span in re.findall(r"(?<![*\w])\*([^*\n]+)\*(?![*\w])", guide()) for n in span.split("→")}
        self.assertGreater(len(names), 60)

        def written(n):         # as the code writes it: "Back up to %s%s" % (name, " too")
            n = re.sub("|".join(NAMES), "%s", n)
            return n in shown or n.replace("%s too", "%s%s") in shown
        missing = [n for n in sorted(names) if n not in NOT_OURS and n not in shown and not written(n)]
        self.assertEqual(missing, [])

    def test_every_command_it_gives_is_one_kiwi_server_takes(self):
        parser = cli.build_parser()
        commands = re.findall(r"`kiwi-server ([^`]+)`", guide())
        self.assertGreater(len(commands), 5)
        for tail in commands:
            with self.subTest(command=tail):
                parser.parse_args(shlex.split(tail))

    def test_a_command_stands_beside_its_button(self):
        """Codes or buttons, never commands to paste (the owner, 7 Dec 2026): a command in the guide is the terminal's
        way of a step the product has a button for, named in the same place."""
        alone = [b.strip()[:80] for b in blocks() if "`kiwi-server " in b and not re.search(r"(?<![*\w])\*[^*\n]+\*", b)]
        self.assertEqual(alone, [])

    def test_the_numbers_it_gives_are_the_codes(self):
        def defaults(app):
            return {s["key"]: s.get("default") for s in yaml.safe_load((ROOT / "modules" / app / "module.yaml").read_text())["settings"]}
        said = " ".join(guide().split())
        for fact in ("TCP %d (SSH)" % config.DEFAULTS["admin"]["ssh_port"], "TCP %d (Boot SSH" % targets.get("debian").BOOT_SSH_PORT,
                     "UDP %d (WireGuard)" % defaults("vpn-server")["wg_port"],
                     "at least %d GB" % (starter.MIN_DISK_BYTES // 1000 ** 3), "at least %d characters" % control.MIN_PASSWORD,
                     "around %s" % defaults("backup")["at"], "starts at %s" % defaults("backup-server")["offsite_time"],
                     "after %s" % defaults("backup-server")["offsite_until"]):
            with self.subTest(fact=fact):
                self.assertIn(fact, said)


if __name__ == "__main__":
    unittest.main()
