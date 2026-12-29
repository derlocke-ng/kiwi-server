"""The VPN server's start.sh as the tests read it. It holds its rules as text, a line "TABLE -A CHAIN ...", and loads each table in one
commit, in chains of its own (KIWI_INPUT is what INPUT jumps to first)."""
import re

_RULE = re.compile(r"^(filter|nat|mangle) -A (?:KIWI_(INPUT|FORWARD|OUTPUT|PREROUTING|POSTROUTING)|(KIWI_\w+))(?= )", re.M)


def as_commands(start):
    """start.sh with each rule as the command that would set it: `nat -A KIWI_PREROUTING ...` is `iptables -t nat -A PREROUTING ...`.
    The open rules only: those of the closed state, and what stands for a part that is left out, are not in it."""
    start = re.sub(r"(?ms)^else\n.*?(?=^part\b)", "", start.replace(function(start, "closed"), "").replace(function(start, "minimum"), ""))
    start = re.sub(r"\bway [a-z-]+ ", "", re.sub(r"\bway [a-z-]+ rule (?=\d)|(?<=^    )rule (?=\d)", "ip rule add pref ", re.sub(r"(?m)^part.*\n", "", start), flags=re.M))
    return _RULE.sub(lambda m: "iptables %s-A %s" % ("" if m[1] == "filter" else "-t %s " % m[1], m[2] or m[3]), start)


def function(start, name):
    """One shell function of a rendered script, as it stands there."""
    at = re.search(r"^%s\(\) \{" % name, start, re.M).start()
    first = start[at:start.index("\n", at) + 1]
    return first if first.endswith("}\n") else start[at:start.index("\n}\n", at) + 3]
