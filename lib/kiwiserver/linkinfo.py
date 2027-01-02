"""What the masters of two linked networks tell each other over the link, so that a rotated CA needs no new link file
(docs/design/federation.md, "What the masters tell each other").

Each network's master answers the other one on the link (vpn-server's fed-link) with `tell()`: this network's CA, the
cross certificate while a rotation is under way, which CA of the other one it holds; and between two networks of the
same domain, the certificate requests of its machines and the certificates it signed for the other one's, as many as a
report holds: the next ones follow when these are taken. Nothing secret. What the other one says comes with the master's
report (`link_info`, facts.py); the control node keeps it in memory (`keep`), takes from it what is proven (`take`), and
lets a rotation of its own CA wait for it (`waits`).

Another CA is taken only when the one held signed its cross certificate, or when it is the one held before (an undone
rotation): the link alone proves nothing.
"""
import base64
import glob
import hashlib
import json
import os
import re
import time

from . import certs, federation, util
from .util import KiwiError

FOLDER = "linked"           # in the CA's folder: linked/<network>/<machine>.pem, what this network's CA signed for it
MACHINES = 1000             # of a linked network's machines, at most
ROOM = 60000                # characters of requests, and of certificates, said at a time
ALL = 220000                # characters said in all: as base64 a report holds 300000 (facts.py)
OTHER = "%s has another CA, and the one known here did not sign its cross certificate: take its link file again"
SERVICES = 40               # names of one machine beside its own, at most
SERVICE = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?){0,2}")     # cloud, or vault.quince
SERVES = re.compile(r"^alias_cert=([0-9a-f]{64})$", re.M)       # a machine's report: a certificate its nginx has for the linked name
LINE = "link_info="         # a master's report: link_info=NETWORK BASE64, or "-" where it said too much for a report


def ca_dir(fleet):
    return fleet.resolve_path((fleet.defaults.get("tls") or {}).get("ca_dir") or "secrets/ca")


def mark(pem):
    """The SHA-256 of the first certificate of PEM text, as the agents report a CA; "" without one."""
    from . import rotate
    try:
        return (rotate.pem_prints(certs.first_cert(pem)) or [""])[0]
    except (KiwiError, OSError, ValueError):
        return ""


def _domain(fleet):
    return str(fleet.defaults.get("domain") or "home")


def short_mark(pem):
    """As `mark`, short: it says which certificate is there and proves nothing."""
    return mark(pem)[:16]


def _whole(pem):
    """The same for all a web server sends: the certificate and its chain."""
    return hashlib.sha256(pem.encode()).hexdigest()[:16]


def _machines(fleet):
    """{machine: (its host, its certificate's key)} for each machine of this network that has a certificate."""
    ca, domain, out = ca_dir(fleet), _domain(fleet), {}
    for h in fleet.hosts.values():
        short = h.hostname[:-len(domain) - 1] if h.hostname.endswith("." + domain) else ""
        key = os.path.join(ca, "hosts", h.hostname, "privkey.pem")
        if not h.standby_of and federation.LABEL.fullmatch(short) and os.path.isfile(key):
            out[short] = h, key
    return out


def requests(fleet):
    """{machine: certificate request} for each machine of this network that has a certificate: for a network with this
    network's domain, whose CA signs the names its devices give them."""
    return {short: certs.request_for(key, short) for short, (_h, key) in _machines(fleet).items()}


def services(fleet, share=None):
    """{machine: what its web server answers to beside its own name, without the domain}: cloud for cloud.home (`names: service`),
    vault.quince for an app that moved here and kept its name. As the machine's own certificate says. With `share`, what a linked
    network may reach here: only of machines it reaches something on."""
    domain, alias, out = _domain(fleet), _our_alias(fleet), {}
    for short, (h, key) in _machines(fleet).items():
        pem = os.path.join(os.path.dirname(key), "cert.pem")
        if not os.path.isfile(pem) or share is not None and not any(e.split(":")[0].split(".")[-1] == h.name for e in share):
            continue
        try:
            names = [n[:-len(domain) - 1] for n in certs.cert_names(pem) if n.endswith("." + domain) and not n.endswith("." + alias)]
        except KiwiError:       # (the next apply makes that one anew; the other machines' go on)
            continue
        # (the wildcard in signed_names covers one label below the machine, no more)
        names = [n for n in names if n != short and not (n.endswith("." + short) and n.count(".") == 1) and SERVICE.fullmatch(n)]
        if names:
            out[short] = sorted(set(names))[:SERVICES]
    return out


def signed_names(short, alias, more=()):
    """The names a linked network's CA signs for a machine under `alias`, what it calls the other network: the machine's, those of
    its apps, and `more` of its web server's (services). All of them lie under that one name."""
    return ["%s.%s" % (short, alias), "*.%s.%s" % (short, alias)] + ["%s.%s" % (n, alias) for n in more if len(n) + len(alias) < certs.NAME_MAX]


def _our_alias(fleet):
    """What a linked network of this network's domain calls it (federation.our_alias)."""
    return "%s.%s" % (federation.alias_label(federation.network_name(fleet.dir, _domain(fleet))), _domain(fleet))


# ---- what this network says ----------------------------------------------------------------------
def signed(fleet, name):
    """{machine of the linked network: the certificate this network's CA signed for it}, the ones of the CA that signs
    now: after a rotation the others are signed again with what that network says next."""
    ca = ca_dir(fleet)
    folder, pem, out = os.path.join(ca, FOLDER, name), os.path.join(ca, "kiwiCA.pem"), {}
    for f in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
        path = os.path.join(folder, f)
        if f.endswith(".pem") and not f.startswith(".") and certs.issued_by(path, pem):
            out[f[:-len(".pem")]] = util.read_text(path)
    return out


def held(fleet, name):
    """{machine: the certificate the linked network's CA signed for it}, as this network has them."""
    hosts, domain, out = os.path.join(ca_dir(fleet), "hosts"), _domain(fleet), {}
    for h in fleet.hosts.values():
        path = os.path.join(hosts, h.hostname, "alias-%s.pem" % name)
        if h.hostname.endswith("." + domain) and os.path.isfile(path):
            out[h.hostname[:-len(domain) - 1]] = util.read_text(path)
    return out


def _missing(fleet, name, entry, more=None):
    """The requests of the machines that need a certificate from the linked network: they have none that its CA, as it is
    known here, signed for their key and names, or it runs out. After them those whose certificate lacks only names of `more`
    (services; None: a network on an earlier release, which signs none of them and whose certificate counts all the same)."""
    out, named, have = {}, {}, held(fleet, name)
    for short, (_h, key) in sorted(_machines(fleet).items()):
        pem = have.get(short)
        if not (pem and entry.get("ca") and certs.kept(alias_path(fleet, name, short))
                and not why_not(fleet, name, _our_alias(fleet), short, pem, entry["ca"])):
            out[short] = certs.request_for(key, short)
        elif more and not set(signed_names(short, _our_alias(fleet), more.get(short, ()))) <= set(certs.cert_names(pem)):
            named[short] = certs.request_for(key, short)
    return dict(out, **named)


def _serves(fleet, name):
    """{machine: the mark of the certificate it shows the linked network's devices}, as its last report says (it has one for each
    linked network that calls it by that name). One that shows none, or only other linked networks', counts as up to date: those devices lose nothing with it. One that has not reported
    since the control node started is not in it. Without a control node nobody reports: a machine shows what is held here once
    it was applied after that came (one never applied shows nothing)."""
    from . import fleetstate, machineagent, rotate
    marks = {m: short_mark(c) for m, c in held(fleet, name).items()}
    if machineagent.control_host(fleet) is None:
        applied = fleetstate.read(fleet.dir).get("applied") or {}
        return {m: marks[m] for m, (h, _key) in _machines(fleet).items() if m in marks and (
            h.name not in applied or float(applied[h.name] or 0) > os.path.getmtime(alias_path(fleet, name, m)))}
    reports = os.environ.get("KIWI_AGENT_REPORTS")
    if not reports:
        return {}
    said = rotate.agent_reports(fleet, reports, rotate.reported(os.environ.get("KIWI_AGENTS_SEEN") or ""))[0]
    others = {mark(c) for n in federation.partners(fleet.dir) if n != name for c in held(fleet, n).values()}
    others |= {mark(util.read_text(p)) for p in glob.glob(os.path.join(ca_dir(fleet), "hosts", "*", "cert.pem"))}   # (Renderer.tls_for: this network's own)
    out = {}
    for short, (h, _key) in _machines(fleet).items():
        if short not in marks or (h.name in said and said[h.name] is None):
            continue
        shown = SERVES.findall(said.get(h.name) or "")
        old = [x[:16] for x in shown if x not in others]
        out[short] = marks[short] if not old or marks[short] in old else old[0]
    return out


def _fit(rows, said, more=()):
    """As many rows of {machine: text} as are said at a time, the first ones, beside what is `said` already. Each takes the room
    of its names in `more` as well."""
    out, room = {}, min(ROOM, ALL - len(json.dumps(said)))
    for m, text in rows.items():
        room -= len(json.dumps(text)) + len(m) + 6 + (len(json.dumps(more[m])) + len(m) + 6 if m in more else 0)
        if room < 0:
            break
        out[m] = text
    return out


def tell(fleet, name, entry):
    """What the linked network `name` (its entry of federation.partners) is told: certificates, requests and marks."""
    ca = ca_dir(fleet)
    pem, cross = os.path.join(ca, "kiwiCA.pem"), os.path.join(ca, certs.CROSS)
    out = {"trusts": mark(entry.get("ca"))}
    if os.path.isfile(pem):
        out["ca"] = certs.first_cert(util.read_text(pem))
        if os.path.isfile(cross):
            out["cross"] = util.read_text(cross)
    if (entry.get("seen_as") or {}).get("domain"):      # one domain on both sides: each signs what it calls the other's machines
        out["machines"] = sorted(_machines(fleet))
        reports = os.environ.get("KIWI_AGENT_REPORTS")
        last = (heard(os.path.join(os.path.dirname(reports), "links"), name) if reports else None) or {}
        more = services(fleet, entry.get("share") or [])
        out["has"] = {m: _whole(c) for m, c in held(fleet, name).items()}
        out["serves"] = _serves(fleet, name)
        out["services"] = {}            # (an earlier release says none: `_clean`, "names")
        out["requests"] = _fit(_missing(fleet, name, entry, more if last.get("names", True) else None), out, more)
        out["services"] = {m: more[m] for m in out["requests"] if m in more}     # (beside its request: never one without the other)
        if os.path.isfile(pem):
            has = last.get("has") or {}
            out["chain"] = certs.chain(ca)
            out["signed"] = _fit({m: c for m, c in signed(fleet, name).items()
                                  if has.get(m) != _whole(certs.first_cert(c) + out["chain"])}, out)
    return out


def told(fleet):
    """{linked network: what it is told}, for the master's VPN server (its setting link_info)."""
    return {name: tell(fleet, name, entry) for name, entry in sorted(federation.partners(fleet.dir).items())}


# ---- what a linked network says ------------------------------------------------------------------
def said(body):
    """[(linked network, what it said, or None where it was too much for a report)] of a master's report."""
    out = []
    for line in body.decode("utf-8", "replace").splitlines() if LINE.encode() in body else []:
        if not line.startswith(LINE):
            continue
        name, _, text = line[len(LINE):].partition(" ")
        if text == "-":
            out.append((name, None))
            continue
        try:
            got = json.loads(base64.b64decode(text, validate=True))
        except ValueError:
            continue
        if isinstance(got, dict):
            out.append((name, got))
    return out


def _clean(got):
    """What a linked network said, with nothing in it but texts of the kinds it may say."""
    def text(v, begin):
        return v if isinstance(v, str) and v.startswith(begin) and len(v) <= 32768 else ""

    def table(v, begin):
        rows = v.items() if isinstance(v, dict) else ()
        return {m: c for m, c in sorted(rows)[:MACHINES] if federation.LABEL.fullmatch(m) and text(c, begin)}

    def marks(v):
        return {str(m)[:63]: str(c)[:16] for m, c in list(v.items())[:MACHINES]} if isinstance(v, dict) else {}

    def names(v):
        return [m for m in v[:MACHINES] if isinstance(m, str) and federation.LABEL.fullmatch(m)] if isinstance(v, list) else None

    def words(v):           # (a name ends up in what openssl reads: nothing else than a name gets that far)
        rows = list(v.items())[:MACHINES] if isinstance(v, dict) else ()
        return {m: [n for n in got[:SERVICES] if isinstance(n, str) and SERVICE.fullmatch(n)] for m, got in rows
                if isinstance(m, str) and federation.LABEL.fullmatch(m) and isinstance(got, list)}

    cert, request = "-----BEGIN CERTIFICATE-----", "-----BEGIN CERTIFICATE REQUEST-----"
    out = {"ca": text(got.get("ca"), cert), "cross": text(got.get("cross"), cert), "chain": text(got.get("chain"), cert),
           "trusts": str(got.get("trusts") or "")[:64], "signed": table(got.get("signed"), cert),
           "requests": table(got.get("requests"), request), "has": marks(got.get("has")), "serves": marks(got.get("serves")),
           "machines": names(got.get("machines")), "services": words(got.get("services")), "names": "services" in got, "ended": got.get("ended") is True}
    return out


def keep(folder, name, got, now):
    """What the linked network `name` said, kept for `take` and `waits` (the control node's memory)."""
    util.make_folder(folder)
    util.write_text(os.path.join(folder, name + ".json"), json.dumps({"at": int(now), "said": got}) + "\n", 0o600)


def heard(folder, name):
    """What the linked network last said ({} where that was too much for a report); None: nothing since the control
    node started."""
    try:
        got = json.loads(util.read_text(os.path.join(folder, name + ".json")))["said"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return _clean(got) if got else {}


def next_ca(held_ca, was, ca, cross):
    """Which CA of a linked network counts after it said `ca` (and `cross`, its cross certificate): (the CA, the one
    before it while its rotation is under way), or None where nothing proves the CA it said.

    - the CA held: as it is; without a cross certificate its rotation is over, and the one before is forgotten;
    - the one before (`was`): the rotation was undone;
    - another one: only when the CA held, or the one before it (undone, and begun again), signed a cross certificate for
      its key, and it may sign no other names."""
    ca, known = certs.first_cert(ca), certs.certificates(held_ca)
    was = was or (known[1] if len(known) > 1 else None)     # (a link file made during a rotation has both)
    if mark(ca) == mark(held_ca):
        return known[0], was if cross else None
    if was and mark(ca) == mark(was):
        return ca, None
    if not cross:
        return None
    cross = certs.first_cert(cross)
    # signed by the CA held; or by the one before it: that rotation was undone and another one begun before it was heard
    by = next((c for c in (known[0], was) if c and certs.is_ca(cross) and certs.signed_by(cross, c)), None)
    # (a CA's certificate, not any the CA held signed: every machine of that network has one of those)
    if not (by and certs.is_ca(ca) and certs.signed_by(ca, ca)
            and certs.public_key(cross) == certs.public_key(ca) and certs.subject(cross) == certs.subject(ca)):
        return None
    before, after = certs.ca_permitted(by), certs.ca_permitted(ca)
    if before is not None and (not after or not set(after) <= set(before)):
        return None
    return ca, by


def why_not(fleet, by, alias, short, pem, partner_ca):
    """Why a certificate the linked network `by` signed for this network's machine `short` is not taken; "" when it is
    signed by that network's CA, for the machine's key now and for its names under `alias`."""
    key = os.path.join(ca_dir(fleet), "hosts", "%s.%s" % (short, _domain(fleet)), "privkey.pem")
    if not federation.LABEL.fullmatch(short) or not os.path.isfile(key):
        return "no machine of that name with a certificate here"
    if not certs.signed_by(pem, partner_ca):
        return "not signed by %s's CA" % by
    if certs.public_key(pem) != certs.public_key(key, private=True):
        return "for another key: it has a new one since the link file; send a new link file"
    if not {"%s.%s" % (short, alias), "*.%s.%s" % (short, alias)} <= set(certs.cert_names(pem)):
        return "for other names than %s.%s" % (short, alias)
    if not certs.loads(pem, key):
        return "a web server would not start with it"
    return ""


def alias_path(fleet, by, short):
    """Where this network keeps the certificate that `by` signed for its machine `short`."""
    return os.path.join(ca_dir(fleet), "hosts", "%s.%s" % (short, _domain(fleet)), "alias-%s.pem" % by)


def keep_signed(fleet, name, short, pem):
    """What this network's CA signed for the linked network's machine `short` outside of `_sign` (a link by one command, or by link files)
    is kept as well: the end of a CA rotation compares it with what that machine shows, and waited for ever where it was not here."""
    folder = os.path.join(ca_dir(fleet), FOLDER, name)
    util.make_folder(folder)
    util.write_text(os.path.join(folder, short + ".pem"), certs.first_cert(pem), 0o644)


def _sign(fleet, name, alias, asked, machines, more=None):
    """This network's CA signs what its devices call the linked network's `machines`, and the other names their web servers answer
    to (`more`: services), for the key of each request: only what is missing, from another CA, for another key, for other names
    or running out. (the machines signed, [(machine, why not)])"""
    ca = ca_dir(fleet)
    folder, done, bad = os.path.join(ca, FOLDER, name), [], []
    if not os.path.isfile(os.path.join(ca, "kiwiCA.key")):
        return [], []
    with util.dir_lock(ca):
        for short, request in asked.items():
            if short not in machines:
                continue
            path = os.path.join(folder, short + ".pem")
            names = signed_names(short, alias, (more or {}).get(short, ()))
            try:
                if os.path.isfile(path) and certs.kept(path) and certs.issued_by(path, os.path.join(ca, "kiwiCA.pem")) \
                        and set(certs.cert_names(path)) == set(names) \
                        and certs.public_key(util.read_text(path)) == certs.request_key(request):
                    continue
                pem = certs.first_cert(certs.sign_request(ca, request, names))
            except KiwiError as e:
                bad.append((short, str(e).splitlines()[0][:160]))
                continue
            util.make_folder(folder)
            util.write_text(path, pem, 0o644)
            done.append(short)
        for f in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
            if f.endswith(".pem") and f[:-len(".pem")] not in machines:     # a machine that network has no more
                os.remove(os.path.join(folder, f))
    return done, bad


def take(fleet, name, got, now=None):
    """What the linked network `name` said (`heard`), taken: ([what changed here], [what was not taken, and why]), a
    sentence each. The CA first, then the certificates it signed for this network's machines, then its machines'
    requests. Each part stands alone and is done again the next time: a cut between two of them loses nothing."""
    done, refused = [], []
    entry = federation.partners(fleet.dir).get(name)
    if entry is None or not got:
        return done, refused
    now = time.time() if now is None else now
    if got["ended"]:        # (its last words, link_goodbye: kept, since nothing says it again. The link here is its admin's to end)
        if not entry.get("ended"):
            federation.set_ended(fleet.dir, name, util.at(now, "%Y-%m-%d"))
            done.append("%s ended the link" % name)
        return done, refused
    if entry.get("ended"):
        federation.set_ended(fleet.dir, name, "")
        done.append("%s linked this network again" % name)
    ca = entry.get("ca")
    if ca and got["ca"]:
        try:
            new = next_ca(ca, entry.get("ca_was"), got["ca"], got["cross"])
        except KiwiError as e:
            new = None
            refused.append("%s's CA could not be read: %s" % (name, str(e).splitlines()[0][:160]))
        if new is None:
            if not refused:
                refused.append(OTHER % name)
        elif len(certs.certificates(ca)) > 1 or (mark(new[0]), mark(new[1])) != (mark(ca), mark(entry.get("ca_was"))):
            # A link file taken during rotation has both in ca. The first report can come after the finish.
            changed = mark(new[0]) != mark(ca)
            federation.set_ca(fleet.dir, name, new[0], new[1], util.at(now, "%Y-%m-%d") if changed else None)
            ca = new[0]
            if new[1]:
                done.append("the new CA of %s is known here, and the one before until its rotation ends" % name)
            elif changed:
                done.append("%s went back to the CA it had" % name)
            else:
                done.append("%s's rotation of its CA is over: the one before is forgotten" % name)
    alias = (entry.get("seen_as") or {}).get("domain")
    if not alias:
        return done, refused
    took = []
    for short, leaf in got["signed"].items() if ca else ():
        path, pem = alias_path(fleet, name, short), ""
        try:
            pem = certs.first_cert(leaf) + got["chain"]
            if os.path.isfile(path) and util.read_text(path) == pem:
                continue
            why = why_not(fleet, name, _our_alias(fleet), short, pem, ca)
        except KiwiError as e:
            why = str(e).splitlines()[0][:160]
        if why:
            refused.append("%s's certificate for %s: %s" % (name, short, why))
            continue
        util.write_text(path, pem, 0o644)
        took.append(short)
    if took:
        done.append("%s signed what its devices call %s" % (name, ", ".join(took)))
    if got["machines"] is not None:
        did, bad = _sign(fleet, name, alias, got["requests"], got["machines"], got["services"])
        if did:
            done.append("this network's CA signed what its devices call %s's %s" % (name, ", ".join(did)))
        refused += ["%s's %s is not signed: %s" % (name, m, why) for m, why in bad]
    return done, refused


def forget(fleet):
    """What was signed for a network that is linked no more goes, and what its CA signed for the machines here, and that a rotation
    does not wait for it: another network linked under its name would get them. The names of the first."""
    import glob
    import shutil
    from . import rotate
    folder, there = os.path.join(ca_dir(fleet), FOLDER), federation.partners(fleet.dir)
    gone = [n for n in (sorted(os.listdir(folder)) if os.path.isdir(folder) else []) if n not in there]
    for n in gone:
        shutil.rmtree(os.path.join(folder, n), ignore_errors=True)
    for path in glob.glob(os.path.join(glob.escape(ca_dir(fleet)), "hosts", "*", "alias-*.pem")):
        if os.path.basename(path)[len("alias-"):-len(".pem")] not in there:
            os.remove(path)
    rotate.ca_forget_skipped(fleet, there)
    return gone


# ---- the last words over a link that ends ---------------------------------------------------------
# Part of a master's role and of every machine's agent (each applies a stack, roles.goodbye_lines, machineagent.run_pieces). The stack
# that goes on next has no peer for a linked network that the running one has: that network's master is told once, while the link is
# still there (one of the same name with another VPN subnet was renumbered: its link goes on). It asks every minute (facts.py), so the running fed-link answers it for a little longer than that. One that has not
# shaken hands for three minutes is away or never joined: nobody waits for it.
GOODBYE = r'''
link_goodbye() { # DIR PREFIX RUNTIME < the next stack's fed-link.json (nothing: it has no linked network)
    local at=$1/$2-vpn-server/fed-link/fed-link.json said mesh now wait=''
    [ -s "$at" ] || return 0
    said=$(timeout 20 "$3" exec -i "$2-fed-link" python3 -c '
import ipaddress, json, sys
def mesh(r):
    return str(ipaddress.ip_network(r["mesh"], strict=False))
rows, new = json.load(open("/app/fed-link.json")), json.loads(sys.stdin.read().strip() or "[]")
gone = [r for r in rows if mesh(r) not in [mesh(x) for x in new] and r["name"] not in [x["name"] for x in new]]
for r in gone:
    r["tell"] = {"ended": True}
if gone:
    print(" ".join(mesh(r) for r in gone))
    print(json.dumps(rows))' 2>/dev/null) || return 0
    [ -n "$said" ] || return 0
    now=$(date +%s)
    for mesh in ${said%%$'\n'*}; do
        timeout 10 "$3" exec "$2-vpn-server" sh -c 'wg show wg-fed allowed-ips; wg show wg-fed latest-handshakes' 2>/dev/null </dev/null \
            | awk -v m="$mesh" -v now="$now" '{for (i = 2; i <= NF; i++) if ($i == m) k=$1} $1 == k && $2 ~ /^[0-9]+$/ && now - $2 < 180 {f=1} END {exit !f}' && wait=1
    done
    [ -n "$wait" ] || return 0
    { printf '%s\n' "${said#*$'\n'}" > "$at.new" && chmod 0644 "$at.new" && mv -f "$at.new" "$at"; } || return 0
    echo ":: a link to another network ends: its master is told"
    sleep "${KIWI_GOODBYE:-75}"
}
'''


# ---- who a rotation of this network's CA waits for -------------------------------------------------
def waits(fleet, folder):
    """[(linked network, why)]: those that do not know this network's new CA yet, or whose machines still have
    certificates from the old one. One that never had this network's CA loses nothing: not waited for, nor one left out
    (rotate.ca_skip)."""
    from . import rotate
    out, new = [], mark(util.read_text(os.path.join(ca_dir(fleet), "kiwiCA.pem")))
    skip = (rotate.load(fleet).get("ca") or {}).get("skip") or []
    for name, entry in sorted(federation.partners(fleet.dir).items()):
        if name in skip or entry.get("ended"):
            continue
        got = heard(folder, name)
        if got is None:
            out.append((name, "a linked network that has not answered over the link since the control node started"))
        elif not got:
            out.append((name, "a linked network that says more than a report holds: give it a new link file, then skip it"))
        elif got["trusts"] and got["trusts"] != new:
            out.append((name, "a linked network that does not know the new CA yet"))
        elif (entry.get("seen_as") or {}).get("domain"):
            mine = signed(fleet, name)
            late = [m for m in got["machines"] or [] if m not in mine or got["serves"].get(m) != short_mark(mine[m])]
            if late:
                out.append((name, "a linked network whose %s %s a certificate from the old CA"
                            % (", ".join(late[:3]) + (" and %d more" % (len(late) - 3) if len(late) > 3 else ""),
                               "has" if len(late) == 1 else "have")))
    return out
