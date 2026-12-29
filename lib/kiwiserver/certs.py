"""An internal certificate authority and per-host wildcard certificates.

ksslgen.sh, built in: one CA for the fleet (secrets/ca/kiwiCA.key + .pem next
to the fleet file) and, for every host that runs the reverse proxy and gives
no certificate of its own, a certificate for <hostname> and *.<hostname>
signed by it. The CA certificate is installed on every machine the fleet
builds, so the nodes trust each other's services; import kiwiCA.pem on your
own devices once and the browser warnings are gone.

Everything goes through the openssl binary — no Python crypto dependency.

The CA can be rotated (docs/design/rotate-ca-vpn.md): a new CA beside the old one, which signs a
cross certificate for the new one's key, so a client that trusts only the old CA still reaches
every machine; every machine's certificate is issued again by the new one; the old one goes when
everything trusts the new one (finish). kiwiCA.pem is then the new CA's certificate followed by the
old one's: what is trusted. The first certificate in it is the one that signs.
"""
import ipaddress
import os
import re
import ssl
import subprocess
import time

from . import util
from .util import KiwiError

CA_SUBJECT = "/C=NZ/ST=kiwi/L=kiwi/O=kiwi/OU=kiwi/CN=kiwiCA"
# tls.ca_key: the kinds of key the network's CA can have, how openssl makes one, and the digest its
# signatures use (None: the algorithm has its own). Browsers and Android take RSA and ECDSA; an Ed25519
# CA only clients built on OpenSSL or Go (curl, Python, Node, restic): docs/design/rotate-ca-vpn.md
CA_KEYS = {
    "rsa4096": (["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:4096"], "-sha256", "RSA-4096"),
    "ecdsa-p384": (["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"], "-sha384", "ECDSA P-384"),
    "ecdsa-p256": (["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"], "-sha256", "ECDSA P-256"),
    "ed25519": (["-algorithm", "ED25519"], None, "Ed25519"),
}
CA_KEY = "rsa4096"
_DNS_LABEL = re.compile(r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
CROSS = "kiwiCA.cross.pem"      # the new CA's key, signed by the old CA: while a rotation is under way
OLD_KEY, OLD_PEM = "kiwiCA.old.key", "kiwiCA.old.pem"
DAYS = 3650        # the CA
CERT_DAYS = 825    # a host certificate: the longest lifetime browsers still accept
RENEW_DAYS = 30    # a certificate is issued again when fewer days are left (renew_window)
clock = time.time  # (the tests' clock)


def _openssl(args, **kw):
    try:
        return subprocess.run(["openssl"] + args, check=True, capture_output=True, text=True, **kw)
    except FileNotFoundError:
        raise KiwiError("openssl is required to create certificates")
    except subprocess.CalledProcessError as e:
        raise KiwiError("openssl %s failed: %s" % (args[0], (e.stderr or "").strip().splitlines()[-1:]))


def ca_key_kind(name):
    """tls.ca_key checked: one of CA_KEYS (None: the default)."""
    name = str(name or CA_KEY).strip().lower()
    if name not in CA_KEYS:
        raise KiwiError("tls.ca_key: %r is not a kind of key the CA can have (%s)" % (name, ", ".join(CA_KEYS)))
    return name


def _new_key(path, kind):
    """A private key of this kind (CA_KEYS) at path, only root may read it."""
    _openssl(["genpkey"] + CA_KEYS[ca_key_kind(kind)][0] + ["-out", path + ".tmp"])
    os.chmod(path + ".tmp", 0o600)
    util.settle(path + ".tmp", path)


def key_kind(key_or_pem, private=False):
    """The CA_KEYS name of a private key file (private=True) or of a certificate (PEM text), or ''."""
    if private:
        out = _openssl(["pkey", "-in", key_or_pem, "-noout", "-text_pub"]).stdout
    else:
        out = _openssl(["x509", "-noout", "-text"], input=first_cert(key_or_pem)).stdout
    if "ED25519" in out.upper():
        return "ed25519"
    if "P-384" in out or "secp384r1" in out:
        return "ecdsa-p384"
    if "P-256" in out or "prime256v1" in out:
        return "ecdsa-p256"
    m = re.search(r"Public-Key: \((\d+) bit\)", out)
    return "rsa%s" % m.group(1) if m and "modulus" in out.lower() else ""


def _digest(ca_key):
    """The digest argument for signing with this CA key: [] for Ed25519."""
    kind = key_kind(ca_key, private=True)
    d = CA_KEYS.get(kind, (None, "-sha256"))[1]
    return [d] if d else []


def first_cert(pem):
    """The first certificate of PEM text: in kiwiCA.pem, the CA that signs."""
    m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----\n?", str(pem or ""), re.S)
    if not m:
        raise KiwiError("no certificate in it")
    return m.group(0) if m.group(0).endswith("\n") else m.group(0) + "\n"


def certificates(pem):
    """Every certificate of PEM text, in order."""
    return [m if m.endswith("\n") else m + "\n"
            for m in re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----\n?", str(pem or ""), re.S)]


def constraint_domains(names):
    """tls.name_constraints checked, for config's check and before any key is made: the domains, without blanks around them and
    without one leading dot. An empty list is no constraint, on purpose (the setting's default): the CA may then sign any name.
    An empty entry is refused, not skipped: a list of nothing else would make a CA without a constraint. What is no plain
    domain is refused too: it goes into openssl's extension text, where a comma or a line break starts another entry."""
    if names is None:
        return []
    if not isinstance(names, (list, tuple)):       # "", false, 0, {}: a setting that is no list is no request for "no constraint"
        raise KiwiError("tls.name_constraints must be a list of domains")
    domains = []
    for name in names:
        d = name.strip().removeprefix(".") if isinstance(name, str) else ""
        if len(d) > 253 or not all(_DNS_LABEL.fullmatch(label) for label in d.split(".")):
            raise KiwiError("tls.name_constraints: %r is not a domain like home or my.corp (letters, digits and hyphens between "
                            "single dots; no wildcard, no dot at the end)" % (name,))
        domains.append(d)
    return domains


# The addresses a CA with a constraint may sign for (the netboot app's certificate names its machine's LAN address): those of a LAN
# or a VPN. Without them in the constraint a stolen key signed for every address there is (backlog 660)
PRIVATE = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "fc00::/7", "fe80::/10"))


def _address(name):
    """The IP address a name is, or None."""
    try:
        return ipaddress.ip_address(name)
    except ValueError:
        return None


def may_sign_address(pem, address):
    """May the CA certificates of a PEM text sign for this IP address? One without a constraint for addresses signs for any."""
    at = ipaddress.ip_address(address)
    for one in certificates(pem):
        out = _openssl(["x509", "-noout", "-ext", "nameConstraints"], input=one).stdout
        nets = [ipaddress.ip_network((net, bin(int(ipaddress.ip_address(mask))).count("1"))) for net, mask in re.findall(r"IP:([^/\s]+)/(\S+)", out)]
        if nets and not any(at in n for n in nets):
            return False
    return True


def may_sign_onion(names):
    """Does tls.name_constraints leave a CA the .onion names? As openssl compares names: capitals are the same letters."""
    domains = constraint_domains(names)
    return not domains or any(d.lower() == "onion" for d in domains)


def _public_addresses(ca_dir):
    """The addresses of no LAN that the machines' certificates name now: a new CA goes on signing for them."""
    folder = os.path.join(ca_dir, "hosts")
    crts = [os.path.join(folder, d, "cert.pem") for d in sorted(os.listdir(folder))] if os.path.isdir(folder) else []
    found = {a for c in crts if os.path.isfile(c) for a in map(_address, cert_names(c)) if a}
    return sorted((a for a in found if not any(a in n for n in PRIVATE)), key=str)


def _permitted(domains):
    """The value of a name constraint that permits these domains and every name below them, and the addresses of LANs (PRIVATE);
    an IP address among the names, or an address object (_public_addresses), permits that one too. Domains as RFC 5280 (4.2.1.10) writes a
    dNSName: without a leading dot. With one, a client that trusts only the old CA is locked out by the cross certificate from the
    start of a rotation: Android 16 and Java 21.0.1 and 17.0.9 find no name inside it (OpenSSL, Go and Java 21.0.13 do; measured
    27 Dec 2026: docs/design/rotate-ca-vpn.md)."""
    nets = PRIVATE + tuple(ipaddress.ip_network(a) for a in map(_address, domains) if a)
    return ",".join(["permitted;DNS:" + d for d in domains if isinstance(d, str)] +
                    ["permitted;IP:%s/%s" % (n.network_address.exploded, n.netmask.exploded) for n in nets])


def _ca_argv(key, subject, days, domains, digest):
    argv = ["req", "-x509", "-new", "-nodes", "-key", key] + digest + ["-days", str(days),
            "-subj", subject, "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign"]
    if domains:
        argv += ["-addext", "nameConstraints=critical," + _permitted(domains)]
    return argv


def _ensure_ca(ca_dir, days=DAYS, name_constraints=(), key_type=None):
    """kiwiCA.key / kiwiCA.pem in ca_dir, created on first use. With name
    constraints the CA can only sign names under the given domains — a
    stolen kiwiCA.key is then worthless for anything else, which matters
    because every machine built trusts it. `key_type`: tls.ca_key (CA_KEYS)."""
    key = os.path.join(ca_dir, "kiwiCA.key")
    pem = os.path.join(ca_dir, "kiwiCA.pem")
    has = util.there(key), util.there(pem)
    if all(has):
        return key, pem
    # A first render can stop after publishing the CA certificate. Only its own staged key can finish it.
    if has == (False, True) and util.there(key + ".new") and _matches(key + ".new", util.read_text(pem)):
        util.settle(key + ".new", key)
        return key, pem
    if any(has):
        raise KiwiError("%s: only one of kiwiCA.key / kiwiCA.pem exists — restore the other or remove both" % ca_dir)
    util.guard_store_dir(ca_dir)        # a locked store: no new CA in a folder on disk (23 Nov 2026)
    kind, domains = ca_key_kind(key_type), constraint_domains(name_constraints)        # refused before a key is made
    util.make_folder(ca_dir)
    util.say("creating the network's CA in %s (keep kiwiCA.key private, import kiwiCA.pem on your devices)" % ca_dir)
    _new_key(key + ".new", kind)
    argv = _ca_argv(key + ".new", CA_SUBJECT, days, domains, [CA_KEYS[kind][1]] if CA_KEYS[kind][1] else [])
    util.write_text(pem, _openssl(argv).stdout, 0o644)
    util.settle(key + ".new", key)
    return key, pem


def chain(ca_dir):
    """What follows a machine's certificate in its fullchain: the cross certificate while a rotation is
    under way (a client that trusts only the old CA follows it there), else the CA's own."""
    # Trust changes before the machines do. CROSS itself goes into place last at begin and goes away
    # last at finish or undo, so it alone cannot say which chain to write.
    trusted, cross = util.read_text(os.path.join(ca_dir, "kiwiCA.pem")), os.path.join(ca_dir, CROSS)
    if len(certificates(trusted)) > 1:              # (or a CA of one's own with what signed it: its chain is not the cross certificate)
        for path in (cross, cross + ".new"):
            if os.path.isfile(path) and public_key(util.read_text(path)) == public_key(first_cert(trusted)):
                return util.read_text(path)
    return first_cert(trusted)


def issued_by(cert_path, ca_pem_path):
    """Was the certificate at cert_path issued by the CA that signs now (the first one of kiwiCA.pem)?
    By name, as openssl looks for an issuer: a rotated CA has a name of its own."""
    try:
        issuer = _openssl(["x509", "-in", cert_path, "-noout", "-issuer", "-nameopt", "RFC2253"]).stdout.split("=", 1)[1].strip()
        subject = _openssl(["x509", "-noout", "-subject", "-nameopt", "RFC2253"],
                           input=first_cert(util.read_text(ca_pem_path))).stdout.split("=", 1)[1].strip()
    except (KiwiError, IndexError, OSError):
        return False
    return issuer == subject


def cert_names(pem_path):
    """The DNS names and IP addresses of a certificate: a file, or PEM text."""
    if "-----BEGIN" in str(pem_path):
        out = _openssl(["x509", "-noout", "-ext", "subjectAltName"], input=str(pem_path)).stdout
    else:
        out = _openssl(["x509", "-in", pem_path, "-noout", "-ext", "subjectAltName"]).stdout
    parts = [p.strip() for p in out.replace("\n", ",").split(",")]
    return [p[4:] for p in parts if p.startswith("DNS:")] + [p[11:] for p in parts if p.startswith("IP Address:")]


def _san(name):
    """A subjectAltName entry: an IP address as one (the netboot app's LAN address), else a DNS name."""
    try:
        return "IP:%s" % ipaddress.ip_address(name)
    except ValueError:
        return "DNS:%s" % name


def ca_permitted(pem):
    """The domains the CA certificates of a PEM text may sign names under: their name constraints' permitted DNS entries,
    without the leading dot some CAs write. None: one of them has no constraint, it may sign any name; []: one of them permits
    no domain. Every certificate of the text counts, because whoever imports it trusts them all (one behind the first, without
    a constraint, was not looked at until 29 Dec 2026)."""
    every, permitted = certificates(pem), []
    if not every:
        raise KiwiError("not a certificate")
    for one in every:
        out, inside, mine = _openssl(["x509", "-noout", "-ext", "nameConstraints"], input=one).stdout, False, []
        if "Name Constraints" not in out:
            return None
        for line in out.splitlines():
            line = line.strip()
            if line.endswith(":") and not line.startswith("DNS:"):
                inside = line == "Permitted:"
            elif inside and line.startswith("DNS:"):
                mine.append(line[4:].strip().lstrip(".").lower())
        if not mine:
            return []
        permitted += [d for d in mine if d not in permitted]
    return permitted


def public_key(pem, private=False):
    """The public key (PEM text) of a certificate, or of a private key file (private=True)."""
    if private:
        return _openssl(["pkey", "-in", pem, "-pubout"]).stdout
    return _openssl(["x509", "-noout", "-pubkey"], input=pem).stdout


def subject(pem):
    """The name of the first certificate of PEM text, as openssl prints it."""
    return _openssl(["x509", "-noout", "-subject", "-nameopt", "RFC2253"], input=str(pem)).stdout.strip()


def request_for(key_path, cn):
    """A certificate request (PEM text, public) for the key at key_path: what a partner's CA signs."""
    return _openssl(["req", "-new", "-key", key_path, "-subj", "/O=kiwi/CN=%s" % cn]).stdout


def request_key(request):
    """The public key (PEM text) of a certificate request."""
    return _openssl(["req", "-noout", "-pubkey"], input=str(request)).stdout


def is_ca(pem):
    """May the first certificate of PEM text sign others (basicConstraints CA:TRUE)?"""
    try:
        return "CA:TRUE" in _openssl(["x509", "-noout", "-ext", "basicConstraints"], input=str(pem)).stdout
    except KiwiError:
        return False


def loads(pem, key_path):
    """Would a web server start with this fullchain (PEM text) and the private key at key_path? A certificate it cannot
    read, one for another key or a key too short for it keeps nginx down, every page of the machine with it."""
    import tempfile
    with tempfile.TemporaryDirectory(prefix="kiwi-loads-") as tmp:
        path = os.path.join(tmp, "fullchain.pem")
        util.write_text(path, str(pem))
        try:
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(path, key_path)
        except (OSError, ValueError):       # (ssl.SSLError is an OSError)
            return False
    return True


def sign_request(ca_dir, request, names, days=CERT_DAYS):
    """A certificate (leaf, then the CA: a fullchain) of the CA in ca_dir for exactly these names,
    for the key of a request (PEM text): only its key is taken from it, the names are the
    signer's. Another network's CA signing a machine's names as that network calls it
    (federation, translated at the link). The CA must exist."""
    ca_key, ca_pem = os.path.join(ca_dir, "kiwiCA.key"), os.path.join(ca_dir, "kiwiCA.pem")
    if not (os.path.isfile(ca_key) and os.path.isfile(ca_pem)):
        raise KiwiError("%s: no CA there to sign with" % ca_dir)
    if "-----BEGIN CERTIFICATE REQUEST-----" not in str(request or ""):
        raise KiwiError("not a certificate request")
    import tempfile
    with tempfile.TemporaryDirectory(prefix="kiwi-sign-") as tmp:
        csr, ext, crt = (os.path.join(tmp, n) for n in ("request.csr", "ext.cnf", "cert.pem"))
        util.write_text(csr, str(request))
        _openssl(["req", "-in", csr, "-noout", "-verify"])          # its key made it: not someone else's
        util.write_text(ext, "authorityKeyIdentifier=keyid,issuer\nbasicConstraints=CA:FALSE\n"
                             "keyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
                             "subjectAltName=%s\n" % ",".join("DNS:%s" % n for n in names))
        _openssl(["x509", "-req", "-in", csr, "-CA", ca_pem, "-CAkey", ca_key, "-CAcreateserial",
                  "-days", str(days)] + _digest(ca_key) + ["-extfile", ext, "-out", crt])
        return util.read_text(crt) + chain(ca_dir)


def sign_for(ca_dir, key_path, names, days=CERT_DAYS):
    """sign_request for the key at key_path, which stays where it is."""
    return sign_request(ca_dir, request_for(key_path, names[0]), names, days)


def signed_by(cert_pem, ca_pem):
    """Was the first certificate of cert_pem (PEM text) signed by the CA ca_pem (PEM text)? By that one: the CAs this
    computer trusts do not count."""
    import tempfile
    with tempfile.TemporaryDirectory(prefix="kiwi-verify-") as tmp:
        c, a = os.path.join(tmp, "cert.pem"), os.path.join(tmp, "ca.pem")
        util.write_text(c, str(cert_pem))
        util.write_text(a, str(ca_pem))
        return subprocess.run(["openssl", "verify", "-no-CApath", "-no-CAstore", "-CAfile", a, c], capture_output=True).returncode == 0


def cert_valid(pem_path, min_days=30):
    r = subprocess.run(["openssl", "x509", "-in", pem_path, "-noout", "-checkend", str(min_days * 86400)],
                       capture_output=True)
    return r.returncode == 0


def renew_window(start, end, days):
    """Seconds before its end a certificate valid from `start` to `end` is renewed: `days`, or the last
    third of its life when that is shorter. One that lives fewer days than that was renewed by every
    render, and its machine always had changes not applied yet (tls.cert_days 30 or fewer; 8 Dec 2026)."""
    return min(days * 86400, max(0, end - start) / 3)


def lifetime(pem_path):
    """(not before, not after) of a certificate in seconds since the epoch, or None."""
    try:
        r = subprocess.run(["openssl", "x509", "-in", pem_path, "-noout", "-startdate", "-enddate"],
                           capture_output=True, text=True)
    except OSError:
        return None
    got = dict(line.split("=", 1) for line in r.stdout.splitlines() if "=" in line) if r.returncode == 0 else {}
    try:
        return ssl.cert_time_to_seconds(got["notBefore"]), ssl.cert_time_to_seconds(got["notAfter"])
    except (KeyError, ValueError):
        return None


def kept(pem_path, days=RENEW_DAYS, now=None):
    """True while a certificate is not to be renewed yet: more than its renew_window is left."""
    life = lifetime(pem_path) if os.path.isfile(pem_path) else None
    if not life:
        return False
    return life[1] - (clock() if now is None else now) > renew_window(life[0], life[1], days)


def _usable(ca_dir, key, full, crt):
    """A cut between files can leave a good certificate beside another one's chain or private key."""
    if not (os.path.isfile(key) and os.path.isfile(full) and kept(crt)):
        return False
    return (util.read_bytes(full) == util.read_bytes(crt) + chain(ca_dir).encode()
            and loads(util.read_text(full), key) and issued_by(crt, os.path.join(ca_dir, "kiwiCA.pem")))


def _issue(ca_dir, key, full, crt, cn, sans, days, new_key=False):
    """Sign before replacing anything. The key goes last, when both files for it are there."""
    ca_key, ca_pem = os.path.join(ca_dir, "kiwiCA.key"), os.path.join(ca_dir, "kiwiCA.pem")
    signing = key + ".tmp" if new_key else key
    ext = os.path.join(os.path.dirname(key), "ext.cnf")
    if new_key:
        _openssl(["genrsa", "-out", signing, "4096"])
        os.chmod(signing, 0o600)
    csr = _openssl(["req", "-new", "-key", signing, "-subj", "/C=NZ/ST=kiwi/L=kiwi/O=kiwi/OU=kiwi/CN=%s" % cn]).stdout
    util.write_text(ext, "authorityKeyIdentifier=keyid,issuer\nbasicConstraints=CA:FALSE\n"
                         "keyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
                         "subjectAltName=%s\n" % ",".join(sans))
    try:
        leaf = _openssl(["x509", "-req", "-CA", ca_pem, "-CAkey", ca_key, "-CAcreateserial",
                         "-days", str(days)] + _digest(ca_key) + ["-extfile", ext], input=csr).stdout
    finally:
        os.unlink(ext)
    util.write_text(full, leaf + chain(ca_dir), 0o644)
    util.write_text(crt, leaf, 0o644)
    if new_key:
        util.settle(signing, key)


def _ensure_host_cert(ca_dir, hostname, days=CERT_DAYS, ca_days=DAYS, name_constraints=(), aliases=(), names=(), key_type=None):
    """(privkey.pem, fullchain.pem) for hostname and *.hostname, reused while
    they exist, cover the names and are not to be renewed yet (kept). `aliases`: other names of the
    machine (and *. of each), the name a linked network with the same domain gives it. `names`:
    names of its parts that are not under its own name (a part named by service, vault.home, or one
    that moved here and kept its name, vault.quince.home): each as it is."""
    _ensure_ca(ca_dir, ca_days, name_constraints, key_type)
    d = os.path.join(ca_dir, "hosts", hostname)
    key = os.path.join(d, "privkey.pem")
    full = os.path.join(d, "fullchain.pem")
    crt = os.path.join(d, "cert.pem")
    names = sorted(set(names) - {hostname})
    want = [hostname, "*." + hostname] + [n for a in aliases for n in (a, "*." + a)] + names
    if _usable(ca_dir, key, full, crt) and set(cert_names(crt)) >= set(want):
        return key, full
    util.make_folder(d)
    util.say("issuing a certificate for %s and *.%s%s" % (hostname, hostname, "".join(" and %s" % a for a in list(aliases) + names)))
    # The key stays, so what a partner's CA signed for it (alias-*.pem, federation) still fits.
    _issue(ca_dir, key, full, crt, hostname, ["DNS:%s" % n for n in want], days, new_key=not os.path.isfile(key))
    return key, full


def _ensure_names_cert(ca_dir, label, names, days=CERT_DAYS, ca_days=DAYS, name_constraints=(), own=False, key_type=None):
    """(privkey.pem, fullchain.pem) for exactly these names, kept under hosts/<label>: reused
    while they exist, cover the names and are not to be renewed yet (kept). For names that are
    not a machine's own, like the addresses of its hidden services, or an IP address (the
    netboot app's LAN address, which the installers ask for by address). `own`: signed by itself,
    not by the fleet's CA (a CA limited to the fleet's names cannot vouch for others)."""
    names = sorted(set(names))
    if not names:
        raise KiwiError("a certificate needs a name")
    d = os.path.join(ca_dir, "hosts", label)
    key, full, crt = os.path.join(d, "privkey.pem"), os.path.join(d, "fullchain.pem"), os.path.join(d, "cert.pem")
    if own:
        if not os.path.isfile(crt) and os.path.isfile(key) and kept(full) and loads(util.read_text(full), key) and set(cert_names(full)) == set(names):
            return key, full
        util.make_folder(d)
        util.say("making a certificate of its own for %s" % ", ".join(names))
        leaf = _openssl(["req", "-x509", "-newkey", "rsa:4096", "-nodes", "-days", str(max(days, 3650)), "-sha256",
                         "-subj", "/C=NZ/ST=kiwi/L=kiwi/O=kiwi/OU=kiwi/CN=%s" % label,
                         "-addext", "subjectAltName=%s" % ",".join(_san(n) for n in names), "-keyout", key + ".tmp"]).stdout
        os.chmod(key + ".tmp", 0o600)
        util.write_text(full, leaf, 0o644)
        util.settle(key + ".tmp", key)
        if os.path.isfile(crt):        # the CA used to sign it: a rotation must leave it alone now
            os.unlink(crt)
        return key, full
    _ensure_ca(ca_dir, ca_days, name_constraints, key_type)
    if _usable(ca_dir, key, full, crt) and set(cert_names(crt)) == set(names):
        return key, full
    util.make_folder(d)
    util.say("issuing a certificate for %s" % ", ".join(names))
    _issue(ca_dir, key, full, crt, label, [_san(n) for n in names], days, new_key=True)
    return key, full


def ensure_ca(ca_dir, days=DAYS, name_constraints=(), key_type=None):
    """The fleet's CA (_ensure_ca), made by one command at a time: two at once made two CAs."""
    with util.dir_lock(ca_dir):
        return _ensure_ca(ca_dir, days, name_constraints, key_type)


def ensure_host_cert(ca_dir, hostname, days=CERT_DAYS, ca_days=DAYS, name_constraints=(), aliases=(), names=(), key_type=None):
    """A machine's certificate (_ensure_host_cert), one command at a time per CA folder: two at once
    could keep the key of one with the certificate of the other. `key_type`: tls.ca_key, for a CA that is made with it."""
    with util.dir_lock(ca_dir):
        return _ensure_host_cert(ca_dir, hostname, days, ca_days, name_constraints, tuple(aliases), tuple(names), key_type)


def ensure_names_cert(ca_dir, label, names, days=CERT_DAYS, ca_days=DAYS, name_constraints=(), own=False, key_type=None):
    """A certificate for these names (_ensure_names_cert), one command at a time per CA folder."""
    with util.dir_lock(ca_dir):
        return _ensure_names_cert(ca_dir, label, names, days, ca_days, name_constraints, own, key_type)


# ---- rotating the CA (docs/design/rotate-ca-vpn.md) ---------------------------------------
def under_way(ca_dir):
    """Is a rotation of the CA under way (the cross certificate is there)?"""
    return os.path.isfile(os.path.join(ca_dir, CROSS))


def undo_begun(ca_dir):
    """Was undoing the rotation cut off? The old CA's key signs again, and the cross certificate is still there."""
    return under_way(ca_dir) and not _matches(os.path.join(ca_dir, "kiwiCA.key"), util.read_text(os.path.join(ca_dir, CROSS)))


def _matches(key, pem_text):
    """Does the private key at `key` belong to the first certificate of pem_text?"""
    return public_key(key, private=True).strip() == public_key(first_cert(pem_text)).strip()


def _sign_ca_key(issuer_key, issuer_pem, subject_pem, subject_key, domains, days, out):
    """A certificate for the CA subject_pem's name and key, signed by another CA (a cross certificate):
    a CA itself, with the same name constraints."""
    import tempfile
    with tempfile.TemporaryDirectory(prefix="kiwi-cross-") as tmp:
        csr, ext, cert = (os.path.join(tmp, n) for n in ("ca.csr", "ext.cnf", "subject.pem"))
        util.write_text(cert, subject_pem)
        _openssl(["x509", "-x509toreq", "-in", cert, "-signkey", subject_key, "-out", csr])
        util.write_text(ext, "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
                             "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n" +
                        ("nameConstraints=critical,%s\n" % _permitted(domains) if domains else ""))
        _openssl(["x509", "-req", "-in", csr, "-CA", issuer_pem, "-CAkey", issuer_key, "-CAcreateserial",
                  "-days", str(days)] + _digest(issuer_key) + ["-extfile", ext, "-out", out])


def _reissue(ca_dir, label):
    """The certificate under hosts/<label> issued again by the CA that signs now: the same key, the same
    names, as long as it was meant to live. False when there is none to issue again (one of its own)."""
    d = os.path.join(ca_dir, "hosts", label)
    key, crt, full = (os.path.join(d, n) for n in ("privkey.pem", "cert.pem", "fullchain.pem"))
    if not (os.path.isfile(key) and os.path.isfile(crt)):
        return False
    names = cert_names(crt)
    life = lifetime(crt)
    days = max(1, int(round((life[1] - life[0]) / 86400))) if life else CERT_DAYS
    cn = _openssl(["x509", "-in", crt, "-noout", "-subject", "-nameopt", "RFC2253"]).stdout.split("CN=", 1)[-1].split(",")[0].strip()
    _issue(ca_dir, key, full, crt, cn or label, [_san(n) for n in names], days)
    return True


def reissue_all(ca_dir):
    """Every machine's certificate of this CA folder issued again by the CA that signs now. The labels."""
    hosts = os.path.join(ca_dir, "hosts")
    done = []
    for label in sorted(os.listdir(hosts)) if os.path.isdir(hosts) else []:
        if _reissue(ca_dir, label):
            done.append(label)
    return done


def _rechain(ca_dir):
    """Every machine's fullchain made again, keeping its certificate if it still fits the key."""
    hosts = os.path.join(ca_dir, "hosts")
    for label in sorted(os.listdir(hosts)) if os.path.isdir(hosts) else []:
        crt, full = os.path.join(hosts, label, "cert.pem"), os.path.join(hosts, label, "fullchain.pem")
        key = os.path.join(hosts, label, "privkey.pem")
        if os.path.isfile(crt) and os.path.isfile(key):
            text = util.read_text(crt) + chain(ca_dir)
            if loads(text, key):
                util.write_text(full, text, 0o644)
            else:
                _reissue(ca_dir, label)


def ca_subject(when=None):
    """A rotated CA's name: kiwiCA and when it was made, so that it differs from every CA before it."""
    return CA_SUBJECT + time.strftime(" %Y-%m-%d %H:%M:%S", time.gmtime(when or clock()))


def begin_rotation(ca_dir, key_type=None, days=DAYS, name_constraints=()):
    """A new CA beside the old one: its own key (tls.ca_key) and name, the name constraints configured NOW (not the old CA's); the old
    one signs a cross certificate for it. kiwiCA.key is the new one's key, kiwiCA.pem the new one's
    certificate and then the old one's (both are trusted), the old ones kept as kiwiCA.old.*. Then every
    machine's certificate is issued again by the new one. The labels issued again."""
    with util.dir_lock(ca_dir):
        key, pem = os.path.join(ca_dir, "kiwiCA.key"), os.path.join(ca_dir, "kiwiCA.pem")
        if not (os.path.isfile(key) and os.path.isfile(pem)):
            raise KiwiError("%s: this network has no CA yet: nothing to rotate" % ca_dir)
        if under_way(ca_dir):
            raise KiwiError("a rotation of the CA is under way already: finish it, or undo it")
        kind, domains = ca_key_kind(key_type), constraint_domains(name_constraints)
        domains += _public_addresses(ca_dir) if domains else []
        old_only, nxt_key, cross = (os.path.join(ca_dir, n) for n in (OLD_PEM, "kiwiCA.next.key", CROSS))
        before = util.read_text(pem)
        trusted = certificates(before)
        # Until both are trusted we can start over. After that keep the very CA another machine
        # may already trust, even if the cut came before its key took the old one's place.
        cut = (len(trusted) > 1 and os.path.isfile(cross + ".new") and os.path.isfile(old_only)
               and trusted[1:] == certificates(util.read_text(old_only)))
        if cut and not _matches(nxt_key if os.path.isfile(nxt_key) else key, trusted[0]):
            raise KiwiError("%s: restore the CA certificate and its private key from a network backup" % ca_dir)
        if not cut:
            if not _matches(key, before):
                raise KiwiError("%s: kiwiCA.key is not the key of kiwiCA.pem: restore them as they were" % ca_dir)
            util.write_text(old_only, before, 0o644)        # (a CA of one's own: with what signed it)
            util.write_bytes(os.path.join(ca_dir, OLD_KEY), util.read_bytes(key), 0o600)
            _new_key(nxt_key, kind)
            new = _openssl(_ca_argv(nxt_key, ca_subject(), days, domains, [CA_KEYS[kind][1]] if CA_KEYS[kind][1] else [])).stdout
            _sign_ca_key(key, old_only, new, nxt_key, domains, days, cross + ".tmp")
            util.settle(cross + ".tmp", cross + ".new")
            util.write_text(pem, new + before, 0o644)
        if os.path.isfile(nxt_key):
            util.settle(nxt_key, key)
        labels = reissue_all(ca_dir)
        util.settle(cross + ".new", cross)
        return labels


def _end_rotation(ca_dir):
    # A killed write_bytes cannot clean up its temporary copy of the old CA's key.
    for n in os.listdir(ca_dir):
        if n != OLD_KEY and util.NEXT.sub("", n) == OLD_KEY:
            os.unlink(os.path.join(ca_dir, n))
    # OLD_PEM is the first file of begin, even before there is a cross certificate to undo.
    for n in ("kiwiCA.next.key.tmp", "kiwiCA.next.key", "kiwiCA.next.pem", CROSS + ".tmp", CROSS + ".new",
              "kiwiCA.old.srl", OLD_PEM, OLD_KEY, CROSS):
        path = os.path.join(ca_dir, n)
        if os.path.isfile(path):
            os.unlink(path)


def finish_begun(ca_dir):
    """Was Finish cut off after it let the old CA go? Nothing but Finish leads out of it."""
    if not under_way(ca_dir) or undo_begun(ca_dir):
        return False
    return not all(os.path.isfile(os.path.join(ca_dir, n)) for n in (OLD_PEM, OLD_KEY)) \
        or len(certificates(util.read_text(os.path.join(ca_dir, "kiwiCA.pem")))) < 2


def finished_rotation(ca_dir):
    """Only the new certificate and its key remain after Finish."""
    try:
        pem = util.read_text(os.path.join(ca_dir, "kiwiCA.pem"))
        return not any(os.path.lexists(os.path.join(ca_dir, n)) for n in (CROSS, OLD_KEY, OLD_PEM)) \
            and len(certificates(pem)) == 1 and _matches(os.path.join(ca_dir, "kiwiCA.key"), pem)
    except (OSError, KiwiError, ValueError):
        return False


def finish_rotation(ca_dir):
    """The old CA goes: kiwiCA.pem is the new one alone, every fullchain ends with it."""
    with util.dir_lock(ca_dir):
        if not under_way(ca_dir):
            raise KiwiError("no rotation of the CA is under way")
        key, pem = os.path.join(ca_dir, "kiwiCA.key"), os.path.join(ca_dir, "kiwiCA.pem")
        # (undo puts the old CA's key back first: the new one's is gone then, and its certificate must not stay alone)
        if not (_matches(key, util.read_text(os.path.join(ca_dir, CROSS))) and _matches(key, util.read_text(pem))):
            raise KiwiError("undoing the rotation of the CA was cut off: undo it again")
        util.write_text(pem, first_cert(util.read_text(pem)), 0o644)
        _rechain(ca_dir)
        _end_rotation(ca_dir)


def undo_rotation(ca_dir):
    """The way back while a rotation is under way: the old CA signs again and is the only one trusted;
    every machine's certificate is issued again by it (the same keys). The labels issued again."""
    with util.dir_lock(ca_dir):
        old_key, old_pem = os.path.join(ca_dir, OLD_KEY), os.path.join(ca_dir, OLD_PEM)
        key, pem = os.path.join(ca_dir, "kiwiCA.key"), os.path.join(ca_dir, "kiwiCA.pem")
        if not os.path.isfile(old_pem):
            # A cut at the very last unlink of undo. At the same point of finish the cross
            # certificate belongs to the key we kept, and the old one cannot be brought back.
            if under_way(ca_dir) and not _matches(key, util.read_text(os.path.join(ca_dir, CROSS))) and _matches(key, util.read_text(pem)):
                os.unlink(os.path.join(ca_dir, CROSS))
                return []
            if under_way(ca_dir):
                raise KiwiError("finishing the rotation of the CA was cut off, and the old CA is gone: finish it again")
            raise KiwiError("no rotation of the CA is under way: nothing to undo")
        old = util.read_text(old_pem)
        if not _matches(key, old):
            if not os.path.isfile(old_key) or not _matches(old_key, old):
                raise KiwiError("%s: restore the old CA's private key from a network backup" % ca_dir)
            util.settle(old_key, key)
        util.write_text(pem, old, 0o644)
        labels = reissue_all(ca_dir)
        _end_rotation(ca_dir)
        return labels
