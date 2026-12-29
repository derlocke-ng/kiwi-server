#!/usr/bin/env python3
"""ca-constraint.py [FOLDER]: what OpenSSL, Go and Java make of the name constraint of the network's CA (lib/kiwiserver/certs.py).

Touches no machine and no network's files: this tree's certs.py makes CAs, rotations and certificates for made-up names in FOLDER
(new or empty; a temporary one without it; it stays for a look at the certificates), and openssl, Go's crypto/x509 and Java's PKIX check verify them. Needs python3, openssl and podman;
the images (Go, and Java before and after JDK-8311546, about 1 GB) are fetched when they are not there: run it in a throwaway VM. About a minute.

Three networks, each before, during and after a rotation of its CA:
  dotted   every constraint written as `.home`, as kiwi-server wrote it until December 2026
  now      as this tree writes it
  between  the first CA has `.home`, everything made since is as this tree writes it: an existing network's next rotation
Each result is compared with what is expected of that verifier; the exit status says whether all were as expected.
"""
import ipaddress
import os
import shutil
import subprocess
import sys
import tempfile
from unittest import mock

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
sys.path.insert(0, os.path.join(ROOT, "lib"))
from kiwiserver import certs, util  # noqa: E402

GO_IMAGE = os.environ.get("GO_IMAGE", "docker.io/library/golang:1.25-alpine")
# the older Java compares names as Android 16 does (libcore, DNSName.java, constrains(); no phone here)
JAVA_IMAGES = {"java21.0.1": "docker.io/library/eclipse-temurin:21.0.1_12-jdk-alpine",
               "java21": "docker.io/library/eclipse-temurin:21-jdk-alpine"}
NAMES = {"inside": ["web.home", "*.web.home"], "domain": ["home"], "outside": ["web.example"], "ending": ["webhome"],
         "longer": ["web.home.example"], "mixed": ["web.home", "web.example"], "lan": ["192.168.7.5"], "public": ["192.0.2.7"],
         "ula": ["fd00:7::5"], "public6": ["2001:db8::7"]}        # (addresses: backlog 660)
# which CA a client trusts and what the server sends: before a rotation, during it, after Finish
STEPS = {"before": "the CA, before a rotation", "cross": "only the old CA, during a rotation (cross certificate)",
         "new": "the new CA, during a rotation", "after": "the new CA, after Finish"}

GO = r"""package main

import ("bufio"; "crypto/x509"; "encoding/pem"; "fmt"; "os"; "strings")

func read(path string) (out []*x509.Certificate) {
	b, err := os.ReadFile(path)
	if err != nil { panic(err) }
	for {
		var p *pem.Block
		if p, b = pem.Decode(b); p == nil { return }
		c, err := x509.ParseCertificate(p.Bytes)
		if err != nil { panic(err) }
		out = append(out, c)
	}
}

func main() {
	f, _ := os.Open("cases")
	for s := bufio.NewScanner(f); s.Scan(); {
		id := s.Text()
		roots, inter, sent := x509.NewCertPool(), x509.NewCertPool(), read(id + ".sent")
		roots.AddCert(read(id + ".anchor")[0])
		for _, c := range sent[1:] { inter.AddCert(c) }
		said := "ok"
		if _, err := sent[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter}); err != nil { said = strings.ReplaceAll(err.Error(), "\n", " ") }
		fmt.Printf("%s\t%s\n", id, said)
	}
}
"""
# twice: CertPathValidator on the path itself, and the trust manager an HTTPS client uses on what the server sends
JAVA = r"""import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.security.cert.*;
import java.util.*;
import javax.net.ssl.*;

public class Check {
    static List<X509Certificate> read(String path) throws Exception {
        List<X509Certificate> out = new ArrayList<>();
        try (InputStream in = Files.newInputStream(Path.of(path))) {
            for (var c : CertificateFactory.getInstance("X.509").generateCertificates(in)) out.add((X509Certificate) c);
        }
        return out;
    }
    static String said(Throwable e) {
        while (e.getCause() != null) e = e.getCause();
        return String.valueOf(e.getMessage()).replace('\n', ' ');
    }
    public static void main(String[] a) throws Exception {
        for (String id : Files.readAllLines(Path.of("cases"))) {
            X509Certificate anchor = read(id + ".anchor").get(0);
            String path = "ok", https = "ok";
            try {
                PKIXParameters p = new PKIXParameters(Set.of(new TrustAnchor(anchor, null)));
                p.setRevocationEnabled(false);
                CertPathValidator.getInstance("PKIX").validate(CertificateFactory.getInstance("X.509").generateCertPath(read(id + ".path")), p);
            } catch (CertPathValidatorException e) { path = said(e); }
            KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
            ks.load(null, null);
            ks.setCertificateEntry("ca", anchor);
            TrustManagerFactory f = TrustManagerFactory.getInstance("PKIX");
            f.init(ks);
            try {
                ((X509TrustManager) f.getTrustManagers()[0]).checkServerTrusted(read(id + ".sent").toArray(new X509Certificate[0]), "ECDHE_ECDSA");
            } catch (CertificateException e) { https = said(e); }
            System.out.println(id + "\tpath\t" + path);
            System.out.println(id + "\thttps\t" + https);
        }
    }
}
"""


def is_address(name):
    return name in ("lan", "public", "ula", "public6")


def make(folder, form):
    """The cases of one network: ID.anchor (what the client trusts), ID.sent (the server's chain), ID.path (the path without the anchor)."""
    ca, key, made = os.path.join(folder, "ca-" + form), os.path.join(folder, "leaf.key"), []
    if not os.path.exists(key):
        certs._new_key(key, "ecdsa-p256")

    def case(step, anchor, cross=""):
        for name, dns in NAMES.items():
            if is_address(name):        # (as the netboot app's; away again: a rotation would permit an address in use)
                sent = util.read_text(certs.ensure_names_cert(ca, "box", dns)[1])
                shutil.rmtree(os.path.join(ca, "hosts"))
            else:
                sent = certs.sign_for(ca, key, dns)
            made.append("%s-%s-%s" % (form, step, name))
            for kind, text in (("anchor", anchor), ("sent", sent), ("path", certs.first_cert(sent) + cross)):
                util.write_text(os.path.join(folder, "%s.%s" % (made[-1], kind)), text, 0o644)

    dotted = mock.patch.object(certs, "_permitted", lambda domains: ",".join("permitted;DNS:." + d for d in domains), create=True)
    if form != "now":
        dotted.start()
    try:
        old = util.read_text(certs.ensure_ca(ca, name_constraints=["home"])[1])
        case("before", old)
        if form == "between":
            dotted.stop()
        certs.begin_rotation(ca, name_constraints=["home"])
    finally:
        mock.patch.stopall()
    new, cross = certs.first_cert(util.read_text(os.path.join(ca, "kiwiCA.pem"))), certs.chain(ca)
    case("cross", old, cross)
    case("new", new)
    certs.finish_rotation(ca)
    case("after", new)
    return made


def expected(who, form, step, name):
    """Is this certificate to be accepted? OpenSSL and Go hold to the constraint of every CA of the path, the trusted one too, and take
    `.home` as every name below home. Java skips the trusted one's (RFC 5280, 6.1: a trust anchor is not part of the path); the older
    one finds nothing inside `.home`."""
    dotted = {"dotted": {"before": [1], "cross": [1, 1], "new": [1], "after": [1]},
              "now": {"before": [0], "cross": [0, 0], "new": [0], "after": [0]},
              "between": {"before": [1], "cross": [1, 0], "new": [0], "after": [0]}}[form][step]     # the trusted CA first
    if who.startswith("java"):
        dotted = dotted[1:]
    if is_address(name):        # the CAs with a dot say nothing of addresses
        return ipaddress.ip_address(NAMES[name][0]) in ipaddress.ip_network("192.168.0.0/16" if name[-1] != "6" and name != "ula" else "fc00::/7") or all(dotted)
    if who.startswith("java"):
        if who.startswith("java21.0.1") and any(dotted):
            return False
    return all(name == "inside" or (name == "domain" and not dot) for dot in dotted)


def check(folder, ids):
    """{(verifier, id): what it said}, "ok" for accepted."""
    got = {}
    for i in ids:
        a, s = (os.path.join(folder, i + x) for x in (".anchor", ".sent"))
        r = subprocess.run(["openssl", "verify", "-no-CApath", "-no-CAstore", "-purpose", "sslserver", "-CAfile", a, "-untrusted", s, s],
                           capture_output=True, text=True)
        errors = [x.split(": ", 1)[-1] for x in r.stderr.splitlines() if "depth lookup" in x]
        got["openssl", i] = "ok" if r.returncode == 0 else " ".join(errors) or r.stderr.strip()
    util.write_text(os.path.join(folder, "cases"), "\n".join(ids) + "\n", 0o644)
    util.write_text(os.path.join(folder, "check.go"), GO, 0o644)
    util.write_text(os.path.join(folder, "Check.java"), JAVA, 0o644)
    for who, image, argv in [("go", GO_IMAGE, ["go", "run", "check.go"])] + [(j, i, ["java", "Check.java"]) for j, i in JAVA_IMAGES.items()]:
        out = subprocess.run(["podman", "run", "--rm", "--network", "none", "-v", folder + ":/w:z", "-w", "/w", image] + argv,
                             check=True, stdout=subprocess.PIPE, text=True).stdout
        for line in out.splitlines():
            i, *how, said = line.split("\t")
            got[" ".join([who] + how), i] = said
    return got


def main():
    folder = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else tempfile.mkdtemp(prefix="ca-constraint-")
    os.makedirs(folder, exist_ok=True)
    if os.listdir(folder):          # a CA of an earlier run would be taken as it ended: rotated
        sys.exit("ca-constraint: %s is not empty: give a new folder" % folder)
    util.say = lambda *a, **k: None
    ids = [i for form in ("dotted", "now", "between") for i in make(folder, form)]
    got, wrong = check(folder, ids), 0
    verifiers = ["openssl", "go"] + ["%s %s" % (j, how) for j in JAVA_IMAGES for how in ("path", "https")]
    for i in ids:
        form, step, name = i.split("-")
        if name == "inside":
            print("\n%s, client trusts %s" % (form, STEPS[step]))
        cells = []
        for who in verifiers:
            said = got.get((who, i), "NO RESULT")
            as_expected = said != "NO RESULT" and (said == "ok") == expected(who, form, step, name)
            wrong += not as_expected
            cells.append("%s: %s%s" % (who, "accepted" if said == "ok" else "refused", "" if as_expected else " (NOT EXPECTED)"))
        print("  %-24s %s" % (" ".join(NAMES[name]), ", ".join(cells)))
    print("\nWhat they say when they refuse:")
    for who in verifiers:
        for said in sorted({s for (w, _), s in got.items() if w == who and s != "ok"}):
            print("  %-16s  %s" % (who, said[:200]))
    print("\n%d results, %d not as expected (%s)" % (len(ids) * len(verifiers), wrong, folder))
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
