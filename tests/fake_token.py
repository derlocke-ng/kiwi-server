"""What Clevis keeps in a LUKS header, for the stand-ins of its tools: the JWE of a binding, its policy in the protected header as
`clevis encrypt sss` writes it (each part a JWE of its own), and clevis-luks-common-functions, which reads it (luks.TANG_ROOM, required_open)."""
import base64
import json
import os

ONE = {"t": 1, "pins": {"tang": [{"url": "http://one"}]}}


def b64(o):
    return base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")


def unb64(s):
    return json.loads(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))


def head(cfg):
    """The protected header of the JWE for this tree: each Tang server's URL and advertisement, nested as bound."""
    pins = cfg.get("pins") or {}
    inner = [b64({"alg": "ECDH-ES", "clevis": {"pin": "tang", "tang": {"url": p["url"], "adv": p.get("adv")}}}) + "..iv.ct.tag"
             for p in pins.get("tang") or []]
    subs = pins.get("sss") or []
    inner += [token(x) for x in (subs if isinstance(subs, list) else [subs])]
    return {"alg": "dir", "clevis": {"pin": "sss", "sss": {"t": cfg.get("t", 1), "jwe": inner}}}


def token(cfg):
    return b64(head(cfg)) + "..iv.ct.tag"


def shown(cfg):
    """The tree as `clevis luks list` prints it: the URLs, no advertisement."""
    pins, out = cfg.get("pins") or {}, {}
    if pins.get("sss"):
        out["sss"] = [shown(x) for x in pins["sss"]]
    out["tang"] = [{"url": p["url"]} for p in pins.get("tang") or []]
    return {"t": cfg.get("t", 1), "pins": out}


def opens(jwe, answers):
    """Does this JWE open: enough of its parts, down to its Tang servers (`answers`: does this pin's server answer)."""
    pin = unb64(jwe.split(".")[0])["clevis"]
    if pin["pin"] == "tang":
        return answers(pin["tang"])
    return sum(opens(x, answers) for x in pin["sss"]["jwe"]) >= pin["sss"]["t"]


def reader(folder, body):
    """clevis-luks-common-functions in this folder: `body` prints the JWE of the slot $2 on the device $1."""
    with open(os.path.join(folder, "clevis-luks-common-functions"), "w") as f:
        f.write("clevis_luks_read_slot() { %s; }\n" % body)
