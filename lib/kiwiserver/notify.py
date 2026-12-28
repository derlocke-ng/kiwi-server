"""Messages to the people who run the network: by mail, as a push message, or to a webhook.

`notify:` in the fleet's defaults says where they go:

    notify:
      mail: { to: [me@example.org], host: smtp.example.org, user: me, password: ..., from: kiwi@example.org }
      ntfy: { url: https://ntfy.sh/a-topic-only-you-know }
      webhook: { url: https://example.org/hook }       # an SMS gateway, a chat room: it gets JSON
      heartbeat: https://hc-ping.com/...               # asked after every look: who stops hearing it, tells you
      after: 10                                        # minutes something must be wrong before it is told

Nothing here needs more than Python's own library. A channel that fails says why and does not
stop the others.
"""
import base64
import email.message
import email.utils
import json
import smtplib
import ssl
import urllib.error
import urllib.request

from .util import KiwiError

TIMEOUT = 20


def channels(cfg):
    """The channels that are set, in the order they are tried."""
    cfg = cfg or {}
    out = []
    mail = cfg.get("mail") or {}
    if mail.get("to") and mail.get("host"):
        out.append("mail")
    if (cfg.get("ntfy") or {}).get("url"):
        out.append("ntfy")
    if (cfg.get("webhook") or {}).get("url"):
        out.append("webhook")
    return out


def _mail(c, title, text):
    to = [str(x) for x in (c["to"] if isinstance(c["to"], list) else [c["to"]]) if str(x).strip()]
    msg = email.message.EmailMessage()
    sender = str(c.get("from") or c.get("user") or "kiwi@localhost")
    msg["From"], msg["To"], msg["Subject"] = sender, ", ".join(to), title
    msg["Date"], msg["Message-ID"] = email.utils.formatdate(), email.utils.make_msgid(domain=sender.rsplit("@", 1)[-1])
    msg.set_content(text + "\n")
    how = str(c.get("tls") or "starttls")
    port = int(c.get("port") or {"tls": 465, "none": 25}.get(how, 587))
    ctx = ssl.create_default_context()
    if how == "tls":
        server = smtplib.SMTP_SSL(str(c["host"]), port, timeout=TIMEOUT, context=ctx)
    else:
        server = smtplib.SMTP(str(c["host"]), port, timeout=TIMEOUT)
    with server:
        if how == "starttls":
            server.starttls(context=ctx)
        if c.get("user"):
            server.login(str(c["user"]), str(c.get("password") or ""))
        server.send_message(msg)


def _post(url, data, headers):
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        r.read(1000)


def _header(text):
    """A header's value: as it is when it is plain, else the way mail writes other letters."""
    try:
        text.encode("ascii")
        return text
    except UnicodeEncodeError:
        return "=?UTF-8?B?%s?=" % base64.b64encode(text.encode()).decode()


def _ntfy(c, title, text, level, click=""):
    headers = {"Title": _header(title), "Priority": {"emergency": "urgent", "bad": "high", "warn": "default"}.get(level, "low"),
               "Tags": {"emergency": "sos", "bad": "rotating_light", "warn": "warning"}.get(level, "white_check_mark")}
    if click:
        headers["Click"] = _header(click)       # (the tap: the control page where the button is)
    if c.get("token"):
        headers["Authorization"] = "Bearer %s" % c["token"]
    _post(str(c["url"]), text.encode(), headers)


def _webhook(c, title, text, level, network, click=""):
    body = dict({"title": title, "text": text, "level": level, "network": network}, **({"url": click} if click else {}))
    _post(str(c["url"]), json.dumps(body).encode(), {"Content-Type": "application/json"})


def _linked(text, click):
    """A mail's text with the link under it: a mail has no tap of its own."""
    return text + ("\n\n" + click if click else "")


def team(cfg):
    """The team for emergencies beside the admins (notify.team: other members of the network, or the
    company that runs it; docs/design/authority.md): the same channels, to their own addresses."""
    t = (cfg or {}).get("team") or {}
    out = {}
    mail = [str(x) for x in (t.get("mail") or []) if str(x).strip()]
    if mail and ((cfg.get("mail") or {}).get("host")):
        out["mail"] = dict(cfg["mail"], to=mail)            # through the same mail server
    if t.get("ntfy"):
        out["ntfy"] = {"url": str(t["ntfy"]), "token": str(t.get("ntfy_token") or "")}
    return out


def send(cfg, title, text, level="bad", network="", only=None, click=""):
    """The message on every channel that is set: [(channel, went out, why not)]. An emergency also
    goes to the team's addresses (team), as "team mail" and "team ntfy". `only`: just the channels of these names, as given
    back here (the ones that failed before). `click`: where a tap on it leads (the control page's machine or Disk unlock)."""
    out = []
    if level == "emergency":
        for name, c in team(cfg).items():
            if only and "team " + name not in only:
                continue
            try:
                (_mail(c, title, _linked(text, click)) if name == "mail" else _ntfy(c, title, text, level, click))
                out.append(("team " + name, True, ""))
            except (OSError, smtplib.SMTPException, urllib.error.URLError, ValueError, KeyError, KiwiError) as e:
                out.append(("team " + name, False, str(e)[:200] or type(e).__name__))
    for name in channels(cfg):
        if only and name not in only:
            continue
        try:
            if name == "mail":
                _mail(cfg["mail"], title, _linked(text, click))
            elif name == "ntfy":
                _ntfy(cfg["ntfy"], title, text, level, click)
            else:
                _webhook(cfg["webhook"], title, text, level, network, click)
            out.append((name, True, ""))
        except (OSError, smtplib.SMTPException, urllib.error.URLError, ValueError, KeyError, KiwiError) as e:
            out.append((name, False, str(e)[:200] or type(e).__name__))
    return out


def heartbeat(url):
    """The look happened: said to a service outside that tells someone when it stops hearing this."""
    try:
        with urllib.request.urlopen(str(url), timeout=TIMEOUT) as r:
            r.read(100)
        return True
    except (OSError, urllib.error.URLError, ValueError):
        return False
