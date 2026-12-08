"""How long the network keeps logs that name people (`privacy:`; proposal 1 of docs/design/compliance.md).

    defaults:
      privacy:
        logs_days: 7      # each machine: its journal, nginx's log files, fail2ban's banned addresses
        dns_days: 7       # Pi-hole's query log: which device asked for which name
        audit_days: 365   # the control page's audit log: who did what, from which address

A machine may set logs_days and dns_days for itself; audit_days is the network's. A key that is not
set leaves its log as it was before this setting: the journal without a limit, nginx's files today's
and yesterday's, fail2ban a day (its own log up to eight weeks), Pi-hole 91 days, the audit log for good.

The journal is the role script's (roles.journal_lines); the parts' logs are their modules' own
settings, filled in here (kiwi-modules: dns.query_days, reverse-proxy.logs_days, fail2ban.logs_days);
the audit log is the control node's (control.Control.audit).
"""
KEYS = ("logs_days", "dns_days", "audit_days")
# what a new network gets (kiwi-server init, the first run): short for the logs with addresses, a
# year for who did what. A network made before keeps what it has until someone sets these.
NEW = {"logs_days": 7, "dns_days": 7, "audit_days": 365}
NETWORK_ONLY = ("audit_days",)
LONGEST = 3650          # ten years: anything longer is a typo, not a choice

# a module's setting and the key of privacy: that fills it in
MODULE_KEYS = (("dns", "query_days", "dns_days"),
               ("reverse-proxy", "logs_days", "logs_days"),
               ("fail2ban", "logs_days", "logs_days"))


def days(cfg, key):
    """The number of days privacy.KEY sets in a merged block (a machine's cfg, the defaults), or None."""
    v = ((cfg or {}).get("privacy") or {}).get(key)
    return v if isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= LONGEST else None


def problems(block, machine=False):
    """What is wrong with a privacy: block as written: the defaults', or a machine's own (`machine`)."""
    p = (block or {}).get("privacy")
    if not isinstance(p, dict):
        return []           # empty is not written; anything else config._sections refuses
    out = []
    for k, v in p.items():
        if k not in KEYS:
            continue        # an unknown key: config.unknown_keys says so, with a hint
        if machine and k in NETWORK_ONLY and v is not None:
            out.append("privacy.%s is for the whole network: set it in the settings for every machine" % k)
        elif v is not None and not (isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= LONGEST):
            out.append("privacy.%s is a number of days, 1 to %d (got %r)" % (k, LONGEST, v))
    return out


def fill(host):
    """The modules' own settings from privacy:, where the machine's block for that module does not
    set them itself, and only where the module has that setting (older kiwi-modules do not)."""
    raw = getattr(host, "role_settings_raw", None) or {}
    for module, key, ours in MODULE_KEYS:
        vals = (getattr(host, "module_settings", None) or {}).get(module)
        n = days(getattr(host, "cfg", None), ours)
        if n is None or not isinstance(vals, dict) or key not in vals:
            continue
        own = raw.get(module)
        if isinstance(own, dict) and own.get(key) is not None:
            continue
        vals[key] = n
