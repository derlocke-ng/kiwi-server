"""The audit log's words for people. What the control node writes into audit.jsonl (Control.audit) is a sentence of its
own, which stays as it is: the signed line says what happened then, and other code finds it by it (Control.ODD). A row of
the audit log is a title and a line, written here for each of those sentences, never cut out of them (the owner, 22 Dec
2026: "blah, blah, blah, long text").

WORDS: (the sentence as a pattern, title, line, what the ⓘ adds). {0}, {1} … are the pattern's groups, {host} the
machine, {name} the entry's own name; a line whose word is missing is left out. tests/test_audit_words.py finds every
sentence in the code and asks for its words."""
import re

from .facts import listed

WORDS = (
    # the control page, its logins and the secret store
    (r"changed the control password", "Network password changed", ""),
    (r"the recovery key set a new control password", "Network password changed", "With the recovery key"),
    (r"recovery failed", "Recovery refused", "Wrong recovery key"),
    (r"network password: emergency only", "Network password restricted", "For an emergency only"),
    (r"network password: daily login", "Network password allowed", "For the daily login"),
    (r"login refused: network password is for emergencies", "Login refused", "The network password is for emergencies"),
    (r"login refused: being offboarded", "Login refused", "Being offboarded"),
    (r"ended the logins of (.+?)(?:: (.+))?", "{0} logged out", "Account {1}"),
    (r"signed in on the game page", "Game page login", ""),
    (r"first admin account", "First admin created", "{name}"),
    (r"secret store opened by the Tang server (.+)", "Store opened", "By the Tang server {0}"),
    (r"secret store opened by itself: .*", "Store opened", "By the key on its encrypted disk"),
    (r"closed the secret store", "Store closed", ""),
    (r"closed: the pushed secret store .*", "Store closed", "The pushed one has another password"),
    (r"its disk is not encrypted: .*", "Store stays closed", "This disk is not encrypted: log in to open it"),
    (r"the secret store's Clevis binding was not set up: .*", "Clevis binding failed", "Log in to open the store"),
    (r"a new recovery key", "New recovery key", ""),
    (r"the recovery key is kept: .*", "Recovery key kept", "Its last characters were typed back"),
    (r"a new recovery key refused: .*", "Recovery key unchanged", "Wrong password"),
    (r"rekeyed the secret store to hybrid keys \(.*?\)(?:; to join as controller again: (.+))?", "Store rekeyed", "To hybrid keys",
     "To join as controller again: {0}."),
    (r"rekeying to hybrid keys refused: .*", "Store not rekeyed", "Wrong password"),
    (r"deleted the secret store as it was .*", "Old store deleted", "From before the rekey"),
    (r"secrets kept in the store", "Secrets stored", "{name}"),
    (r"logins shown", "Logins shown", "{host}"),
    (r"LUKS password shown", "LUKS password shown", "{host}"),
    (r"own LUKS password set", "LUKS password chosen", "{host}"),
    (r"asked for a credential reset", "Credential reset asked", "Network password and recovery key, in 24 hours"),
    (r"confirmed the credential reset", "Credential reset confirmed", "No more waiting"),
    (r"stopped the credential reset", "Credential reset stopped", ""),
    (r"the credential reset can be finished", "Credential reset ready", "The controller that asked can finish it"),
    (r"the credential reset ended: its controller is gone", "Credential reset ended", "The controller that asked is gone"),
    (r"the credential reset ended: not finished .*", "Credential reset ended", "Not finished in time"),
    (r"the credential reset ended: the network password .*", "Credential reset ended", "The network password or recovery key was used"),
    (r"a credential reset refused: .*", "Credential reset refused", "Another controller asked for it"),
    (r"a credential reset set both, and the disk failed in the last step", "Credentials reset", "Disk error in the last step"),
    (r"the credential reset's last step is finished", "Credentials reset", "Last step finished after the disk error"),
    (r"a credential reset set a new network password and recovery key", "Credentials reset", "New network password and recovery key"),
    (r"the recovery key was tried", "Recovery key tried", "It is the right one"),
    (r"a wrong recovery key was tried", "Wrong recovery key", "Tried on the Recovery plan"),
    (r"rescue password shown", "Rescue password shown", "{host}"),
    (r"(.+) shown, secrets masked", "{0} shown", "{host}, secrets masked"),
    (r"watch token made", "Watch token made", ""), (r"watch token withdrawn", "Watch token withdrawn", ""),
    (r"SCIM token made", "SCIM token made", ""), (r"SCIM token withdrawn", "SCIM token withdrawn", ""),
    # the control node and its spare
    (r"the control page's former name (.+) ends", "Former address ended", "{0}"),
    (r"the spare control node is none", "Spare removed", ""),
    (r"the spare control node is (.+)", "Spare set", "{0}"),
    (r"(.+) is the control node now, (.+) its spare", "Control node moved", "To {0}; {1} is its spare"),
    (r"(.+) is the control node now", "Control node moved", "To {0}"),
    (r"said that this is the control node: (.+)", "Control node confirmed", "{0}"),
    (r"this spare control node took over", "Spare took over", "It is the control node now"),
    (r"(.+) took over: this machine is the spare control node now", "Now the spare", "{0} took over"),
    (r"the network data here was not saved before (.+) took over", "Data not saved", "{0} took over. The last changes here may be missing"),
    # controllers
    (r"made a controller invite(?: for (.+))?", "Controller invite made", "For {0}"),
    (r"withdrew the controller invite(?: for (.+))?", "Controller invite withdrawn", "For {0}"),
    (r"joined as controller with a controller invite", "Joined as controller", "With an invite"),
    (r"asked again with its used controller invite", "Join answered again", "Same invite and key"),
    (r"asks to manage the network", "{host} asks to join", ""),
    (r"asks to manage the network, with a controller invite that was used already", "{host} asks to join", "With a used invite"),
    (r"join request not answered", "Join request expired", "Of {host}"),
    (r"join refused: too soon after .*", "Join refused", "Too soon after a wrong invite"),
    (r"join refused: wrong controller invite", "Join refused", "Wrong invite"),
    (r"join refused: a controller key of the other kind", "Join refused", "Controller key of the other kind"),
    (r"allowed (.+) to manage the network", "{0} is a controller", "Its request was accepted"),
    (r"refused (.+), who asked to manage the network", "{0} refused", "It asked to join"),
    (r"refused (.+): another request with the same controller invite was allowed", "{0} refused", "Its invite let another one in"),
    (r"removed controller (.+?): refused from now on.*", "Controller {0} removed", "Refused. Its key goes when the store opens"),
    (r"removed controller (.+?): it gets nothing new.*", "Controller {0} removed", "", "What it saw before, it knows. See Recovery plan, Controller lost."),
    (r"(.+): person not set", "Controller {0}", "Belongs to nobody yet"),
    (r"(.+): shared, by the account logged in", "Controller {0}", "Shared, by the account logged in"),
    (r"(.+): nobody's", "Controller {0}", "Belongs to nobody"),
    (r"unlock kit fetched", "Unlock kit fetched", ""),
    (r"unlock key of the controller (.+) (set|removed)", "Unlock key {1}", "Of the controller {0}"),
    (r"who may allow a new address at the masters: up to date", "Unlock logins updated", "Whose phone may allow a new address at a master"),
    (r"who may allow a new address at the masters: these did not .*", "Unlock logins outdated", "{host} did not answer and is asked again"),
    # the network's data
    (r"downloaded a network backup", "Network backup downloaded", ""),
    (r"the daily network backup", "Network backup", "Daily"),
    (r"the pushed network data has a new controller key: (.+)", "Controller {0} added", "By pushed network data"),
    (r"the pushed network data no longer has the controller (.+)", "Controller {0} removed", "By pushed network data"),
    (r"the (?:network backup|secret store) had two keys for (.+?): .*", "Second key removed", "One is left for {0}"),
    (r"pushed the network data", "Network data pushed", ""), (r"took the pushed network data", "Network data taken", ""),
    (r"the changes that were not saved are saved now", "Changes saved", "The disk had not taken them before"),
    (r"a controller's network data replaced changes here.*", "Changes not saved", "See Activity for the files kept on the control node"),
    (r"the changes that were not saved are gone: .*", "Changes not saved", "A controller's network data replaced them. Make them again"),
    (r"another key for the answers to desktops: not taken", "Signing key refused", "For the desktops: not this control node's"),
    (r"fetched the fleet", "Network data fetched", ""),
    (r"a controller's network data is taken in; .*", "Controller's data taken", "Unsaved changes from here are kept beside it"),
    (r"the network data in memory is saved to the disk again .*", "Network data saved", "The file from before is kept"),
    (r"first-run setup: the network was made .*", "Network created", "On this machine's page"),
    (r"adopted by (.+)", "Adopted by {0}", ""),
    (r"a waiting starter stick adopted", "Starter stick adopted", "{host}"),
    (r"the network was restored from a network backup.*", "Network restored", "On this machine's page"),
    (r"the restored network reaches the machines now .*", "Restored network published", ""),
    (r"a restore that stopped half way .*", "Restore undone", "It had stopped half way"),
    (r"a network backup was not restored: the backup passphrase .*", "Network not restored", "Wrong backup passphrase"),
    (r"a network backup was not restored: the recovery key .*", "Network not restored", "Wrong recovery key"),
    (r"a network backup was not fetched from (.+): refused there", "Network not restored", "{0} refused it"),
    (r"a network backup was not restored from the offsite host: the recovery key .*", "Network not restored", "Wrong recovery key"),
    (r"the network backup came from the offsite host", "Network restored", "From the offsite host"),
    (r"wrote an incident report", "Incident report written", ""), (r"wrote the documents for audits", "Audit documents written", ""),
    # machines
    (r"(?:a bare machine|machine) added", "{host} added", ""), (r"master added", "Master {host} added", ""),
    (r"a standby master added", "Standby master added", "{host}"),
    (r"a running Debian machine adopted", "{host} adopted", "A running Debian machine"),
    (r"a router's script made", "Router script made", "{host}"),
    (r"a standby master made a second master in use", "Standby in use", "{host} is the second master now"),
    (r"a second master in use made a standby master again", "Standby again", "{host} is no second master any more"),
    (r"a second master in use gives up its devices", "Devices moved", "Their Internet leaves {host}: new QR codes"),
    (r"a second master in use becomes a standby master: the first one carries the network without it", "Becomes standby",
     "{host}: the first master carries all"),
    (r"the keys of a former second master in use are gone", "Old keys gone", "{host} runs as a standby"),
    (r"places on a second master in use", "VPN addresses added", "{host}, on the second master"),
    (r"settings changed", "Settings changed", "{host}"),
    (r"stopped a job", "Job stopped", "{host}"),
    (r"install media fetched", "Install media downloaded", "{host}"), (r"install media removed", "Install media removed", "{host}"),
    (r"disk erased for data: (.+)", "Disk erased", "{0} on {host}, for data"),
    (r"install media used again", "Install media reused", "{host} is installed already"),
    (r"old install media used", "Old media used", "Install media of {host}, made earlier"),
    (r"install media used while it ran", "Install media used", "{host} was running meanwhile"),
    (r"(\S+) took its own report key: .*", "Report key changed", "{0} has one of its own now"),
    (r"install file asked for again", "Install file reused", "{host} asked for it again"),
    (r"install file refused to another device", "Install file refused", "Another device asked for {host}'s"),
    (r"(\S+) holds (\S+)'s installer .*", "{1} reinstall waits", "For its network boot, on {0}"),
    (r"(\S+) fetched its installer from (\S+) .*", "{0} installs itself", "Its installer came from {1}"),
    (r"(\S+) no longer holds (\S+)'s installer .*", "{1} reinstall ended", "{0} no longer holds its installer"),
    (r"(\S+) could not take (\S+)'s installer .*", "{1} reinstall failed", "{0} could not take its installer"),
    (r"(\S+)'s installer \(.*?\) is gone: .*", "{0} reinstall ended", "It did not boot from the network in time"),
    (r"this control node restarted before (\S+) fetched (\S+)'s installer .*", "{1} reinstall ended", "The control node restarted"),
    (r"(\S+) goes down: it (restarts|switches off|stops)(?: \((.*)\))?", "{0} {1}", "", "{2}"),
    (r"(\S+) is reachable again, after (.+?) away\..*", "{0} reachable again", "After {1}"),
    (r"rebooted (\S+) at its hosting provider: .*", "{0} rebooted", "At its hosting provider: it was unreachable"),
    (r"forwarded a Tang server to (\S+): .*", "{0} unlocked", "By a forwarded Tang server"),
    (r"signing in at the hosting provider (.+)", "Provider login started", "{0}"),
    (r"gave up applying (\S+) by itself: (\d+) tries .*", "{0} not applied", "Given up after {1} tries"),
    (r"asked (?:Kiwi Agent|the machine agent) on (\S+) to (.+)", "Order to {0}", "{1}"),
    (r"(\S+)'s (?:Kiwi Agent|machine agent): (.+?) (done|failed|not taken)(?:: (.*))?", "Order {2}", "{0}: {1}"),
    (r"has it: (.+)", "Incident acknowledged", "{0}"),
    (r"told by (\S+): (.*)", "Notification sent", "By {0}", "{1}"),
    (r"could not tell by (\S+): (.*)", "Notification failed", "By {0}", "{1}"),
    # backups, moved apps, updates, rotations
    (r"the backup servers' prune", "Old backups removed", "On {host}"),
    (r"(.+) on (\S+) is not removed yet: .*", "{0} not removed", "On {1}, tried again later"),
    (r"(.+) on (\S+) is not removed: (\S+) is no longer in the network", "{0} not removed", "{1} left the network"),
    (r"(\S+) keeps its own data of (\S+) from before in (.+)", "Old data kept", "{1} on {0}, for 14 days", "{2}"),
    (r"(\S+) stopped (\S+): it had run there and on (\S+)", "{1} stopped on {0}", "It runs on {2} only"),
    (r"(\S+) still runs (\S+), which runs on (\S+) now: told to stop it", "{1} ran twice", "On {0} and on {2}: {0} was told to stop it",
     "What {0} wrote meanwhile is kept there for 14 days."),
    (r"(.+) is on (\S+) again: its data there stays", "{0} back on {1}", "Its data there stays"),
    (r"(.+) on (\S+) goes in (.+)", "Old data goes", "{0} on {1}, in {2}"),
    (r"(.+) on (\S+): (.+) stays? \(.*\): delete by hand", "Old data stays", "{0} on {1}: delete by hand", "{2}"),
    (r"kiwi-server (\S+) is out: .*", "Network update started", "kiwi-server {0} is out"),
    (r"the rotation of the CA finishes by itself: .*", "CA rotation finishes", "Every machine and desktop trusts the new CA"),
    (r"(\S+) switches to its new WireGuard key by itself.*", "New WireGuard key", "{0} switches to it"),
    (r"the rotation of (\S+)'s WireGuard key finishes by itself: .*", "Key rotation finishes", "WireGuard key of {0}"),
    (r"the rotation of the WireGuard keys of (.+) goes on by itself: .*", "Key rotation continues", "WireGuard keys of {0}"),
    (r"module source (added|updated|removed)", "Module source {0}", ""),
    # access, linked networks, devices, desktops
    (r"access rules changed", "Access rules changed", ""), (r"onion services changed", "Onion services changed", ""),
    (r"gave (.+) a new onion address", "New onion address", "For {0}"),
    (r"showed the client authorization key of (.+) for (.+)", "Authorization key shown", "Of {0}, for {1}"),
    (r"linked with another network .*", "Network linked", ""), (r"linked networks changed", "Linked networks changed", ""),
    (r"linked network: (.+)", "Linked network", "The CA or certificates changed", "{0}."),
    (r"linked network, not taken: (.+)", "Linked network refused", "Its CA or a certificate was not taken", "{0}."),
    (r"an SSH key signed for (\d+) days", "SSH key signed", "For {0} days"),
    (r"added the device (.+?)( with the WireGuard key made on it)?", "Device {0} added", ""),
    (r"removed the device (.+)", "Device {0} removed", ""),
    (r"(.+): traffic through the VPN: (split tunnel|full tunnel)", "{0}: {1}", ""),
    (r"(.+): VPN group (.+)", "VPN group changed", "{0} is in {1}"),
    (r"made the group (.+?): a (?:phone's|machine's) .*", "VPN group {0} made", "For one-time VPN keys"),
    (r"made the one-time VPN key (.+), for the phone (.+)", "One-time key made", "For the phone {1}"),
    (r"the one-time VPN key (.+) is off the VPN", "One-time key removed", "{0}"),
    (r"added the (?:managed )?desktop (.+?)( with its VPN)?", "Desktop {0} added", ""),
    (r"removed the desktop (.+)", "Desktop {0} removed", ""), (r"changed the settings of the desktop (.+)", "Desktop {0} changed", ""),
    (r"changed how the desktop (.+) is installed", "Install options changed", "Of the desktop {0}"),
    (r"made the enrolment code of the desktop (.+) \(one use, (\d+) hours\)", "Enrolment code made", "Desktop {0}, one use, {1} hours"),
    (r"the desktop (.+) is enrolled: .*", "Desktop {0} enrolled", "Its new signing key counts from now on"),
    (r"the desktop (.+) fetched Kiwi Agent", "Kiwi Agent fetched", "By the desktop {0}"),
    (r"the install media of the desktop (.+) removed: .*", "Install media removed", "Of the desktop {0}: used up"),
    # accounts
    (r"accounts: (?:XMPP |public )?invite", "Invite code made", "{name}"), (r"accounts: (?:XMPP |public )?revoke", "Invite code withdrawn", ""),
    (r"accounts: (?:XMPP |public )?accept", "Sign-up accepted", ""), (r"accounts: (?:XMPP |public )?deny", "Sign-up denied", ""),
    (r"accounts: (?:XMPP |public )?create", "Account created", "{name}"), (r"accounts: (?:XMPP |public )?import", "Accounts imported", "{name}"),
    (r"accounts: (?:XMPP |public )?link", "Password link made", "{name}"), (r"accounts: (?:XMPP |public )?delete", "Account deleted", "{name}"),
    (r"accounts: (?:XMPP |public )?update", "Account changed", "{name}"), (r"accounts: (?:XMPP |public )?disable", "Account disabled", "{name}"),
    (r"accounts: (?:XMPP |public )?enable", "Account enabled", "{name}"), (r"accounts: (?:XMPP |public )?(?:member|group)", "Account groups changed", "{name}"),
    (r"accounts: (?:XMPP |public )?jabber", "XMPP account changed", "{name}"), (r"accounts: (?:XMPP |public )?desktop", "Desktop login changed", "{name}"),
    (r"accounts: (?:XMPP |public )?connect", "Single sign-on set", "{name}"), (r"accounts: a name in use before", "Account name reused", "{name}"),
    # roles
    (r"controllers' roles on", "Controller roles on", "A controller has its person's role"),
    (r"controllers' roles off: .*", "Controller roles off", "Every controller is an admin"),
    (r"the restored network knows no controller's person: .*", "Persons not known", "Set each controller's person again"),
    (r"login refused: no role", "Login refused", "The account has no role"),
    (r"(.+): admin here (on|off)", "Admin here {1}", "On the controller {0}"),
    (r"(.+) opens the secret store: .*", "Store key added", "{0}: an admin's controller"),
    (r"(.+) does not open the secret store any more: .*", "Store key removed", "{0}: not an admin's controller", "What it saw before, it knows."),
    (r"(.+): the person may change its tunnel", "Tunnel choice on", "{0}: the person may change it"),
    (r"(.+): the person may not change its tunnel", "Tunnel choice off", "{0}: only an admin changes it"),
    (r"VPN configuration shown", "VPN configuration shown", ""), (r"password link shown", "Password link shown", "{name}"),
    (r"game server passwords shown", "Game passwords shown", "{host}"),
    (r"accounts: role", "Account role changed", "{name}"),
    # a person who managed the network leaves (offboard.py)
    (r"offboarding begun", "Offboarding begun", "{name}"), (r"offboarding finished", "Offboarding finished", "{name}"),
    (r"offboarding: retry (.+)", "Offboarding step retried", "{name}: {0}"),
    (r"offboarding: skip (.+)", "Offboarding step skipped", "{name}: {0}"),
    (r"offboarding: done (.+)", "Offboarding step done", "{name}: {0}"),
    (r"(.+): (.+)'s", "Controller {0}", "Belongs to {1}"),          # (last: whose a controller is, two names)
)
_WORDS = tuple((re.compile(w[0], re.S), w[1], w[2], w[3] if len(w) > 3 else "") for w in WORDS)


def _filled(text, words):
    """`text` with its {words}; "" when one of them is missing (an invite made for nobody has no "For …")."""
    named = re.findall(r"{(\w+)}", text)
    if any(not words.get(n) for n in named):
        return ""
    out = re.sub(r"{(\w+)}", lambda m: words[m.group(1)], text)
    return out[:1].upper() + out[1:] if text.startswith("{") and not text.startswith(("{host}", "{name}")) and " " in words[named[0]] else out


def said(e):
    """{title, line, info, named} of an entry of audit.jsonl, `named`: the machine stands in them already. None: a
    sentence without words of its own."""
    what = str(e.get("what") or "")
    hosts = [str(h) for h in e.get("hosts") or ([e["host"]] if e.get("host") else []) if h]
    for pattern, title, line, info in _WORDS:
        m = pattern.fullmatch(what)
        if m:
            words = {str(i): str(g or "") for i, g in enumerate(m.groups())}
            words.update(host=listed(hosts, 24), name=str(e.get("name") or "") if len(str(e.get("name") or "")) <= 40 else "")
            return {"title": _filled(title, words) or title.replace("{host}", "A device"), "line": _filled(line, words),
                    "info": _filled(info, words), "named": "{host}" in title + line}
    return None
