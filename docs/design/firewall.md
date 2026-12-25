# A firewall of our own (proposal, 22 December 2026)

![A laptop's connection passes the VPN, the name server and the rules at a master, then reaches a machine or the Internet, or is blocked and logged; below, the places where rules act](../images/firewall.svg)

The owner, 22 December 2026: "if we use the full tunnel, we can always put a nice firewall in front of its exits, manage every
connection properly", "so all employees have the same IP addresses", "we are building our own firewall", and: "a firewall that can
do stuff, but not too complex, but has still lots of options". Backlog 289. **Nothing of this is built.**

Decided: nftables, which the masters and gateways use already. No pfSense, OPNsense or OpenWrt inside, no Traefik; nginx stays the
web proxy. TLS is not opened: the firewall sees where a connection goes, never what is in it. Nobody writes nftables rules in the
product.

## Today

*Access rules* say what a group reaches **inside**: machines, services, ports. For the **Internet** a group has one switch, on or off.
The master, each site's gateway and each machine enforce it.

## 1. What people get

![The page Access rules: always open, everybody, the group staff with a ready choice and its list, other groups folded, a check for one destination, the blocked connections](../images/firewall-page.png)

(A mock-up, drawn with the control page's own HTML and styles.)

**One list per group, for inside and outside, on the page Access rules.** Today's switches become lines of that list: every app, a
machine, a service, a port, *Other devices*, *Admin services*, a linked network, *Internet*. The page, Kiwi Server and `kiwi-server
access` show the same list. There are two levels, and the second is what the first is made of:

| Level | What a person sees | What it becomes |
|---|---|---|
| **Ready choice** | one field per group | it fills the group's list |
| **Rule list** | the list: allow or block, a destination, ports, a schedule or an end, log on or off, its place | one nftables line per rule and IP family, in the same order |

| Ready choice | Inside | Internet |
|---|---|---|
| Everything | every machine, app and other device | everything |
| Apps and Internet | every app | everything |
| Web and mail only | every app | web (80, 443) and mail (465, 587, 993, 995) |
| Only the network | every app | nothing |
| Nothing | nothing | nothing |

None of them opens the admin services: that is a rule of its own. After a change to the list the field says *Own rules*.

- **A rule is about** everybody, a device, a VPN group, a LAN group or an app. A linked network has the same list, inside only.
- **A destination outside** is a name (`bank.example`, with every name under it), an address or network, a country or a list. Lists:
  Software updates (ours), Microsoft 365 ([published by Microsoft](https://learn.microsoft.com/en-us/microsoft-365/networking/microsoft-365-ip-web-service)),
  Known attackers ([Spamhaus DROP](https://www.spamhaus.org/drop/terms/)), DNS over HTTPS servers, and own lists with a name. Countries
  from [DB-IP Lite](https://db-ip.com/db/download/ip-to-country-lite) (CC BY 4.0, the page names the source).
- **Which rule counts:** from the top, the first that fits; everybody's rules come first, then the device's, then its group's; what no
  rule allows is blocked.

![Five steps from the top: always open, everybody, the device, its group, no rule fits; one example is allowed in step 4, one blocked in step 5](../images/firewall-order.svg)

- **Nothing changes without a person's choice.** A group starts with what it has today, as a list. The set-up of a new network offers
  *Known attackers*, not ticked.

In the fleet file:

```yaml
groups:
  staff:
    subnet: 10.8.3.0/24
    rules:
      - allow: apps
      - allow: papaya:22
      - block: video.example
        when: mon-fri 8:00-17:00
        log: true
      - allow: web-and-mail
```

### Nobody can break the network with it

- **Always open**, whatever the rules say: the VPN itself, names, the control page and SSH for the admins, the machines' updates and
  their reports. The page says so once, above the lists. *Admin services* cannot be taken from the last group that has it.
- **Before saving**, the page says what the change would have done: "Would have blocked 14 connections of 3 devices in 7 days."
- **After saving**, the page asks *Keep*. Without an answer within two minutes the master returns to the rules before, without the
  control node. *Undo* brings back one of the last ten lists later.
- Rules somebody writes into nftables on a machine by hand are outside of kiwi-server: it neither reads nor keeps them.

## 2. Where it acts

| Place | For whom | How it knows them |
|---|---|---|
| Each master | devices and desktops on the VPN; for the Internet only with a full tunnel, whatever the exit is | their VPN address |
| A site's gateway | what stands in the office without a VPN | its LAN group. The master sees all of them as the gateway, so it cannot tell them apart |
| A machine | who opens which of its services (its nginx, as today), and what its apps' containers reach | the VPN address; the containers' addresses |

- **One IP address for all employees** needs a forced full tunnel (the tunnel policy, backlog 288) and *The master's own connection* as
  the exit: a VPN provider's address is shared with its other customers. Two masters have two addresses, so a partner who allows "our
  address" has to allow both.
- **It cannot see** what a split tunnel sends to the Internet directly, a device outside a site without the VPN, and, until IPv6 is built
  (pull request 1005), IPv6 that leaves beside the VPN. The page names the devices its rules do not cover.
- **It cannot force** a phone or an unmanaged computer: its owner can edit the WireGuard config. Only a managed desktop with the kill
  switch is held to its tunnel.

## 3. How others do it

From their own documentation, read on 22 December 2026. The complaints are single voices from their forums and issues.

| | How a rule looks and which one counts | Does well | Trouble |
|---|---|---|---|
| [OPNsense](https://docs.opnsense.org/manual/firewall.html) (BSD-2) | a table per interface, "floating" rules before group and interface rules; the first match, unless a rule is not "quick", then the last | [aliases](https://docs.opnsense.org/manual/aliases.html) for hosts, ports, lists, countries; [the log links to the rule](https://docs.opnsense.org/manual/logging_firewall.html); its API [goes back after 60 s](https://github.com/opnsense/docs/blob/6700e6c2ac4876e818fb7f10666acd02a5d2bef7/source/development/api/plugins/firewall.rst.in) | after a change a person may have to reset open connections; floating rules [changed by accident](https://forum.opnsense.org/index.php?topic=52509.0) |
| [pfSense CE](https://docs.netgate.com/pfsense/en/latest/firewall/rule-methodology.html) (Apache-2.0) | the same order; the first match | an anti-lockout rule, [many ways back in](https://docs.netgate.com/pfsense/en/latest/troubleshooting/locked-out.html), [schedules that end connections](https://docs.netgate.com/pfsense/en/latest/firewall/time-based-rules.html) | names are asked every 5 minutes, so [not for large sites](https://docs.netgate.com/pfsense/en/latest/firewall/aliases-features.html); names that [stop updating](https://forum.netgate.com/topic/196927/filterdns-has-stopped-resolving-hostnames-in-firewall-aliases/37) |
| [IPFire](https://www.ipfire.org/docs/configuration/firewall/rules) (GPL) | networks by colour; one list, from the top | the colours need no explanation of interfaces; groups of hosts | a schedule leaves open connections alone; [no IPv6](https://community.ipfire.org/t/no-support-for-ipv6-is-causing-me-an-issue/7724) |
| [NethSecurity](https://docs.nethsecurity.org/) (GPL-2.0) | zones, one list per direction, the first match | objects: a device, a VPN user, a set of names; the log is limited to a line per second; a pair shares open connections | a set of names is IPv4 or IPv6, never both |
| [OpenWrt, fw4](https://github.com/openwrt/firewall4) (ISC) | zones and what may pass between them, then rules, in a text file | everything in one nftables table for both IP families | not looked for |
| [firewalld](https://firewalld.org/documentation/) (GPL-2.0) | zones, policies between zones, "rich" rules with a priority | one rule for both families; [try now, keep later](https://firewalld.org/documentation/configuration/runtime-versus-permanent.html) | published container ports [pass it by default](https://firewalld.org/2024/11/strict-forward-ports) |
| [Shorewall](https://shorewall.org/manpages/shorewall-rules.html) (GPL-2.0 or later) | a policy per pair of zones, rules as its exceptions, the first match | [`check`, `try` and `safe-restart`](https://shorewall.org/manpages/shorewall.html): back after 60 s without an answer | advises [strongly against names](https://shorewall.org/configuration_file_basics.htm); the newest release its page names is of 2020 |
| [ufw](https://manpages.ubuntu.com/manpages/noble/en/man8/ufw.8.html) (GPL-3.0) | one line per rule, the first match | short; ports by an app's name; `--dry-run` | one machine only |
| [OpenSnitch](https://github.com/evilsocket/opensnitch/wiki/Rules) (GPL-3.0) | per program; by the rule's name, a deny before an allow | asks when a program opens something new; answers that last an hour | [a flood of questions](https://www.github.com/gustavo-iniguez-goya/opensnitch/issues/134) |
| [Portmaster](https://docs.safing.io/portmaster/settings) (GPL-3.0) | per program, from the top, the first match; at the end Allow, Block or Ask | names, countries and lists in one field; its own DNS, so it knows the name behind an address | the same questions, where Ask is on |

**What we take, as behaviour. No code is copied, whatever the licence:**

| Idea | From |
|---|---|
| From the top, the first match; rules for everybody first | pfSense, IPFire, ufw. Not OPNsense's second kind of rule, where the last match counts |
| What no rule allows is blocked | pfSense, OPNsense |
| Named lists used in many rules, countries | OPNsense's aliases, NethSecurity's objects |
| The log names the rule and leads to it | OPNsense. Ours keeps the rule's text in the line, so an old line stays right after a change |
| Things no rule can close | pfSense's and OPNsense's anti-lockout rule |
| A change goes back without an answer | Shorewall's `safe-restart`, OPNsense's API |
| A schedule's end also ends connections | pfSense, OPNsense |
| One rule, both IP families | firewalld, ufw |
| Names from the answers of our own DNS | Portmaster. pfSense and OPNsense ask on their own every 5 minutes and miss large sites |
| Ports by name (SSH, Web and mail) | ufw's app profiles, firewalld's services |

**What we leave out:** zones and interfaces (we have groups, and they mean people and devices); NAT and port forwarding on this page
(they have their place); questions on the screen for each new connection; marks, gateways and limits per rule; own nftables rules.

## 4. How it is enforced

**One table.** `inet kiwi_rules`, for IPv4 and IPv6, replaces the iptables chains of the groups on the masters. It stands in the VPN
server's network namespace, where everything on the VPN and every exit pass. On a gateway and a machine it stands in the host's, and
takes over the LAN groups' rules there. A machine's own firewall for its open ports stays.

- **Without the table** (its app is not running yet, or was removed) only what is always open passes: the VPN server drops what has no
  mark from it.
- **Refused, not dropped:** the program gets an error at once.
- **One service of a machine** shares its address and port with the others, so the machine's nginx decides, as today. It reads allow and
  deny lines [from the top, too](https://nginx.org/en/docs/http/ngx_http_access_module.html). A schedule is not offered there.
- **Tor on the master** is a destination like others. Its SOCKS port would be a way around the rules.

**Names.** A rule by name needs addresses, and they come from our own DNS answers:

1. Pi-hole hands the names that stand in a rule, and only these, to a small program beside it.
2. The program asks on, puts the addresses into the rule's set for a day, tells the other master, and only then answers. So the first
   connection opens.
3. A new name in a rule is a reload of Pi-hole's name list, not a restart.

Pi-hole could fill such sets itself, but its releases are
[built without that option](https://github.com/pi-hole/FTL/blob/master/test/test_suite.bats) (`no-nftset`). A **blocked** name is
refused by Pi-hole for that group's subnet; its addresses are not blocked, because others live there too. The limits:

- Many sites share one address. Allowing one of them allows all at that address (measured).
- An address a program knows without asking our DNS is not open, although its name is allowed.
- Where the Internet is allowed, a browser that asks a DNS over HTTPS server gets around a blocked name. That list closes the known ones.

**Two masters** get the same file with the same apply. Each fills its own sets, and a device may ask A and leave through B, so they
tell each other. They have no connection to each other today: this needs a WireGuard link between them, as linked networks have.

**A change** replaces the rules in one step and leaves the sets of names alone. Open connections are looked at once more: what is
still allowed goes on, what is refused now ends. A schedule's start and end and an expired rule are such a change, so summer time
and restarts need no care of their own.

**Rules that do not load** change nothing: the kernel takes all or none. The last good ones stay, also over a reboot, and the page says
"Rules not loaded, those of 14:02 apply" with the reason, per master.

### Tried

`tests/netns/firewall.py`, 22 December 2026: network namespaces on one computer, two masters, two groups, a machine, both IP families.
The VPN was a plain wire, the name server dnsmasq with the options Pi-hole's has. All 45 checks passed in three runs.

| | Result |
|---|---|
| One list: a machine's service, a name | the service opens, its SSH does not; the name's first connection opens over IPv4 and IPv6; another site is refused at once (0.0 s) |
| A block above an allow, below it | counts, does not count |
| Everybody's rules, a device's, its group's | in that order |
| Everything blocked for everybody | names answer, an admin opens the control page and SSH, a machine reaches its updates |
| A change, connections open | what stays allowed: longest silence 0.05 to 0.06 s, with a line every 0.05 s; what is refused now ends at once, also a download from a machine |
| A change nobody confirms | the rules before are back when the time is over; a connection both allow goes on |
| Rules with an error | refused as a whole, those from before count |
| The table taken away | nobody has a way out; what is always open is |
| A name in a rule asked anew, the other master told | 26 to 35 ms; 0.1 s when the other one does not answer |
| Asked at master A, out through B | opens; without the word from A it is refused |
| Five refused tries | one entry with a count of 5 |
| A list of 200,000 networks | loads in 2.4 to 3.1 s, on a busy computer up to 13 s; a change of rules beside it takes 0.02 s |
| One address added beside that list with the `nft` program | 3.2 to 3.6 s: the names program has to talk to the kernel itself |

Not tried: Pi-hole itself, a real master, the gateway, containers, nginx's part, a schedule, a phone, throughput, a VPN provider as the
exit.

## 5. The log

- **What is blocked**, where a rule's log is on and for *No rule fits*: the time, the device and its group, the destination (address,
  port, the name if our DNS answered it), the rule, how often. One line per device, destination and minute.
- **What is opened**: numbers only, for the line before saving. Per group, day and destination: how many connections, of how many
  devices. No device's name. In a group with one device these are one person's numbers.
- **Where and how long:** on the master, gateway or machine that saw it, for the network's log days (`privacy.logs_days`, 7 in a new
  network). The control node asks when an admin opens the page and keeps no copy. Each look is a line in the audit log.
- Pi-hole's query log knows more already: every name each device asked for, for `dns_days`.

**"Why can't Anna reach X?"** *Check destination* takes a device and a destination, inside or outside, and answers with one cause and its
button. Also `kiwi-server access NETWORK --check annas-laptop forum.example:443`.

| Cause | Button |
|---|---|
| A rule, by its list and number, or that none fits | Allow for the device, Allow for the group |
| The DNS blocklist has the name | Allow name |
| The device has a split tunnel: the firewall is not involved | Change tunnel |
| Nothing here blocks it | none; it says when the device last asked for the name |

**Employees' privacy in Germany** (no legal advice; a data protection officer or lawyer confirms it). The log is personal data. A
company has to tell its people before it is switched on ([GDPR Art. 13](https://eur-lex.europa.eu/eli/reg/2016/679/oj)):

- that their Internet traffic goes through the company's masters and which kinds of destinations are blocked;
- what is written when something is blocked, what is not, why, for how long, and who may look;
- whether private use is allowed, whom to ask for an exception, and their rights (access, erasure, complaint).

A works council has a say before such a system is introduced
([BetrVG §87(1) no. 6](https://www.gesetze-im-internet.de/betrvg/__87.html)). The data protection authorities'
[guidance on Internet use at work](https://www.lda.bayern.de/media/oh_email_internet.pdf) (January 2016, German) prefers block and allow
lists to watching, asks to evaluate logs without persons first and by person only on a concrete suspicion, and its model agreement
deletes them after 7 days at most. Its view of private use and telecommunications secrecy is
[no longer the authorities' view](https://www.haufe.de/recht/weitere-rechtsgebiete/wirtschaftsrecht/fernmeldegeheimnis-bei-privater-kommunikation-am-arbeitsplatz_210_634214.html).

Compliance writes this list as a text to hand out, filled in from the network's settings, and adds the log to the record of processing
activities.

## 6. Later, as apps

A master is a rented server with [1 to 2 cores and 2 GB of memory](../first-network.md). Figures from each project's own documentation:

| App | What it adds | Memory and CPU |
|---|---|---|
| [CrowdSec](https://docs.crowdsec.net/docs/next/appsec/intro/) as a web firewall in front of nginx | refuses known attacks on public web apps by the request, takes ModSecurity rules too | [100 MB at rest, about 300 MB with many scenarios and the web rules](https://docs.crowdsec.net/u/troubleshooting/general/); [0.5 ms of CPU per request with its own rules, 1.9 ms with the OWASP rule set](https://docs.crowdsec.net/docs/next/appsec/benchmark/) on a server CPU |
| [ModSecurity](https://github.com/owasp-modsecurity/ModSecurity) with nginx | the same kind, the OWASP rule set only | no figure in its README |
| [Coraza](https://github.com/corazawaf/coraza) with nginx | the same kind | no figure; its README calls the library for nginx experimental |
| [Suricata](https://docs.suricata.io/en/latest/) at the exits | compares traffic with known attack patterns, sees the server name of a TLS connection | its [default limits](https://github.com/OISF/suricata/blob/master/suricata.yaml.in) for connections, streams, fragments and hosts add up to 512 MiB, its rules come on top; no minimum named |

**First: CrowdSec.** The public web apps are what strangers reach, and there it sees whole requests, because nginx ends the TLS. It takes
over from fail2ban for web pages where it is switched on: never both. It needs an nginx with Lua, another image than ours. It
reports attackers' addresses to its makers' network by default; ours would start with that off.

**Suricata second**, and only on a master with 4 GB or more: nearly everything at an exit is encrypted, so it mostly sees names and
addresses, which the rules above judge already.

## 7. What it is not, and what gets worse

- **Not** a virus scanner, a content filter or a protection against somebody who wants data out: an allowed site can carry anything, and
  so can DNS questions.
- **Not** per person on a shared computer: a rule is about a device.
- **A country** is where an address is registered, not who runs the site.
- **An order has to be read.** Ticks had none. A ready choice needs no order, and *Check destination* names the rule that counts.
- **A short list of allowed sites means work:** sites load parts from other names, and somebody has to allow them.
- **All Internet traffic goes through the masters**: their line, their traffic allowance, a longer way. When both are away, a device with
  a forced full tunnel has no Internet.
- **One address for everybody**: a site that blocks it blocks the whole company.
- **Names in rules depend on one more program.** When it stands still, these names do not answer; all others do.
- **A log about people exists** that did not exist before.
- An allowed address stays open for up to a day after its name moved.

## 8. Steps

Each is of use without the next.

| Step | What people get | Size | Proven by |
|---|---|---|---|
| 1. One list | ready choices and the rule list for everybody, groups and devices; machines, services, addresses, ports; always open; the log; the line before saving, *Keep*, *Undo* | L | `rules-netns.py` with the rendered files; `access.py`, which has a device in every group, tries inside and outside |
| 2. Names and the check | destinations by name, blocked names per group, the masters' link, *Check destination* | L | `rules-names.py` on two masters: the first connection through either one, one master restarted, a name added during a download |
| 3. Lists and schedules | the four lists, own lists, countries, schedules, rules that end | M | `rules-lists.py`: a broken list is refused and the last one stays; the largest on a master with 2 GB, with time and memory; a schedule's end during a download |
| 4. The office | the same list for LAN groups at a site's gateway | M | `lan-netns.py` extended; `vip-gateway.sh` with rules on both gateways |
| 5. Apps | what an app's containers reach; each module names what it needs, as its ready choice | L | `rules-apps-vm.sh`: every app starts, updates and works with its own list only |
| 6. Web firewall | CrowdSec as an app | M | `fail2ban.py`'s scanner is refused; a large upload and a Nextcloud sync are not |
| 7. Inspection | Suricata as an app | M | a harmless test pattern is found; throughput and memory before and after |

Step 1 comes after one address per device and the tunnel policy: it replaces the same chains, and until a full tunnel can be forced, rules
for the outside are easy to leave. Step 5 does not cover apps that use the host's network or the VPN client's: their page says so.

## 9. Decided here, and why

| Decided | Why |
|---|---|
| Two levels, no own nftables rules | his word, 22 December: a normal admin would break the network with them |
| Inside and outside in one list, under *Access rules*; *Find* answers "firewall" | one place says what a group may do; the check can name one rule |
| From the top, the first match | most of the others do it so: whoever knows one of them knows ours |
| Everybody's rules before a group's | a block for everybody must not depend on each group's list |
| A block says so at once | a program that waits looks like a broken network |
| The log has the device's name, 7 days, each look in the audit log | without it nobody can answer "why can't Anna reach X?"; a switch *Counts only* leaves the name out |
| Opened connections as numbers without names | the line before saving needs them, and nothing more |
| The office before the apps | the same rules then hold for everybody in a company, and it is the smaller step |
| CrowdSec before Suricata | it fits a master with 2 GB and sees whole requests |
