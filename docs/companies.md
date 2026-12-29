# For companies

You run a small company, a practice or a club, and somebody asks how safe your IT is: a customer, an insurer, a data protection officer. This
page says what the network already does, what you switch on, and what no software can do for you.

**There is no certificate here.** Software alone is not compliant, and the standards below do not certify software. The network gives you
working technology and the papers about it. A person checks and signs them.

## See where you stand

Open **Compliance** on the [control page](control.md). For each set of rules it counts the technical measures your network meets, as the last
status check saw them. A backup, an offsite copy or a restore test that is only set up, and that nothing has seen yet, is listed under *No
evidence yet* and does not count. Press a number, and you see what is in place and what is left to do.

It covers the GDPR (DSGVO), GoBD, NIS2, the BSI's IT-Grundschutz and TR-02102, the Cyber Resilience Act, and DIN SPEC 27076.

## DIN SPEC 27076, the CyberRisikoCheck

This is the German check for companies of up to 50 people: a conversation with an IT service provider about 27 points. The network answers the
twelve technical ones:

| Nr. | What the check asks for, in our words | In your network |
|---|---|---|
| 8 | only those who need it get at the data | yes: groups and access rules |
| 9 | everyone has their own password | with the app [Accounts](accounts.md) |
| 10 | a second factor | switch on *Require 2FA* in Accounts |
| 11 | backups at least every week | every night, once you have chosen where they go |
| 12 | nobody else can read the backups | yes: encrypted before they leave the machine |
| 13 | it is written down how backups are made | the network writes a draft, a person checks it |
| 14 | backups are kept elsewhere and tested | each machine tests one app a week once *Restore test* is on; elsewhere with an [offsite copy](backups.md#a-copy-at-another-place) |
| 15 | updates are installed at once | automatically, in each machine's maintenance window |
| 21, 22 | a firewall that lets through only what is needed | yes: only the rented server is open to the Internet, and [access rules](network.md#access-control) decide what each group reaches |
| 24 | the way in from outside is encrypted | yes: only over the VPN |
| 26 | remote maintenance is encrypted | yes |

The other fifteen are about people and rooms. Nobody can install them for you:

- who is responsible, and who installs the updates
- training, an emergency plan, and rules for working from home
- confidentiality agreements with staff and contractors
- passwords on every phone and PC, and protection against malware
- macros switched off, software only from safe sources, and old devices replaced
- a Wi-Fi with a long password and a separate one for guests
- protection from fire, water and surges

## The papers

**Documents for audits**, under *Network settings*, writes drafts in German or English from what your network really does: the technical and organisational
measures, the record of processing activities, the concepts for encryption and backups, an outline for the tax office, and a sheet for the
CyberRisikoCheck with all 27 points. What only you can know is left open and marked.

After a security incident, **Incident report…** in the ⋮ of **Compliance** collects what the network recorded, with the fields the
reports to the authorities ask for.

## Good to know

- Kiwi is made by one developer and was not audited independently.
- The network keeps logs with people's names only as long as you say: [How long logs are kept](security-reference.md#how-long-logs-are-kept).
- In Nextcloud, **For a company (GoBD)** sets ten years for file versions, but Nextcloud deletes the oldest
  when versions exceed half the free quota. Only the previous log is kept, so set **Rotate logs at (MB)**
  high enough to avoid two rotations between backups.
- When someone leaves, check [what will be erased](accounts.md#when-someone-leaves). Paperless, XMPP and Nextcloud
  with company settings are unticked by default. Immich deletes the files at its next nightly cleanup.
  Other services, such as Vaultwarden, need separate action.
- Backups keep what was erased until they are pruned. The page says how long that is with your settings.
- A [copy of a person's data](control-reference.md#download-a-persons-data) says in its README what is not in it: account passwords and
  passkeys, Vaultwarden data, chat history and issues and comments in other people's Forgejo repositories.
