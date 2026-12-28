# GDPR, GoBD and the security rules of the EU and Germany (design, 8 December 2026)

The owner, 8 December 2026: "think about DSGVO compliancy, maybe even GoBD conformity since
nextcloud can use versioning; this should and will be used by companies and hopefully many
governmental institutions", and "more nist stuff or whatever is needed in the eu and germany".

No software is compliant by itself: the admin who runs it is, with the software, its settings
and its documents. What kiwi-server can do is make the right thing the default, make the rest one
setting away, and write the documents an auditor asks for from what the network knows. Nothing
here is legal advice: a data protection officer, a lawyer or a tax advisor confirms it.

## What applies

| Rule | Who | What it asks of the software |
|---|---|---|
| GDPR (DSGVO) | everyone with personal data | little data, kept briefly (Art. 5, 25); a record of processing activities (Art. 30); encryption, availability, restore in time and regular tests (Art. 32); breaches noticed and reported in 72 h (Art. 33); a person's data shown, handed over and erased (Art. 15, 17, 20); contracts with processors (Art. 28) |
| GoBD and §147 AO | companies with tax-relevant documents | nothing changed or deleted without a trace (Rz. 107–111; a plain file system "regularly" is not enough, Rz. 110); kept 10 years (books), 8 (vouchers, since 2025), 6 (letters); readable and unencrypted for the tax office (Rz. 134, 158 ff.); a Verfahrensdokumentation (Rz. 151 ff.) |
| NIS2 / BSIG 2025 (since 6 Dec 2025) | important entities, the federal administration; each Land for its own | ten measures by the state of the art (§30), incidents reported in 24 h / 72 h / one month (§32), multi-factor logins, supply chain, tested backups |
| BSI IT-Grundschutz (Grundschutz++ from 2027) | public bodies, many companies | building blocks: crypto concept (CON.1), backup (CON.3), deletion (CON.6), logging (OPS.1.1.5), archiving (OPS.1.2.2), patching (OPS.1.1.3) |
| BSI TR-02102 (2026-01) | public bodies, by contract others | which algorithms: RSA ≥ 3000, AES-GCM, TLS 1.3 (1.2 until 2031), curves secp/Brainpool; X25519/ChaCha20 not listed (not thereby insecure); post-quantum hybrid (ML-KEM) from 2032 |
| Cyber Resilience Act (EU 2024/2847) | whoever sells it or support for it; lighter for an open-source steward | reporting exploited holes in 24 h (since 11 Sep 2026); from 11 Dec 2027: secure defaults, security updates, SBOM, a disclosure policy, a stated support period |
| ISO/IEC 27001, NIST CSF 2.0 | by choice | mapping only (backup 8.13, logging 8.15, crypto 8.24, authentication 8.5, deletion 8.10) |

## What kiwi-server does already

- **Encryption at rest.** Machines can unlock their LUKS disks with Tang servers. Sending secrets to a
  machine with a plain disk needs a person's approval. The secret store has a recovery key.
- **Backups:** encrypted, add-only for the machines (only the admin prunes), an offsite copy,
  databases dumped, game worlds frozen; restore and move per app.
- **Access:** VPN groups and linked networks in one set of Access rules; admin services only for
  admin groups. On a node, Tor uses the VPN by default.
- **Recovery:** the Recovery plan's report of gaps and a runbook per case, warm standby for apps,
  a standby master, two masters.
- **Updates:** maintenance windows, careful order, a signed starter stick.

## What to check on a network

| Measure | Rule | What Kiwi Server offers |
|---|---|---|
| [Log retention](../security-reference.md#how-long-logs-are-kept) | GDPR Art. 5 | New networks get `privacy: { logs_days: 7, dns_days: 7, audit_days: 365 }` under `defaults:`. Older networks keep their settings. |
| Access to the control page | GDPR Art. 32, GoBD Rz. 111, NIS2 §30 no. 10 | Admins can use individual accounts with a second factor. The control node chains and signs audit entries. |
| [Restore tests](../backups-reference.md#restore-tests) | GDPR Art. 32(1)(d), CON.3, NIS2 no. 6 | First-run setup sets `restore_test: weekly` for backups. The backup app checks one app a week in a separate folder. Without this setting the test is off. The Recovery plan shows results. |
| A person's data | GDPR Art. 17 | Export and erasure in supported apps. Check what remains in other apps and in backups. |
| Archive | GoBD Rz. 107–111, OPS.1.2.2 | Yearly backups can be kept for ten years. A write-once offsite copy is still planned. |
| Nextcloud | GoBD Rz. 110, 134 | Company mode keeps versions and deleted files and turns on the audit log. |
| TLS | TR-02102-2 | The reverse proxy offers the BSI profile as an option. |
| Removing a machine | CON.6 | `remove --erase` can erase LUKS key slots. Check which disks the machine confirmed it erased. |
| Vulnerability reports and components | CRA, NIS2 no. 5 | [SECURITY.md](https://github.com/derlocke-ng/kiwi-server/blob/main/SECURITY.md) explains how to report a problem. Releases include an SBOM. The weekly scan covers the control image. |
| Incident report | NIS2 §32, GDPR Art. 33 | Kiwi Server drafts a report from the audit log. A person reviews and submits it. |

## Original proposal

1. **A `privacy:` setting for the whole network** with retention days for every log (Pi-hole,
   journald, Nextcloud, nginx, fail2ban, the control page's audit log). Defaults short: 7 days for
   logs with addresses. The owner's own network keeps what it has today until he changes it.
2. **People on the control page:** each person logs in with their account (Kanidm) and a second
   factor; the audit log names them, is rotated and chained (each entry signs the one before),
   so a change shows.
3. **A compliance pack written from the network data:** the technical and organisational measures
   (TOM), the record of processing activities (Art. 30), a draft Verfahrensdokumentation, the
   crypto and backup concepts, the list of machines and processors (the VPS's hosting provider, the
   exit provider). On the control page under Settings, as files to download; a person signs them.
4. **Restore tests:** a timer restores an app's newest snapshot into a scratch place once a week,
   checks it, and Recovery says when it last worked.
5. **A strict TLS mode** (TR-02102): AES-GCM, secp/Brainpool curves, ML-KEM hybrid once nginx has
   it. A setting; the default stays as it is.
6. **An archive mode** for companies: Paperless with delete rights only for an archive role, its
   trash kept; a yearly snapshot kept for the retention years; the offsite copy on write-once
   storage (S3 Object Lock).
7. **Nextcloud settings for companies:** `admin_audit` on, versions kept for a fixed time, no
   end-to-end encryption in shared folders.
8. **Erasing a person** in every app that knows them, as one action; erasing a removed machine's
   LUKS password.
9. **An incident view:** what happened, from the audit log and the machines' reports, as one file
   for the 24 h and 72 h reports.
10. **The CRA basics in the repositories:** `SECURITY.md` with a disclosure address, an SBOM with
    each release, container image scans in CI, pinned container images, a stated support period.

## For a lawyer or tax advisor

- The exit provider's role (its policy calls it a controller in the GDPR sense, not a processor).
- Whether Paperless with an archive mode meets GoBD Rz. 110, and the retention per document type.
- The project's role under the CRA (open-source steward or manufacturer), and NIS2 scope per user.
- The rules of each Land for its administration.

## Sources

GDPR [Regulation 2016/679](https://eur-lex.europa.eu/eli/reg/2016/679/oj) · GoBD [BMF 28 Nov 2019](https://www.lfst.bayern.de/fileadmin/RESSOURCEN/INFORMATIONEN/Steuerinfos/Weitere_Themen/Aussenpruefung/2019-11-28-GoBD-1.pdf), changed 2024 and 2025 · [§147 AO](https://www.gesetze-im-internet.de/ao_1977/__147.html) ·
[BSIG 2025 §30](https://www.gesetze-im-internet.de/bsig_2025/__30.html) · [BSI TR-02102](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Publikationen/TechnischeRichtlinien/TR02102/BSI-TR-02102.pdf?__blob=publicationFile) ·
[Cyber Resilience Act 2024/2847](https://eur-lex.europa.eu/eli/reg/2024/2847/oj) · Nextcloud [data retention](https://docs.nextcloud.com/server/stable/admin_manual/gdpr/data_retention.html) ·
Pi-hole [FTL settings](https://docs.pi-hole.net/ftldns/configfile/) · [S3 Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)
