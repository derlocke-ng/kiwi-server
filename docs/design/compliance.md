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

- **Encryption at rest:** every machine's disk is encrypted and unlocked by its Tang servers
  (NBDE, Network-Bound Disk Encryption: Clevis binds the disk to Tang servers on the network); no
  secret goes to a machine without it. Secrets are in an encrypted secret store with a recovery key.
- **Backups:** encrypted, add-only for the machines (only the admin prunes), an offsite copy,
  databases dumped, game worlds frozen; restore and move per app.
- **Access:** VPN groups and linked networks in one set of Access rules; admin services only for
  admin groups; Tor only through the master.
- **Recovery:** the Recovery area's report of gaps and a runbook per case, warm standby for apps,
  a standby master, two masters.
- **Updates:** maintenance windows, careful order, a signed starter stick.

## What is missing

| Gap | Rule | Where today |
|---|---|---|
| Log retention: Pi-hole keeps queries 91 days (its default), journald without a limit, Nextcloud activity 365 days, nginx about 2 days | GDPR Art. 5 | `modules/dns`, `targets`, `modules/cloud` set none |
| The control page has one shared password: every action is "admin", no second factor; its audit log is never rotated and not protected against change | GDPR Art. 32, GoBD Rz. 111, NIS2 §30 no. 10 | `lib/kiwiserver/control.py` |
| No restore test | GDPR Art. 32(1)(d), CON.3, NIS2 no. 6 | backups only |
| A person removed from the accounts keeps their data in Nextcloud, Paperless, Immich | GDPR Art. 17 | `modules/accounts` |
| No archive that cannot be changed; backups keep 6 months by default (a setting), the offsite copy prunes the same | GoBD Rz. 107–111, OPS.1.2.2 | `modules/backup-server` |
| Nextcloud: AIO keeps versions, trash and activity 30 days at most and never rotates its audit log; end-to-end encryption is on by default (the tax office must read documents) | GoBD Rz. 110, 134 | `modules/cloud` |
| TLS takes OpenSSL's defaults (X25519, ChaCha20) | TR-02102-2 | `modules/reverse-proxy/nginx.conf.j2` |
| A removed machine's LUKS password and Tang keys stay as they are | CON.6 | `docs/machines.md` |
| No `SECURITY.md`, no SBOM, no scan of the container images, nine container images on `:latest` | CRA, NIS2 no. 5 | repositories |
| No incident timeline to hand in | NIS2 §32, GDPR Art. 33 | the audit log |

## Proposal

In this order; each is a PR of its own, shown before it is merged.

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
