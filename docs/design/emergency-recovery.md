# Emergency recovery by other people (design, 23 December 2026)

The code to split and check an emergency key, add it to the secret store and sign network backups is in place.
A machine that receives a network backup can also keep an encrypted copy on its boot partition.
The sheets, the recovery stick and the vault's emergency account are still plans. There is no *Make parts* button yet.

Decided on 23 December: three parts, any two of
them; the vault by an emergency account of its own. Amended on 25 December: the scheme compared with what exists, 256 bits
instead of 128, the sample sheet, the program's origin, the offsite host since 2.433.0, a second signature, the yearly try,
the vault's limits, dual control, machines carried off, and what is not protected. Amendments are marked *(25 Dec)*.

Somebody who runs a network dies, or cannot act any more. The people who are left get at the data together: two of
three, for example two family members, or two directors of a company. One of them alone gets nothing, and neither does
whoever finds one sheet of paper or demands it.

![Three parts on paper, any two open everything](../images/emergency-recovery.svg)

## Today

The recovery key and a network backup rebuild the whole network ([Recovery](../recovery.md)). Whoever has both has
everything. A controller that still has its key can also open the secret store.

## The emergency key and its parts

A second key, beside the recovery key. It is on the secret store's list of keys, so every network backup opens with it.
Nobody has it whole: it is made in memory, split, printed and forgotten.

| | |
|---|---|
| Secret | 256 random bits *(25 Dec: was 128)*. They are the age key itself: hybrid (ML-KEM-768 with X25519) when the store's keys are, classic when they are classic |
| Split | Shamir's secret sharing: any 2 of 3 by default, up to 16 parts, any number needed from 2 |
| Written as | [SLIP-39](https://github.com/satoshilabs/slips/blob/master/slip-0039.md): 33 English words per part, and a QR code with the same words |

**Why 256 bits** *(25 Dec)*. Shamir's scheme itself has no post-quantum question: one part tells nothing about the secret,
whatever computer looks at it. What the parts open has one. The store's keys are hybrid by default, and age makes the
ML-KEM-768 and the X25519 key of a hybrid identity from 32 bytes. 256 bits are those 32 bytes, so the parts keep the store's
level. 128 bits would have to be stretched to 32 bytes, and a search over them stays a search over 128 bits: the level of
AES-128, NIST's lowest post-quantum category. The price is 33 words per part instead of 20, which the QR code and the
4-letter prefixes make up for.

Proved on 25 December in the control image 2.422.0 (age 1.3.2), with `store.py`'s own functions and no network: age-keygen's
own hybrid identity holds 32 bytes, and `_bech32` gives it back unchanged; 32 random bytes under the hybrid prefix are taken
by `age-keygen -y` (a public key of 1959 characters, `is_pq` true, the same public key every time); a file encrypted for it
with `encrypt_bytes`, as a store's list of keys does, has an `mlkem768x25519` stanza and opens with those 32 bytes through
`decrypt_file`; 16 bytes are refused by age. The script goes into `tests/drills/` with the first piece of the build.

Why SLIP-39 and not a format of our own:

- It is final and has implementations in several languages. The parts can be put together without us.
- The first four letters identify a word, and up to three wrong words are always found.
- A part says which set it belongs to and how many are needed. Two parts of different sets are refused.

**What else there is** *(25 Dec)*, looked at before choosing:

| Scheme | What it is | Why not |
|---|---|---|
| [SLIP-39](https://github.com/satoshilabs/slips/blob/master/slip-0039.md) (status: Final) | Shamir over GF(256); 1024 words, each known by its first 4 letters; a 3-word RS1024 checksum per part that always finds up to 3 wrong words; a random set identifier, so parts of different sets refuse each other; groups (up to 16 of up to 16 parts); 128 or 256 bits | taken |
| [age-plugin-sss](https://github.com/olastor/age-plugin-sss) | the only threshold plugin on [age's own list](https://github.com/FiloSottile/awesome-age) (beta): splits each file's key and encrypts each part for an age recipient or a password | parts are files for keys, not words on paper; "experimental until v1.0.0" (v0.4.0); packaged in neither Fedora nor Debian; would be needed on every controller that writes the store |
| [ssss](https://src.fedoraproject.org/rpms/ssss) | Shamir on the command line; [Debian](https://packages.debian.org/source/sid/ssss) and Fedora 0.5, GPL-2.0, unchanged since 2006 | hex strings without a checksum or a word list: a wrong character is not found |
| [libgfshare](https://packages.debian.org/source/sid/libgfshare) (`gfsplit`, `gfcombine`) | Shamir over GF(256), MIT; Debian only | binary share files, nothing to read off paper |
| [SSKR](https://github.com/BlockchainCommons/Research/blob/master/papers/bcr-2020-011-sskr.md) | SLIP-39's fields with Bytewords, by Blockchain Commons | not compatible with SLIP-39, fewer implementations, packaged nowhere |
| Clevis `sss` | Shamir over Tang servers and TPMs | for machines online at boot ([Disk unlock](unlock.md)), not for paper |

**The code** *(25 Dec)*: SatoshiLabs' reference implementation,
[python-shamir-mnemonic](https://github.com/trezor/python-shamir-mnemonic): MIT, pure Python, no dependency outside the
standard library (`click` only for its own command line), about 40 KB with its word list. Packaged as
[python-shamir-mnemonic](https://packages.debian.org/source/trixie/python-shamir-mnemonic) in Debian 13 and later and as
[`python3-shamir-mnemonic`](https://src.fedoraproject.org/rpms/python-shamir-mnemonic) in Fedora (0.3.0 in both; upstream is at 0.3.1). Kiwi vendors one pinned version (approved 25 December) instead of
depending on the package: Ubuntu's and macOS controllers have none. What it costs: those files under the MIT licence, a look
at upstream with each release, and the specification's `vectors.json` in the tests. Upstream says plainly that it "should not
be used for handling sensitive secrets": it is not hardened against side channels (timing, memory). The parts meet in one
place only, the stick, which runs alone on an offline PC; the split happens on a controller that holds the opened store
anyway. Writing our own would replace that warning with code nobody else has read.

A recovery key split in parts would do the same. A key of its own is better: the parts can be made anew, or taken back,
without a new recovery key. New parts of the same secret would not do: two old parts still give it.

**Words** *(25 Dec)*. People see *part* (SLIP-39's "share"; one word, never "share", which is a shared folder) and *Emergency
recovery*. The emergency key itself is never shown: it exists whole only in memory, while parts are made or put together.
[Words](../words.md) calls the recovery key "the secret store's emergency key" today; that line changes with the build, so
that one name means one thing.

**A second signature** *(25 Dec)*. A network backup is signed with a key made from the recovery key
(`backup._signature`, `copy_key_from`), and the restore checks it with the key it is given. The emergency key cannot check
that signature, so every network backup gets a second one, with a copy key made from the emergency key in the same way. A
network backup without it is opened by the stick only after a warning.
*(25 Dec, built)* Each copy key lies in the store with the key it is for. One that names another key (a power cut
after the list of keys changed, before the store had the new copy key) signs nothing, and the network backup says so. The
recovery key's copy key names its key the same way.

## What each person gets

- **A sheet of paper**: what it is for, that it opens nothing alone, how many are needed, the words and the QR code, and
  five steps for somebody who has never seen Kiwi. The names of the others are not on it *(25 Dec: decided, also not as an
  option)*: whoever finds one sheet should not learn where the next one is.
- **A USB stick**: the starter stick with the network backup of that day on it, encrypted. It is of no use without two parts.

### The sheet *(25 Dec)*

![A sample sheet, every word on it made up](../images/emergency-recovery-sheet.svg)

One page, printed from the Recovery plan, one per holder. On it:

- whose network it is, *Part 2 of 3*, and that any 2 are needed;
- two sentences: it opens nothing alone; use it only when the admin cannot act or asks; never photograph it, never type it
  into a website, never disguise the words (leetspeak, changed letters): the split is the protection;
- five steps, each one line;
- the 33 words, numbered, and a QR code with the same words. The check: a word that is not on the list is refused at once,
  the first 4 letters are enough, and the checksum names a wrong word. All parts of one set begin with the same two words;
- the day the set was made, and that a newer sheet replaces it;
- where the data is: the stick, every machine, the offsite host's name and address (not its login);
- who can help: a person the admin names who knows Kiwi and holds no part, and that nobody who calls asks for the words.

Not on it: who holds the other parts, any password or login, the recovery key, the machines'
addresses, the network password.

### Where the program comes from, and how the family knows it is the real one *(25 Dec)*

The program is on the stick, which comes in the same envelope as the sheet: the admin makes it from Kiwi's signed install
media, as the starter stick is made today. The sheet says to use only that stick or another holder's. Whoever has lost
theirs asks the helper on the sheet: the helper downloads the stick from Kiwi's release page and checks its signature
before it is started. A fake program could take the words; nothing on paper prevents that, so the sheet says never to type
the words anywhere else. When two parts are in, the stick shows the network's name and the day of the network backup it
opened, which the holders can compare with what they know.

## What the stick does

It starts any PC from memory and writes to no disk of the network.

1. *Emergency recovery*, then two parts: by camera or by their words.
2. It opens the network backup on the stick, then looks for a newer one: on the disks that are connected, and with the
   login that is in the backup, at the offsite host. It says which day it uses. *(25 Dec)* Since 2.433.0 a backup server
   with an offsite copy puts the newest network backups there too, encrypted for the store's keys, and `offsite.py` reads
   them over WebDAV or SFTP with nothing else; the stick uses that. The emergency key is on the store's list, so they open
   with it. Without any stick, the offsite login has to come from somewhere else: it is not on the sheets, because one
   sheet would then be enough to delete the offsite copy.
3. It offers three things:

| Choice | What happens |
|---|---|
| **Copy files** | opens the connected disks with their LUKS passwords, read-only, or the backups; lists the apps and the people; copies into folders on another disk |
| **See passwords** | LUKS passwords, admin logins, the letter, and the vaults that were shared for this |
| **Start the network again** | *Restore network*, as after the loss of the control node, on the old machines or on new ones |

**The network backup on every machine.** Today the network backups on the backup servers lie on encrypted disks: to open
the disk one needs the backup that is on it. So each machine keeps the newest network backup on its boot partition too.
It is encrypted in the same way as the copy that goes to a storage provider.

## The password vault

A restored Vaultwarden shows nothing: each vault is encrypted with its owner's master password. Vaultwarden has *Emergency
access* for this: an account that a person names can read that person's vault.

1. With the parts, Kiwi makes an emergency account in the vault. Its password is encrypted for the emergency key alone and
   lies in the network backup. The network itself cannot open it.
2. Each person decides for themselves: *Settings*, *Emergency access*, that account. Nobody else can do it for them, and
   a master password is never written down or given to anyone.
3. The stick opens the vault from the backup, without the server. Vaultwarden's waiting time does not apply there: two parts are the
   protection.

To prove first: that a vault opens in this way from a backup, after a changed master password and after a new encryption key
of the account. And that the admin cannot put another account in the emergency account's place: the app shows a fingerprint, and
the sheet has the same one.

**What is possible, and what not** *(25 Dec)*:

- Possible: Vaultwarden has *Emergency access* without Premium (`EMERGENCY_ACCESS_ALLOWED`, on by default; Bitwarden's own
  server sells it with Premium). When a person confirms the emergency account, their app encrypts their vault's key with the
  emergency account's RSA public key ([Bitwarden security white paper](https://bitwarden.com/help/bitwarden-security-white-paper/)),
  and the server stores it. *View* reads every item of that person's own vault, attachments included.
- Likely: a changed master password breaks nothing, because it wraps the same vault key anew. The white paper suggests
  that without saying it; it is in the list to prove.
- Not known: what *Rotate account encryption key* does to an emergency access that was given. Bitwarden's documentation
  does not say. If it ends it, the person confirms the emergency account again, and Kiwi has to see that.
- Not possible: a vault that its person never shared. Its key exists only under their master password. Kiwi cannot add it,
  and neither can an admin.
- Not possible: organisation vaults (collections) through a person's emergency access. They are shared with the
  organisation's key, not the person's.
- Not post-quantum: emergency access uses RSA-OAEP. Whoever has the vault's database and breaks RSA reads what was shared.
  Kiwi cannot change that; the database itself lies only in backups encrypted for the network.

Vaultwarden tells a person by email that somebody asked for emergency access. A server without email tells nobody. Kiwi's
notifications have to say it then.

## The letter

A text for what is outside the network: a bank, a wallet, a contract, a wish. It is encrypted for the emergency key alone. Kiwi
shows its date, not its text, and a new one replaces it.

## New parts, and taking them back

| Step | A power cut after it |
|---|---|
| 1. A new emergency key is made and split, the sheets are printed | the old parts are the ones |
| 2. Two of the new parts are typed in: they are readable and belong together | the same |
| 3. The new key takes the old one's place on the store's list; the letter and the vault's account are made anew | the store opens with the old key or the new one. The next open finishes the change |
| 4. A new network backup goes to every place | as with any network backup |

The old parts still open network backups from before. Each place keeps them for a while, and a USB stick keeps its own for
good. So the page says until when old backups exist, and asks for the old sheets and sticks. When a holder is no longer trusted, the network's
keys have to be rotated as well: *Rotate keys*, as for a lost controller.

## What it protects against, and what not

| Case | |
|---|---|
| One sheet or one stick is found, stolen or demanded | nothing opens, and it does not say who has the others |
| All machines are carried off | started elsewhere, they wait for a LUKS password: the Tang server on the master answers the site's own address only ([Encrypted disks](encryption.md)). Started at the site, they open |
| Two holders act together while the owner is alive | they get everything, and nobody is asked. Paper has no waiting time. Choose people who would not do that, or 3 of 5 |
| A holder loses a sheet | the other two still open everything. Make new parts |
| The words are copied | the same as the sheet |
| A machine is taken while it runs | its disk is open. No recovery key changes that |
| *(25 Dec)* One person holds two parts (a couple, or one gave theirs to another) | that person alone has everything |
| *(25 Dec)* A part is photographed, or typed into another program | the copy is a part: whoever has it and one more has everything. Make new parts |
| *(25 Dec)* Two sheets are lost and there is no second set | the parts open nothing any more. The recovery key still opens the network; the vaults and the letter are gone |
| *(25 Dec)* Two holders are asked by the same person (a scam, pressure) | the parts cannot tell. The sheet says that nobody who calls asks for them |

For a company this is dual control: a recovery needs two people. The print of the parts and each change is in the audit log.

**Dual control** *(25 Dec)*. Two parts are dual control for the vaults and the letter: those are encrypted for the
emergency key alone. The network itself also opens with the recovery key, which one person may hold whole. A company that
wants dual control for everything keeps the recovery key under dual control as well, outside Kiwi: in a safe that two
people open together. The Recovery plan says so where parts exist and the recovery key was shown to one person. Making
parts, printing them and every try go into the audit log with who did it.

**Machines carried off together** *(25 Dec)*. Started elsewhere, Kiwi's layout keeps them locked: the Tang server on the
master answers only the site's own address, and two Tang servers at home wait for each other ([Encrypted disks](encryption.md)).
They open where the machine with the Tang server has an unencrypted disk, or when they are started at the site itself,
which a thief who carries them off does not do. Tang servers at two places needed together (Clevis `sss` with t = 2,
*Required responses* 2 in [Disk unlock](unlock.md)) would close the last case, and lock every machine of the site whenever
the other place or the line to it is down. Recommendation: not by default. *Required responses* stays available for a site
that wants it, and a drill proves the default case: all machines of a site, started at another address, wait.

## Once a year

*Try parts* on the stick puts two parts together, opens the network backup and says its date. It shows nothing else. **Recovery plan** then
says when the parts were tried last, and reminds after a year. The sticks get the newest network backup at the same time.

*(25 Dec)* How it breaks nothing: the stick is started on a PC without a network, and *Try parts* compares the public key that
the two parts make with the one on the network backup's list, as *Try…* does for the recovery key ([Ways in](ways-in.md)).
No disk is opened. Parts are never typed into the control page, Kiwi or Kiwi Server: a machine on the network that saw two
parts would see the vaults' key. The stick writes the day and which parts were tried to its own partition; when it is next
put into a controller for its newer network backup, that day goes to the Recovery plan. Each holder's sheet is tried in
turn over the years: parts 1 and 2, then 2 and 3, then 3 and 1.

## Planned in the interface

**Recovery plan** gets one group, *Emergency recovery*: `3 parts, 2 needed · made 23 Dec · not tried`, with *Make parts*, *Letter* and
*Stick*. Without parts, it is one line. It is offered in the first-run setup after the recovery key, and can be skipped.

## Decided here, and why

| Decided | Why |
|---|---|
| A key of its own, not the recovery key in parts | parts can be replaced without a new recovery key |
| 33 words (256 bits), not 20 (128 bits) *(25 Dec: was the other way round)* | the parts keep the store's post-quantum level; the QR code and the 4-letter prefixes make up for the length (Why 256 bits) |
| A stick, not a program to install | it works on any PC, and leaves nothing behind there |
| The sheet does not name the others | one sheet found must not lead to the next |
| Read-only on the network's disks | a mistake must not cost what is left |

## Order of building

1. SLIP-39 in Python, tested with the vectors of the specification and against a second implementation. S-M.
   *(25 Dec)* The reference implementation vendored at a pinned version, not written anew; the 256-bit proof as a drill.
2. The emergency key on the store's list, the sheets, *Emergency recovery* on **Recovery plan**. M.
   *(25 Dec)* With the second signature on every network backup.
3. The network backup on every machine's boot partition. M.
4. The stick: parts, network backup, passwords, files. L.
5. The vault's emergency account and the letter. M.
6. The drill: somebody who has never seen Kiwi gets two sheets, a stick and the disks of a test network, and is not helped.

## To decide

1. How many parts, and how many are needed? Answered 23 December: 3, any 2.
2. Does the sheet name the other holders? Decided 25 December: no.

Decided 25 December, for the flow that makes parts:

3. *Make parts* comes with the stick (piece 4): no sheet is printed before its five steps can be followed. The emergency
   key, its place on the store's list and the second signature are in earlier, with nothing a person can reach.
4. The check: the step of *New parts* where two of the new parts are typed back from the sheets. The key that goes on the
   list is the one they give back; wrong ones change nothing. No later *Try parts* on the control page or in the apps.
5. The sheets are one HTML document for the control page, Kiwi Server and the command line. The page serves it never cached;
   the app's file lies in RAM and is deleted when the flow closes; Save is on purpose.
6. The sheet's personal lines (whose network, who can help) are asked each time and kept nowhere.
7. The offer in the first-run setup follows after the flow, in a change of its own.
