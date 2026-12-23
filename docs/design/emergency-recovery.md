# Emergency recovery by other people (design, 23 December 2026)

Status: a proposal. Nothing of it is in Kiwi Network yet.

Somebody who runs a network dies, or cannot act any more. The people who are left get at the data together: two of
three, for example two family members, or two directors of a company. One of them alone gets nothing, and neither does
whoever finds one sheet of paper or demands it.

![Three parts on paper, any two open everything](../images/emergency-recovery.svg)

## Today

The recovery key and a network backup rebuild the whole network ([Recovery](../recovery.md)). Whoever has both has
everything. Without the recovery key and the network password nobody has anything.

## The emergency key and its parts

A second key, beside the recovery key. It is on the secret store's list of keys, so every network backup opens with it.
Nobody has it whole: it is made in memory, split, printed and forgotten.

| | |
|---|---|
| Secret | 128 random bits. The age key of the store is derived from it, hybrid when the store's keys are |
| Split | Shamir's secret sharing: any 2 of 3 by default, up to 16 parts, any number needed from 2 |
| Written as | [SLIP-39](https://github.com/satoshilabs/slips/blob/master/slip-0039.md): 20 English words per part, and a QR code with the same words |

Why SLIP-39 and not a format of our own:

- It is final and has implementations in several languages. The parts can be put together without us.
- The first four letters identify a word, and up to three wrong words are always found.
- A part says which set it belongs to and how many are needed. Two parts of different sets are refused.

A recovery key split in parts would do the same. A key of its own is better: the parts can be made anew, or taken back,
without a new recovery key.

## What each person gets

- **A sheet of paper**: what it is for, that it opens nothing alone, how many are needed, the words and the QR code, and
  five steps for somebody who has never seen Kiwi. The names of the others are not on it unless the admin wants that:
  whoever finds one sheet should not learn where the next one is.
- **A USB stick**: the starter stick with the network backup of that day on it, encrypted. It is of no use without two parts.

## What the stick does

It starts any PC from memory and writes to no disk of the network.

1. *Emergency recovery*, then two parts: by camera or by their words.
2. It opens the network backup on the stick, then looks for a newer one: on the disks that are connected, and with the
   login that is in the backup, at the storage provider. It says which day it uses.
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

For a company this is dual control: a recovery needs two people. The print of the parts and each change is in the audit log.

## Once a year

*Try parts* on the stick puts two parts together, opens the network backup and says its date. It shows nothing else. **Recovery plan** then
says when the parts were tried last, and reminds after a year. The sticks get the newest network backup at the same time.

## In the interface

**Recovery plan** gets one group, *Emergency recovery*: `3 parts, 2 needed · made 23 Dec · not tried`, with *Make parts*, *Letter* and
*Stick*. Without parts, it is one line. It is offered in the first-run setup after the recovery key, and can be skipped.

## Decided here, and why

| Decided | Why |
|---|---|
| A key of its own, not the recovery key in parts | parts can be replaced without a new recovery key |
| 20 words (128 bits), not 33 (256 bits) | nobody can guess either; fewer words are fewer mistakes |
| A stick, not a program to install | it works on any PC, and leaves nothing behind there |
| The sheet does not name the others | one sheet found must not lead to the next |
| Read-only on the network's disks | a mistake must not cost what is left |

## Order of building

1. SLIP-39 in Python, tested with the vectors of the specification and against a second implementation. S-M.
2. The emergency key on the store's list, the sheets, *Emergency recovery* on **Recovery plan**. M.
3. The network backup on every machine's boot partition. M.
4. The stick: parts, network backup, passwords, files. L.
5. The vault's emergency account and the letter. M.
6. The drill: somebody who has never seen Kiwi gets two sheets, a stick and the disks of a test network, and is not helped.

## To decide

1. How many parts, and how many are needed? Proposed: 3 and 2.
2. Does the sheet name the other holders? Proposed: no.
