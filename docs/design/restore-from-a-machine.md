# Restore the network from the copy a machine keeps (design, 16 December 2026)

Previously, anyone with the recovery key also needed the network password to fetch the encrypted backup from a machine,
but could open it with the key alone. Once the machine has the new public key, anyone with the recovery key and the
machine’s address can fetch and open the backup without the password.

**The gap.** The first machine is lost. The network backup lies on the rented server, encrypted. A new machine from the
starter stick asked for a *file*, and nobody had it: the machines take SSH keys only, and the key was in the backup.

**The original design (backlog 73)** (`lib/kiwiserver/copylogin.py`). One more SSH key, for this alone:

- The recovery key gives the key that signs the network backups (`store.copy_key_from`, since 2.170.0 in every open
  store). That one is the salt; the network password goes through scrypt with it. The result is an Ed25519 key.
- The control node knows the password at a login and when it is set. It notes the public half in the secret store. With
  every network backup it stores on a machine, root's `authorized_keys` there gets the line
  `command="/usr/local/sbin/kiwi-last-copy",restrict …`: the newest network backup, encrypted as it lies there, and nothing else.
- A new machine derives the same key from what is typed, fetches, checks the signature, opens.

**What was weighed.**

| | Lost first machine | Recovery key found by someone |
|---|---|---|
| a file only (before) | only with a file saved elsewhere | needs a network backup too |
| recovery key and address | back | has the network |
| **recovery key, password and address** | back, when the password is known | needs the password too |

Who answers at the address needs no proof: a key like this tells a wrong machine nothing, and what comes is used only
when its signature is the recovery key's. Wrong tries wait as wrong passwords do, on the new page and in the machine's fail2ban.
