# The synced folder is signed (design, 23 December 2026)

Status: built.

A network without a control node keeps its data in a folder that Nextcloud, Syncthing or the like syncs
([Without a control node](../control-reference.md#without-a-control-node-a-synced-folder)). The files there are encrypted
for the list of keys that lies beside them. A controller takes from the folder what a controller of the network saved, the
list of keys included. With a control node nothing changes: it knows each controller by its key and asks on every request.

## What is signed, and with which key

- `kiwi-fleet.json`, written last, names each file in the folder with its SHA-256, the revision, and the revisions before
  it. The signature is an HMAC-SHA-256 over all of that, so it covers the list of keys, the store and the network file.
- The key is in the secret store, `secrets/folder-keys.json`: whoever can open the store can sign, and nobody else. The
  first save into a folder makes it.
- **Somebody leaves, a new key.** Each key notes the removals in the list it was made for. When the list has another one
  (a controller removed, a new recovery key or network password, a rekey, two lists merged), the next key is made in the
  same step that encrypts the store for the new list. Who left never had it. Joining makes none.
- The older keys stay in the store, and a save is signed with each of them. A controller that was off for weeks checks it
  with the newest key it has, and gets the others with what it takes.

## What a controller checks, at every pull and push

| The folder's data | What happens |
|---|---|
| has a revision this controller took, saved, or read in a signed manifest (`control/folder-revisions`) | taken, or merged as an older copy that was put back |
| is signed with the newest key here | taken or merged |
| is signed with an older key only: saved by a controller that does not know yet who left, or by the one who left | a person says which side counts, as for any setting both sides changed. *This one's*: the folder gets this controller's data, and the other controller brings its changes with its next sync |
| has none of these signatures | refused, nothing is taken. **Sync** the controller that saved it last, or `control push --force` puts this one's there. What was there does not become one of the folder's revisions |

- **The first time.** A computer that joins has nothing to check with. It takes what its key opens when the signature fits the
  key in that same store: all of it was saved by one who has the store.
- **The recovery key.** The manifest has a second signature, with the key that signs network backups. The recovery key gives
  that key, so a new computer with nothing but the recovery key checks the folder as it checks a network backup. A computer
  that has neither asked to join nor the recovery key needs `--force`.
- **A lost key.** A controller whose `folder-keys.json` is gone or damaged makes a new one with its next save. The signature
  with the network-backup key still fits, so the other controller is asked once which side counts, and both have one key again.
- **A folder that was never signed** is taken up by the controller that saved it last. Any other one refuses it, and `control push
  --force` (in Kiwi Server: **This controller's**) puts its own data there. What only another controller has stays on that one
  and comes with its next sync.
- **A removed controller** is out once the removal is saved. Take away its access to the folder too: with it, it can still
  delete files there.

## A power cut

The new key is made between the list of keys and the store, under the note that a change is under way (`secrets.changing`):
after a cut the next opening finishes both. While a controller saves into the folder, `control/folder-saving` has the
revisions before, and its next sync saves again. The other controllers wait while the folder has files and no manifest. After
an hour without a change they take the save for one that was cut off, and put their own there.

## Why not a signature by each controller

A signing key for each controller would say who saved. It needs a second key per controller in the list, a chain for a
controller that has not met the signer yet, and a new one of each at a rekey. A key in the store needs none of that, is not
weaker against quantum computers, and answers what a sync asks: was it one of us. Who did what is in the control node's
audit log.

## What it does not do

It does not stop anybody with access to the folder from deleting it or putting back an older save. A save put back is merged:
who was removed stays out, and what only one side has is kept and named.
