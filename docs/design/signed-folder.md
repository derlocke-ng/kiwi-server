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
- The older keys stay in the store, and a save is signed with every key there. So who signed with every key that a controller
  has knows of every removal that this controller knows. One that was off for weeks has fewer keys: they all signed it, and it
  gets the others with what it takes.
- When two copies become one, the keys of both stay, and none replaces another: a key's ID is its hash. When each side had a key
  that the other one lacks, the merged copy gets one more, which nobody had who had only one of the two.

## What a controller checks, at every pull and push

| The folder's data | What happens |
|---|---|
| is that of this controller's last sync | nothing is new there |
| is signed with every key here | taken or merged |
| is signed with some of the keys here: saved by a controller that does not know yet who left, or by the one who left | a person says which side counts, as for any setting both sides changed. *This one's*: the folder gets this controller's data, and the other controller brings its changes with its next sync. *The other one's*: the two are merged, by the rules below. `pull --force` does the same |
| is one that this controller had itself (`control/folder-revisions`), and not signed with every key it has now: an older save that was put back | nothing in it is new: what is not here any more was left out since. This controller's data goes there again |
| has none of these signatures | refused, nothing is taken. **Sync** the controller that saved it last, or `control push --force` puts this one's there. What was there does not become one of the folder's revisions |

- **The revisions before** say whether the folder's data has what this controller had at its last sync. They are believed when every
  key here signed the manifest. Without that the data is merged, and what only one side has is kept and named. A controller
  keeps the list with its last sync, so its next save carries the history on.
- **The first time.** A computer that joins has nothing to check with. It takes what its key opens when every key in
  that same store signed it and its list has this key.
- **The recovery key.** The manifest has a second signature, with the key that signs network backups. The recovery key gives
  that key, so a new computer with nothing but the recovery key checks the folder as it checks a network backup. A computer
  that has neither asked to join nor the recovery key needs `--force`.
- **A lost key.** A controller whose `folder-keys.json` is gone or damaged makes a new one with its next save. The signature
  with the network-backup key still fits, so the other controller is asked once which side counts, and both have one key again.
- **A folder that was never signed** is taken up by the controller that saved it last. Any other one refuses it, and `control push
  --force` (in Kiwi Server: **This controller's**) puts its own data there. What only another controller has stays on that one
  and comes with its next sync.
- **A removed controller** is out once the removal is saved. Take away its access to the folder too: with it, it can still
  delete files there, and a controller that knows of the removal asks about what it saves there.

## The rules

The folder does not know the controllers, as a control node does. So these hold for every list of keys that comes through it.
The first four are asked of the finished list, right before it is taken, in one place (`merge.list_rules`):

1. A controller never takes a list without its own key. Not with an answer, and not with `--force`.
2. Only a side that knew of every removal can change who is in. Each removal makes a signing key, so a side that lacks one of the
   other's keys did not know of one. Its list does not count. It keeps only whom it accepted since its last sync.
3. When each side has a removal that the other one does not know, a person says yes to whom the other side takes out, by
   name. Nobody comes in that way. The same goes for a controller whose own signing keys are gone: it cannot tell who is late.
4. Another recovery key or network password needs a person's yes, once on each controller. `--keep here` keeps this one's. With a
   removal on each side one that was replaced here does not come back. The sync says afterwards which one opens the store.
5. Only a computer itself asks to join, with its own key. A person accepts the key whose fingerprint that computer shows.
6. What came through the folder to a controller that did not know of a removal, and what the side that knew of it does not have, is
   not taken for that controller's own. That goes for the network file and the secrets. It is named, setting by setting, and a
   person says whether it stays: `--keep there` leaves it out. What was changed on that controller itself is not in question.
   So each controller notes what comes through the folder, before it takes it (`control/folder-came.age`, encrypted for the
   store's keys): in a new copy that is everything. When the note does not open, everything here may have come through the folder.

Whoever is new or out through a sync is named. When the other side counts although it did not know who was removed, its changes
come in, and every secret that was changed here stays, so also what was rotated because of the removal. When each side has a
removal that the other one does not know, nothing says whose secrets are the newer ones: the question names the files that
differ, and the answer counts for them too.

**The way back.** A controller that is out and should not be asks again: **Ask to join** in Kiwi Server, or `kiwi-server control
join NETWORK --dir FOLDER` in the copy it has. After **Accept** on another controller, its next sync brings what it changed
meanwhile. By hand: `kiwi-server secrets add NETWORK NAME KEY` on a controller that is in, then `control push`. A copy that is
beyond repair is replaced by a new one: `control pull --dir FOLDER --identity FILE` into an empty folder, with the recovery key.

`tests/test_folder_rules.py` plays random orders of saves, answers and absences and checks these rules after every step. An order is
the same one on every computer: `KIWI_FOLDER_ORDERS=38` plays order 38 again, `45-200` plays others.

## A power cut

The new key is made between the list of keys and the store, under the note that a change is under way (`secrets.changing`):
after a cut the next opening finishes both. While a controller saves into the folder, `control/folder-saving` has the
revisions before, and its next sync saves again. The other controllers wait while the folder has files and no manifest. After
an hour without a change they take the save for one that was cut off, and put their own there. Files that do not fit the
manifest are refused: the folder is still syncing. Where it stays like that, after two saves at the same moment say, `control push
--force` takes the folder for an empty one (in Kiwi Server: **Sync now**, then **This controller's**).

## Why not a signature by each controller

A signing key for each controller would say who saved. It needs a second key per controller in the list, a chain for a
controller that has not met the signer yet, and a new one of each at a rekey. A key in the store needs none of that, is not
weaker against quantum computers, and answers what a sync asks: was it one of us. Who did what is in the control node's
audit log.

## What it does not do

It does not stop anybody with access to the folder from deleting it or putting back an older save. A save put back is merged:
who was removed stays out, and what only one side has is kept and named.

It does not protect from a wrong yes. When the one who was removed saves with a recovery key or network password of its own, and a person
says yes to it, that one opens the store again and has every signing key. From then on its saves count as any controller's, and one of
them can put an older value of a secret back without a question. Removing it, with a new recovery key and network password, ends that.
