# Ways in (design, 23 December 2026)

What a person has to keep, what each key and password opens, and when it was last tried. Two things are for a
person to keep: the **network password** (their own choice) and the **recovery key** (on paper or in a password
manager that does not run on the network's own machines). Everything else can be looked up with either of them.

## One place that lists them

The group *Ways in* on the Recovery plan, the same on the control page, in Kiwi Server and in Kiwi: the recovery key,
the network password, the controllers, the LUKS passwords, and the logins of machines and apps, each with what it opens.
Behind its ⓘ stands where it is kept or looked up. No secret stands there: the place that shows one keeps its own question
and role.

## Trying the recovery key

**Try…** takes the recovery key and says whether it is this network's. It changes nothing: the public half of what
was typed is compared with the recovery key in the secret store's list of keys, so the store stays as it is, open
or closed. In Kiwi Server that happens on the controller itself; on the control page and in Kiwi it is the control
node, with the same five tries in ten minutes as for a forgotten password. The key is in no log and no answer.

What is kept is the day and the public half it was for (the network's state file, nothing secret): a new recovery
key has not been tried yet. The Recovery plan has a question mark while the key was never tried or the last time is
over a year ago, and names the day after that. It is no gap: only a person knows whether the paper is there.

The last 8 characters that are asked for when a new key is shown (#1128) are no try: they prove that it was seen.

## Trying a LUKS password (second step)

A machine can say whether a password opens its disk without a restart (`cryptsetup open --test-passphrase`). The
control node asks each machine whose LUKS password the network keeps once a month and after each change, and *Ways
in* names the day. One that does not open is a gap in the Recovery plan: at the next start without a Tang server
nobody could unlock that machine.

## Not in it

- No list that can be printed with the secrets on it: the parts for the family (emergency recovery) are the paper.
- No reminder by notification. The Recovery plan says it.
