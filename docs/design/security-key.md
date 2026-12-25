# A security key opens the secret store (design, 22 December 2026)

Status: a proposal. Nothing of it is in Kiwi Network yet.

A FIDO2 security key, for example a YubiKey, as one more way to open the secret store, and the control page with it.
The network password and the recovery key stay as they are.

It protects against a password that somebody saw, guessed or found. It does not protect a control node that is
broken into while its store is open.

## How it works

The secret store is an age file, encrypted for a list of public keys: the control node's (made from the network
password), the recovery key's and one per controller. A security key adds one more to the list.

1. The security key makes a credential for the control page's name, `control.<domain>`.
2. For this credential, a random salt and its PIN, it answers with 32 bytes, the same ones each time (CTAP2's
   `hmac-secret`; a browser calls it the PRF extension). The secret behind them never leaves the security key.
3. The 32 bytes make an age key, hybrid when the store's keys are hybrid. Its public half goes on the list.

The list also has the credential's id and the salt. Neither is secret: without the security key and its PIN they give
nothing.

| Where | How the security key is asked |
|---|---|
| The control page | by the browser (WebAuthn with PRF). The page sends the 32 bytes to the control node, over HTTPS, as it does with the password |
| Kiwi Server and the command line | by libfido2's tools on the computer it is plugged into. They answer with the same 32 bytes |

Because a browser binds the credential to the page's name, a page with another name gets no answer. The control page
opened by its IP address cannot ask a security key either.

## Adding and removing

| Step | A power cut after it |
|---|---|
| 1. The security key makes the credential and answers once | nothing has changed; the credential on the security key opens nothing |
| 2. The public half goes on the list, and the store is encrypted for the new list | the store opens with every key it opened with before. When the control node opens it next, it encrypts what is left |
| 3. The network's files beside the store are encrypted for the new list | the same |
| 4. The control node decrypts the store with the new key, to prove it | the security key is on the list, or step 2 is done again |

When step 4 fails, the key is taken off the list again. *Remove* is the same as for a controller: the store is
encrypted without it, and [Rotate keys](../control-reference.md) changes what the lost security key could open.

Moving the store to hybrid keys needs an answer from each security key, so a security key is added again after it.

## What to decide

1. **Beside the password or instead of it?** Beside it: a lost security key locks nobody out, but the password still
   opens the store. Instead of it: the password alone opens nothing, and with the security key lost only the
   recovery key does. Proposed: beside it first, and *instead* as a switch that asks for two security keys.
2. **Is the PIN always asked?** Proposed: yes. Without it, whoever finds the security key opens the store.
3. **May it open the control node's store after a restart?** It cannot without a person there. The Tang server or the
   encrypted disk does that today, and stays.

## What it takes

- The store's list of keys, the login page, *Add security key* under Controllers, `kiwi-server secrets add-key` and
  `secrets open --security-key`, and the same in Kiwi Server. M.
- `libfido2` on the computers that ask a security key without a browser. The control node does not need it.
- Tests with a stand-in for the security key, and one round with a real one in Firefox and Chromium, on Linux and on
  Android. Whether each of them has PRF for a security key plugged in is checked there first.
- Kiwi on a phone opens the store through the control page's API and would need the phone's own FIDO2 interface. Later.
