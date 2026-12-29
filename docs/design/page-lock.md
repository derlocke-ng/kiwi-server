# The control page locks itself

Status: built 29 December 2026 (`pagelock.py`, `emergencylogin.py`), tried in a lab with Kanidm 1.12.4 and Chromium
(`tests/drills/page-lock-kanidm.sh`), not on real hardware. The owner's word: being unlocked is enough for everything an admin can do, so
the page has to lock soon, "like 5 minutes". Kiwi on the phone and Kiwi Server lock after 5 minutes already.

## What happens

- **After 5 minutes without a click or a key**, a lock screen covers the page. The page's own refreshes do not count, as today.
- **What was typed stays.** The page underneath is kept, only not shown. After unlocking it goes on where it was.
- **Unlocking** takes what the login took: the network password, or *Log in* with the account, in a tab of its own that closes
  itself. Another person's login does not open it: the page then starts anew as that person.
- **Switch user** is for a computer that several admins share: it ends the login that is locked and shows the login page. The next
  one logs in with an account of their own and gets their own rights and their own name in the audit log. Nothing the one before
  typed is left.
- **It says who is logged in** and what unlocks: "Logged in as admin" with the field *Network password* (the one password of the
  network, whoever knows it is "admin"), or "Logged in as mira" with *Unlock with account* (her own password and second factor).
- **No line of explanation** on the lock screen. If a form with unsaved input is underneath, it says *Unsaved input is kept*.
- **12 hours after the login** it ends for good, as today. A locked page can be unlocked until then.
- **Every tab of the same browser** locks and unlocks together.
- **Jobs go on.** An update or a backup that runs is the control node's work, not the page's.
- **Lock now** is in the menu, beside *Log out*.

## Who decides

The server, not the page. The login's token has the time of the last use in it (`Control._token`). Five minutes after that, the
server answers every request of this login with `423 locked`, except the lock screen and the unlocking. A page with its script
stopped shows what it showed, and gets nothing new. The script's part is only to cover the page in time and to keep the text.

What the lock screen covers is taken out of the page while it is locked, and passwords that were shown are hidden again. Somebody
with a debugger at an unlocked computer could still reach the text: against that only the screen lock of the computer helps, and
the documentation says so.

## The setting

*Settings, Security, Lock after*: 5 minutes, 15 minutes, 30 minutes, 1 hour, Never. For everybody who logs in to this page.
"Never" leaves the end of the login after 30 minutes unused as it is today, so nothing gets weaker than now.

## An account is asked for its password every time

The browser can still be signed in at the accounts (Kanidm) when the page locks or somebody presses *Switch user* or *Log out*. Then
*Log in with account* would let whoever sits there in without a password. Tried with the Kanidm we ship (1.12.4) on 28 December 2026:

- `prompt=login` makes it ask the person who is signed in for the password again. `auth_time` in the ID token says when that was.
- It asks the *same* person. Somebody else cannot log in until the sign-in there has ended: `/ui/logout` does that, and it leads to
  Kanidm's own login page, never back to ours.
- Without `prompt=login` nothing is asked and `auth_time` stays the old one. `prompt=select_account` and `login_hint` are ignored.

So every login with an account at this page sends `prompt=login`, not only *Unlock with account*: another tab would otherwise open a
locked page without a password. The page takes the answer only with an `auth_time` after it asked, and an unlock only for the same
person. The accounts' own clock is what counts (`iat` less `auth_time`), so a clock that is off locks nobody out.

*Switch user* and *Log out* end the sign-in at the accounts too, where the accounts and the control page are names of the same
domain: the accounts' cookie is sent only then (`SameSite=Lax`). Elsewhere the login page says so and links to their logout.

## An emergency login belongs to a person

It was in the audit log as "admin", like every login with the network password, and nothing said that it was an emergency.
The owner, 28 December 2026: "bind it to a user in the end". So with *Emergency only* on:

1. After the password the page asks *Who are you?*. The admins this page knows from earlier logins are not listed for a stranger: the
   question comes after the right password only. A name that is no known admin is taken as well, marked *unknown name*, so
   nobody is locked out.
2. Everything done in that login stands in the audit log as "emergency (mira)", with the address and why it was let in (store
   closed, accounts down, no admin yet).
3. The other admins are told at once, and Overview shows the emergency login until it is confirmed.
4. Once the accounts are back, mira confirms it with her own account: *That was me*, or *That was not me*. Only then it is proven.
   The name alone is only her word, since several people know the password.

Another admin can take one away that was denied, or whose name no admin has (*Dismiss*); the network password's own login never can.
A new password set with the recovery key asks *Who are you?* too. A controller that opens the closed store with the network password
makes an emergency login of its person; one without a person is asked for the name after the store is open, so an app that does
not know the question locks nobody out.

Later, if he wants it: an emergency code of each admin's own. It opens the store by itself, as a controller's key does, so the login is
proven to be that person's without the accounts, and one person's code can be taken away.

## The login page

It looks like the lock screen: *Log in with account*, and under it *Network password*, folded. No list of people: whoever logs in
types their name at the accounts' page, so the page tells no stranger who exists. Any account can be an admin, whatever its name.
*Controllers, Network password, Emergency only* puts the login "admin" to sleep: it is refused, and the refusal is in the audit log,
unless the store is closed, the accounts are down, or no admin ever logged in with an account (`Control.login`). It cannot go away
altogether: it opens the network's secrets after a restart, and it is the way in when the accounts fail.

What the page shows (the owner, 28 December 2026: where every login has to belong to a person, a mere password has no place there):

| Network | The login page |
|---|---|
| No accounts | the network password only |
| Accounts | *Log in with account*, under it *Network password*, folded |
| Accounts, *Emergency only* | *Log in with account* alone. The network password appears only while it would be taken |

The page decides this as the login does, by the same function, so nothing is hidden that would be accepted.

## Wrong tries

They count as wrong logins do (the same limit for each address and account). The lock screen says nothing else about the login.

## What is told of an emergency login

Every notification channel and every controller get "Emergency login with the network password", without a name: it can land on a lock
screen. The name, the address and the reason are on the Overview and in the audit log.

## Built from this list

1. The token's time of the last use against `lock_after`; `423` for pages, `/api/*` and the live stream; `POST /unlock-page`.
2. The lock screen and its script: cover, keep, all tabs (`BroadcastChannel`), the account's tab, *Lock now*.
3. The setting, words, documentation. Kiwi and Kiwi Server use tokens of their own and are not touched: a test says so.
4. Tests: a request after 5 minutes gets nothing with a stopped script; the typed text is there after unlocking; another person
   gets none of it; a job goes on; the page's own refreshes never keep it open.
