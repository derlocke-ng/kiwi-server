# The control page locks itself

Status: built 29 December 2026 (`pagelock.py`, `emergencylogin.py`), tried in a lab with Kanidm 1.12.4 and Chromium
(`tests/drills/page-lock-kanidm.sh`), not on real hardware. The owner's word: being unlocked is enough for everything an admin can do, so
the page has to lock soon, "like 5 minutes". Kiwi on the phone and Kiwi Server lock after 5 minutes already.

## What happens

- **After 5 minutes without a click or a key**, a lock screen covers the page. Following a link counts even without JavaScript.
- **What was typed stays.** The page underneath is kept, only not shown. After unlocking it goes on where it was.
- **Unlocking** takes what the login took: the network password, or *Log in* with the account, in a tab of its own that closes
  itself. A different person or an ended login starts a new login at Overview.
- **Switch user** is for a computer that several admins share (with one network password there is nobody else: *Log out*): it ends the login that is locked and shows the login page. The next
  one logs in with an account of their own and gets their own rights and their own name in the audit log. Nothing the one before
  typed is left.
- **It says who is logged in** and what unlocks: "Logged in as admin" with the field *Network password* (the one password of the
  network, whoever knows it is "admin"), or "Logged in as mira" with *Unlock with account* (her own password and second factor).
  An emergency login where admins have accounts has nothing of its own to unlock with: *Unlock with account* starts a new login.
- **No line of explanation** on the lock screen. If a form with unsaved input is underneath, it says *Unsaved input is kept*.
- **12 hours after the login** it ends for good, as today. A locked page can be unlocked until then.
- **Every tab of the same browser** locks and unlocks together.
- **Jobs go on.** An update or a backup that runs is the control node's work, not the page's.
- **Lock now** is in the menu under one's name at the foot of the sidebar, beside *Log out* (since 29 December 2026, as in Kiwi Server).

## Who decides

The server keeps the last use of each login. A click or key (`POST /page-used`), a form or a navigation counts.
Polls and automatic reloads do not. A locked login gets `423` for protected requests and for `POST /page-used`.
After unlocking, the tabs share a fresh cookie. An older copy no longer works.

The script keeps the text and covers the page on time. A longer timeout from `GET /page-lock` alone cannot uncover it.
Use in another tab of this browser counts. With the script stopped, the old page stays visible.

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

There are three kinds:

| Where | What it is |
|---|---|
| Admins have accounts (*Use accounts…*) | no network password exists. *Can't log in?*, **Recovery key** logs in once |
| Admins have accounts, and Accounts has not answered for 7 days | an admin's own device that opens the secret store with its key is an admin's until Accounts answers ([controllers.md](controllers.md), Roles) |
| One network password, *Emergency only* on | the network password, while the store is closed, the accounts are down or no admin can log in |

After the right recovery key or network password the page asks *Who are you?*. It offers the admins it knows.
A person can type another name. An empty name and `no name` both leave the question open. A device's login has its person's name.

Opening the closed store or setting a new password with the recovery key makes an entry at once, even without a name.
The page fills in the name on the same entry. A controller uses its person's name or gives one later.
Other emergency logins make the entry when the person gives their name.

Overview keeps the entry until confirmation or dismissal. Giving a name sends no second notification. The audit log names the login as *emergency (mira)*.
If the list cannot be written, the control node keeps it in memory and retries the write, audit and notification.

Only the named admin can confirm with their own account or controller. Anyone named can deny it.
*Not me* ends that login at once, whoever it was.
Another admin can dismiss a denied login or one whose name matches no admin account. The network password alone cannot confirm, deny or dismiss.

Later, if he wants it: an emergency code of each admin's own. It opens the store by itself, as a controller's key does, so the login is
proven to be that person's without the accounts, and one person's code can be taken away.

## The login page

It looks like the lock screen. *Use accounts…* under *Controllers* decides whether a network password exists at all
([controllers.md](controllers.md)): with it on, *Log in with account* stands alone. Before, *Network password* is folded under it. No list of people: whoever logs in
types their name at the accounts' page, so the page tells no stranger who exists. Any account can be an admin, whatever its name.
On a network that keeps its password, *Controllers, Network password, Emergency only* puts the login "admin" to sleep: it is refused, and the refusal is in the audit log,
unless the store is closed, the accounts are down, or no admin who has logged in here can still log in (`Control.login`). It cannot go away
altogether: it opens the network's secrets after a restart, and it is the way in when the accounts fail.

What the page shows (the owner, 28 December 2026: where every login has to belong to a person, a mere password has no place there):

| Network | The login page |
|---|---|
| No accounts | the network password only |
| Accounts | *Log in with account*, under it *Network password*, folded. While the secret store is closed: *Network password* alone, open |
| Accounts, *Emergency only* | *Log in with account* alone. The network password appears only while it would be taken |
| Admins have accounts | *Log in with account* alone. While the secret store is closed no login: *Open it with* an admin's own phone or computer, or the recovery key |

One link, *Can't log in?*, leads to every way back in, for each of these networks: another admin's reset link, one's own phone or
computer, the recovery key, and with a network password also Kiwi Server's *New…* and *Credential reset* (`/login/help`).

The page decides this as the login does, by the same function, so nothing is hidden that would be accepted.

## Wrong tries

They count as wrong logins do (the same limit for each address and account). The lock screen says nothing else about the login.

## What is told of an emergency login

Every notification channel and every controller get "Emergency login with the network password" (or "with the recovery key", "with an admin's device"), without a person's name: it can land on a lock
screen. The name, the address and the reason are on the Overview and in the audit log.

## Built from this list

1. The token's time of the last use against `lock_after`; `423` for pages, `/api/*` and the live stream; `POST /unlock-page`.
2. The lock screen and its script: cover, keep, all tabs (`BroadcastChannel`), the account's tab, *Lock now*.
3. The setting, words, documentation. Kiwi and Kiwi Server use tokens of their own and are not touched: a test says so.
4. Tests: a request after 5 minutes gets nothing with a stopped script; the typed text is there after unlocking; another person
   gets none of it; a job goes on; the page's own refreshes never keep it open.
