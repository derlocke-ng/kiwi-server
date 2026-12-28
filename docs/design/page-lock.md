# The control page locks itself

Status: designed 28 December 2026, not built. The owner's word: being unlocked is enough for everything an admin can do, so
the page has to lock soon, "like 5 minutes". Kiwi on the phone and Kiwi Server lock after 5 minutes already.

## What happens

- **After 5 minutes without a click or a key**, a lock screen covers the page. The page's own refreshes do not count, as today.
- **What was typed stays.** The page underneath is kept, only not shown. After unlocking it goes on where it was.
- **Unlocking** takes what the login took: the network password, or *Log in* with the account, in a tab of its own that closes
  itself. Another person's login does not open it: the page then starts anew as that person.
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

## Wrong tries

They count as wrong logins do (the same limit for each address and account). The lock screen says nothing else about the login.

## To build

1. The token's time of the last use against `lock_after`; `423` for pages, `/api/*` and the live stream; `POST /unlock-page`.
2. The lock screen and its script: cover, keep, all tabs (`BroadcastChannel`), the account's tab, *Lock now*.
3. The setting, words, documentation. Kiwi and Kiwi Server use tokens of their own and are not touched: a test says so.
4. Tests: a request after 5 minutes gets nothing with a stopped script; the typed text is there after unlocking; another person
   gets none of it; a job goes on; the page's own refreshes never keep it open.
