# One look for Kiwi Server, the control page and Kiwi

Status: decided by the owner on 12 Dec 2026. Each place is brought to it worst first, with pictures before it changes.

The owner: "we need a proper design for the gtk gui, the control node's webui and the app"; the
page is bad "in some places like accounts"; on the phone "we open something and it just pops
over … if we go somewhere else by menu and go back, the popup is still there". He prefers the
GTK app, so the base is GNOME's guidelines (libadwaita), which `kiwiserver.ui` follows already.

`kiwiserver.ui` stays the one model of every place. This page says its patterns once; Kiwi
Server, the page and Kiwi draw them the same way. A place that breaks one is a bug.

## Moving around

- **A header bar** on every screen: its title, **back** whenever it is not an area's start, one
  **⋮** for what is rare, and Check now. A tab or area always opens at its start.
- **A page** for anything with a field or more than one step: Add, Settings, Move, Rotate keys.
- **A dialog** only for a question with two answers ("Remove papaya?" Cancel / Remove). Never a
  form in a dialog or a popover. A dialog closes when you leave its screen.
- **Back** goes where you came from, never to a dialog.

## Adding something

One **+** per area. It opens a page that asks what it is first, then its steps, each with Back.
The last step says what happens now and shows it happening (the job with its lines), then where
the new thing is.

## Settings and saving

- Fields in groups with plain labels; the explanation behind an **ⓘ**; an example as the
  placeholder. Never syntax to type: a list is rows with **+** and **×**, a choice is a switch or a
  list of words.
- One **Save** at the bottom, saying how many changes; **Save & apply** only when the change needs
  an apply. Leaving with changes asks.

## Lists

- A row: what it is, one line under it, its state at the end, › when it opens.
- Actions on a row go into its **⋮**; Remove and Delete last, apart.
- An action people look for (Update network, Add machine) is never only in a ⋮, at any width; only rare ones are.
- On a phone a table becomes rows.
- A long list is the same everywhere (the owner, 29 December 2026): from nine rows on it has a search (Services: from nine
  machines on) and what needs somebody stands on top; it shows 50 rows, then **Show 50 more**. A shorter list has neither.
  Overview's lists have no search. Recovery plan and Activity are longer in every network, so theirs comes from 51 rows on;
  Activity stays in the order of time. Linked networks has no such list: a few networks, each a group of settings. Machines keeps its sites and its filter; a site with a problem comes first once the list
  is cut. One rule for the page and Kiwi Server: `ui.long_lists`.
- The network map draws each machine up to 30 of them, then a box per site with its count, which opens to its machines.
  The sites with something wrong come first, opened or not, and keep their order until Overview is opened again.

## States and words

- One set of words for states everywhere (OK, Warning, Critical, Unreachable, Waiting for unlock,
  Being installed …). **Green only when nothing waits for a person.**
- An empty list: a line saying what belongs there and the button that adds it.
- A closed secret store: one screen saying so, with **Open**.

## Buttons

- One blue (suggested) button per screen: the thing to do next.
- Red only in the question before something is removed or erased.
- A button's label is what it does: Save, Apply, Remove, not OK or Submit.

## Words

The owner, 12 Dec 2026: long texts are a problem everywhere. A label is the word itself ("Bare", "Debian",
"Install media"), not a sentence about it. Longest, in characters (`kiwiserver.ui.TEXT_LIMITS`, checked by
`tests/test_short_texts.py` on every place; Kiwi's own strings keep to the same numbers):

| Text | At most |
|---|---|
| a button, a tab, a menu entry | 30 |
| a row's title, a group's heading | 40 |
| the line under a row or a menu entry | 60 |
| a group's description, a note | 80 |
| behind an ⓘ | 240 |

Whatever does not fit goes behind the ⓘ or into the docs. One word per thing, the proper term (LUKS, NBDE, Tang,
WireGuard), never a friendlier synonym.

## Errors

Said where it happened, in plain words, with what to do next. Never an exception's text.

## Order

The places that break these most first, each with pictures before it changes: Accounts, then
Add machine and Add smartphone or PC, then Settings, then Access rules.
