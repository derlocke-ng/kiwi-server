# Standing decisions

These are decided. A change that goes against one of them is proposed first, with the reason,
not built. Each line names the page that explains it.

| Decision | Since | Explained in |
|---|---|---|
| A rented master holds no key to the home: no ring of disk keys on it unless the network's answers ask for one (`master_ring: true`). A ring at home opens the machines; the master only relays to it. | 2.333.0 | [security.md](../security.md) |
| A Debian machine at home is always written with an encrypted disk. | 2.333.0 | [security.md](../security.md) |
| No part with data moves to another machine by itself. Switching, moving and who may do it stay; a runbook acts only on rules set beforehand. | 22 November 2026 | [authority.md](authority.md) |
| The control node's data is the truth. The fleet file becomes import, export and a starter for people who prefer files. | 2 December 2026 | [authority.md](authority.md) |
| A site is where a machine reports from: the router it sees, worked out from its reports, not written by hand. Machines and desktops change site when they move. | 2.334.0 | [control.md](../control.md) |
| Going out through another network rides the federation link (`exit`, `internet`). A master is never a client of another master's VPN server. | 2.91.0 | [federation.md](federation.md), [control-plane.md](control-plane.md) |
| The kill switch has three modes: `full`, `network`, `off`. In both VPN modes every name is asked at the network's DNS. On a person's own computer the kill switch is theirs; on a managed computer the network sets it and its people cannot change it. | 2.334.0 | [machines.md](../machines.md) |
| Only a managed computer is restricted. Nothing a person can do on their own computer is taken away by the network. | 2.334.0 | [clients.md](clients.md) |
| In a list of a machine's parts, a part is named by its module name, what runs. Titles are for Settings, where there is room. | 2.334.0 | [ui.md](ui.md) |
| The control page and the app offer the same things. A gap in either is a bug. | 15 November 2026 | [ui.md](ui.md) |
