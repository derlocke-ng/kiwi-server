# Standing decisions

These are decided. A change that goes against one of them is proposed first, with the reason,
not built. Each line names the page that explains it.

| Decision | Since | Explained in |
|---|---|---|
| A rented master holds no key to the home: no Tang server (the server NBDE asks to unlock a disk) on it unless the answers of the network's first-run setup ask for one (`master_ring: true`). A Tang server at home unlocks the machines' disks; the master only forwards the Tang port to it (Tang port forward). | 2.333.0 | [security.md](../security.md) |
| A Debian machine at home is always written with an encrypted disk. | 2.333.0 | [security.md](../security.md) |
| No app with data moves to another machine by itself. Switchover, moving and who may do it stay; a runbook acts only on rules set beforehand. | 22 November 2026 | [authority.md](authority.md) |
| The control node's data is the truth. The fleet file becomes import, export and a starter for people who prefer files. | 2 December 2026 | [authority.md](authority.md) |
| A site is where a machine reports from: the router it sees, worked out from its reports, not written by hand. Machines and desktops change site when they move. | 2.334.0 | [control.md](../control.md) |
| Going out through another network (an exit) rides the link to that linked network (`exit`, `internet`). A master is never a VPN peer of another master's VPN server. | 2.91.0 | [federation.md](federation.md), [control-plane.md](control-plane.md) |
| The kill switch has three modes: full tunnel (`full`), split tunnel (`network`) and off (`off`). In both tunnel modes every name is asked at the network's DNS server. On a person's own desktop the kill switch is theirs; on a managed desktop the network sets it and its people cannot change it. | 2.334.0 | [machines.md](../machines.md) |
| Only a managed desktop is restricted. Nothing a person can do on their own desktop is taken away by the network. | 2.334.0 | [clients.md](clients.md) |
| In a list of a machine's apps, an app is named by its module name, what runs. Titles are for Settings, where there is room. | 2.334.0 | [ui.md](ui.md) |
| The control page and Kiwi Server offer the same things. A gap in either is a bug. (Until Kiwi Server and Kiwi show the page: see the line of 7 December below.) | 15 November 2026 | [ui.md](ui.md) |
| Machines keep themselves current: each asks the control node what it should run, fetches it and applies it. A change that restarts an app waits for the machine's maintenance window; everything else happens at once. | 7 December 2026 | [engine.md](engine.md) |
| No secret goes to a machine whose disk is not encrypted and bound to a Tang server. A machine adopted without one gets them only after a person has accepted it as not encrypted. | 7 December 2026 | [engine.md](engine.md) |
| The VPN stays hub-and-spoke: every VPN peer connects to the WireGuard server on the master. It gets a pre-shared key on every tunnel, and AmneziaWG as an option where WireGuard is blocked. | 7 December 2026 | [engine.md](engine.md) |
| The control page is the one interface. Kiwi Server (the desktop app) and Kiwi (the Android app) show it and add what is local: the VPN, the kill switch, notifications. | 7 December 2026 | [engine.md](engine.md) |
| Every key type and algorithm can be changed and rotated from the control node; none is wired in. | 7 December 2026 | [engine.md](engine.md) |
| Encryption and key exchange use hybrid keys, a classical and a post-quantum algorithm combined, wherever a hybrid form exists: when one fails, the other still holds. Since 8 December an option, not the default: classic keys stay the default (`--combined-keys` chooses hybrid keys). | 7 December 2026 | [engine.md](engine.md) |
