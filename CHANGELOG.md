# Changelog

## 2.461.0 — Boot SSH for PCs, the SSH host key at a takeover, and the network menu

- **Boot SSH for PCs and laptops, a switch in the computer's settings, off by default.** When no Tang server opens the disk, **Unlock disk** sends the LUKS password over SSH to the PC that waits at its prompt. At home only, by cable; Debian, Ubuntu and Fedora with packages, not OS images yet. Tang stays the first way, and the prompt on the screen always works. A boot image that cannot be built or has no room changes nothing at the next start.
- **Taking over a server shows its SSH host key first.** Nobody has confirmed that key yet: compare the fingerprint with the one on the machine, and only then the password is sent. A key that changed in between is refused. The command line asks the same, or takes `--fingerprint`.
- A waiting controller without a fingerprint can no longer be allowed.
- **A managed computer that leaves the network asks about its network logins:** keep them, or take logins and admin rights away. They go only where a local administrator with a password is there. **Remove** on the page and in Kiwi Server warns before.
- **Kiwi Server names the open network at the top left and opens the others from there.** The networks of this computer, **Open fleet file…**, **Start a new network…**, **Join as controller…** and **Restore network…** stand in that menu.
- **Reboot… in Kiwi Server is the control node's job where it answers,** so the disk is unlocked afterwards here too.
- Unlock disk waits three minutes for a PC's report, and a PC that waited long at its prompt reports after half a minute instead of one and a half.
- An OS image that starts the network itself at boot loses the two kernel arguments that the install media had set for it.
- Install images that an older release made are recognized by every note it wrote beside them. One kind stayed for good; it goes seven days after Kiwi first sees it.
- Handing over the things of somebody who left goes by the account's ID. Before, a new person with the same name could lose files to the heir when a step was tried again.
- Files (Nextcloud) sees each device's own address again. Since an update of its web server image every device counted as 127.0.0.1, so one device with a wrong password slowed the sync of everybody.
- Taking over a server ends by itself when the connection is silent for two minutes, and Stop removes its login password from memory. A second takeover of the same server waits for the first.

## 2.460.0 — Reboot unlocks the disk too, told reset links, and install images that go

- **Reboot… unlocks the disk as well:** on the control page and in Kiwi the control node sends the LUKS password once the machine waits for it after the restart, and the question says so. Before, somebody had to press **Unlock disk** at the right moment.
- **Reset link** has the switch **Tell the person**. It is on: the person sees on their own devices who made the link and when. Switched off for one link, only Activity says it.
- **Install images are deleted seven days after they were made**, on the control node and on a computer with Kiwi Server. A line beside each says when. **Network settings** has the number of days, 0 keeps them. Kiwi deletes only files it made itself.
- An apply no longer ends with "the machine restarted before it was through" when systemd read its units again in that second, and one whose script does not arrive whole ends as failed.
- A machine whose own name lies in another domain has the names of its apps in its certificate, as far as the network's CA may sign them.
- The audit log stays one chain when a command and the control node write at the same time, and a power cut leaves the last entry whole.
- Two commands at the same time no longer lose each other's SSH host keys.
- **On a master with Docker the VPN server comes back by itself again** when it ends after a device was added, changed or removed. Since 2.440.0 Docker took the signal for its new peers for a stop by hand. Masters with Podman are not affected: systemd starts it there.
- Debian's install media work with a system disk named by `/dev/disk/by-id/…`. The installer stopped with "No root file system is defined".
- The warning of a missing data disk names its place as the settings do, and offers **Unlock disk** only for an encrypted one.
- **After a switch of its VPN key a machine keeps the new one.** Its agent could put the old one back when the control node had prepared its role just before the switch.
- **A Fedora PC whose disk a Tang server opens at start has its names again.** Since 2.458.0 such a PC (Fedora with packages) started without DNS servers until its card was connected again. Kiwi Agent 78 builds its boot image anew by itself; names work from the next restart. OS images such as Bluefin and Debian are not affected.
- kiwi-modules 0.259.1: the link between two masters comes back at once after a key switch, and the accounts app confirms **Enable** only once Kanidm has answered.

## 2.459.0 — Empty data disks, safer Offboard and setup codes

- **A data disk that is missing** is named in the warning, with its model and size and the apps that wait for it. Those apps are no second problem, `prune` leaves a store on a missing disk alone, and an apply no longer formats an empty disk that turns up under a data disk's name.
- **Tang servers:** a disk is bound to other Tang servers only once they answer. Before, a server that was off could leave a disk with a binding nobody could open. A PC's old Tang server keeps answering until the PC reports its new binding.
- After a new Tang key the key before is gone within about two minutes of the new binding. Before, it could stay up to 12 minutes, and a Tang server that was off kept it on all the others.
- A Tang server whose settings are wrong says what is wrong on its page.
- **Offboard…** names the app and the machine where a sign-out is still due, tries it again and goes on with the other steps meanwhile. An account that was enabled again stops it.
- Handed-over documents in Paperless use the recipient's own tags and types, and stay shared with the same people. A recipient who cannot log in to the app is refused.
- Offboard: Vaultwarden has no switch Kiwi can use without its admin token, so its sign-out is a step to do by hand, with **Done**.
- **A new machine's setup code** has 12 characters now, in three groups, and can be typed without the hyphens. Starter sticks made before keep their shorter code.
- **The network backup** counts as stored only where the machine named the copy. A machine that does not answer no longer keeps the offsite copy of others back.
- **Enable opens an account's apps with one click.** A look at the accounts that was under way could take the click away. Accounts names an app that has not answered yet, and Kiwi tries it again by itself.
- **An app that is installed again after it moved to another machine gets a sign-in of its own.** Before, both used the same one, and removing one could end the other's.
- **An empty second disk** of a new machine is used for the apps' files at its first Apply: **Use empty disk** in Add, on for new machines. Kiwi leaves a disk with anything on it alone. Databases stay on the system disk.
- Ubuntu Server 26.04: an empty disk can be used as a data disk. Before, Kiwi said that it could not read it.
- On a managed or joined computer the file with the network's addresses for Kiwi Kill Switch is readable for root only.
- **Kiwi Server's menu has the status page**, as the control page's has. It opens in your browser.
- **Write card…** works again: since 2.444.0 it stopped with an error before it looked at the card.
- A power cut during an apply no longer leaves a machine without trusted certificates, so that nothing could be downloaded (kiwi-stack 0.16.3). A machine that has this already is repaired by its next Apply.
- **Offboard…** goes on when the account was deleted meanwhile, and never touches another person's account that got the same name.
- An open page follows an offboarding's steps. Before, it stayed at "waiting" until it was opened again. Accounts no longer says "No accounts yet" when the accounts did not answer.

## 2.458.0 — Laptops away from home, and eight smaller things

- **Laptops away from home** can unlock by a Tang server at home: **Publicly available** at the Tang server, then **Away from home** for each laptop: On demand, Automatic, or Automatic for some hours. A master forwards the port and holds no key. Off by default, and not on OS images (Bluefin, Silverblue) yet.
- **Fedora PCs** whose disk is bound to a Tang server unlock by themselves at home. Before, their boot system had no network. It starts with the first reboot after the new Kiwi Agent.
- **PCs and laptops** that wait for their disk unlock say so like machines, with **Unlock disk**. `rotate tang` gives one of them a new Tang key.
- Linked networks with the same domain: an app named by service (`cloud.home`) has a certificate under your outside name too.
- *Use accounts* asks the accounts again before it says "Check the admins in Accounts", so an admin made on the command line counts at once.
- An app on a nearly full disk no longer starts on a damaged old image after a power cut during its update (kiwi-stack 0.16.2).
- **Boards: the network trusts only the board's own SSH host key**, no longer the one that its image brought for the first login. The first Apply after the setup does it.
- A login with a new second factor says "The second factor is new." The waiting day can begin a day later than the factor.
- **The network backup** goes to up to eight machines at the same time. Before, it took one after the other, and a new device or a changed setting waited until it was through.

## 2.457.0 — Devices join with a passkey without Require 2FA, an app can open a backup

- **A new phone or computer joins by the login alone when that login has a passkey, or a password with a second factor**, also while *Require 2FA* is off. The control node must have known the same ways to log in for a day. A reset link starts that day again. In every other case another device of yours or an admin says yes, as before.
- Every reset link is written down. When it cannot be, none is made.
- An app can show what a backup holds, for *Open…* on Backups. Kiwi gets its screen for it with one of its next releases.
- Stack: kiwi-modules 0.256.0.

## 2.456.0 — Linked networks with the same domain, safer Tang bindings, restore with the accounts app off

- **Linked networks may have the same domain.** Every network has an outside name of its own, so with both on `home` the other one's machine is `papaya.berg-k7mq.home`. Your own CA signs it: nobody has to import anything. With different domains the names stay as they are, and each device imports the other network's CA once.
- **People of two such networks share folders in Nextcloud** with each other, in both directions.
- Setup asks for the network name first. Blue Hill gives you `blue-hill.internal` unless you enter a domain.
- **After a restore, the new phone or computer gets its admin's role at once**, also while the accounts app is still off: log in with the recovery key and set the controller's person. While it waits for the accounts, Kiwi and the page say so.
- The login page says "The accounts do not answer." when they are off.
- **A power cut during an update leaves no damaged app.** The next start goes back to the image from before, without the Internet. Before, a master could stay without its VPN server until somebody repaired it.
- **Gateways restart in about a minute** instead of four.
- The authenticator and OpenCloud start on machines where another user has the ID 1000, as on many cloud images.
- **Disks keep their Tang binding** when Tang servers cannot be read, are away, or the power goes while a disk is bound anew. A machine or PC removes an old binding only after the new one has opened the disk. Before, a PC could lose its binding and ask for the LUKS password at its next start.
- **A Tang server that lost its keys** is noticed for machines *On demand* and with *Planned restarts* too, and their disks are bound to its new keys.
- ***Unlock disk* works while a Tang server is switched off.** Its machine removed it about a minute after the switch, so a disk that only this server opens needed its LUKS password at the screen. It still answers no machine by itself.
- After an Apply, a machine no longer makes the same Tang binding a second time, and no longer says that its next restart needs the LUKS password.
- A Tang server that is named twice in a machine's settings counts once.
- A failed login at an SFTP backup target shows the server's own reason.
- Stack: kiwi-modules 0.255.1, kiwi-stack 0.16.1.

## 2.455.0 — Updates unlock the machines they restart, and Podman masters restart fast again

- **Update network unlocks a machine it restarted.** With a machine that has no Tang server, the update could wait 15 minutes at the LUKS prompt and then stop: the control node's regular look at all machines waited for the update, and the unlock waited for that look.
- **A Podman master restarts in about 40 seconds again.** Since 2.453.0 every restart took three minutes longer.
- **Linked networks with the same VPN subnet:** the names of the other network resolve (VPN server 1.22.4).
- Home shows only the shortcuts a role may open.
- The GitHub actions that build and test Kiwi are up to date.
- Stack: kiwi-modules 0.254.0.

## 2.454.0 — Network name, new accounts while adding a device, and safer Tang bindings

- **Network name:** give your network a name of its own in *Network settings*. The control page and Kiwi Server show it at the top left, above the control node's full name.
- Two VPN masters now take turns restarting and updating even when neither runs Pi-hole.
- Admins can create an account while adding a device or controller and set or change its **Display name**.
- **Two Tang servers required:** a disk keeps its old Tang binding until all the Tang servers that the new one requires have opened it. Before, an open emergency key was enough while one of them was away: the old binding went, and the machine could wait at its next start. This counts for servers, their data disks and PCs.
- Stack: kiwi-modules 0.253.0.

## 2.453.0 — Boot SSH only where it is needed, and repairs for Kiwi Server, sync, accounts and the VPN

- **Two networks with a machine of the same name:** Kiwi Server sends nothing to a machine that does not prove that it belongs to this network, where the computer's SSH config leads its name to an address the network does not know. New VPN data never replaces a server key that the network never had.
- **Kiwi Server:** *Open* right after a network was read again no longer says that the secret store is not protected. The recovery key is asked for only when this computer has no key for the store, or a wrong one.
- **Kiwi Server** shows a network at once, also when its machines, its VPN and its name server are all away: about 3 seconds instead of 40 (measured with a made-up network). The control node and the page names are asked after that.
- **Kiwi Server** says when a new release was installed under its open window, with *Restart*.
- **Sync:** where this controller's network data and the control node's do not fit together, nothing is saved on either side, and the message says why. Before, a computer that was away for weeks could bring back settings with which no command ran any more.
- **Accounts that are not set up yet:** saying whose a controller or a new phone is keeps the name and changes no rights. Before, a phone made that way had no role, and a person said on the control page could take the role from every other controller.
- **Enable single sign-on** goes back to Accounts and says what is next. After it, and after a hand-over, App access is up to date at once. *Offboard* lists each app once, and *Accounts* says how many keys were not rotated
  because nobody could say what the person had seen.
- **Delete network** shows which disks each machine will erase and which will stay, including copies of data disks.
- On **Fedora CoreOS and uCore**, Kiwi confirms that a Boot SSH key is gone only after the new deployment starts.
- **Tang servers:** a disk keeps its old Tang binding, or the TPM binding of a new machine, until Boot SSH is in the boot system that runs. On Fedora CoreOS and uCore that takes a reboot. The machine's page says what waits, and the control node finishes it after the reboot.
- An apply whose **Boot SSH** installation failed no longer says "update complete". Its machine shows as failed, *Retry* takes it again, and no update restarts it before that.
- **Single sign-on** remembers Nobody and shows which email Immich needs. Each machine shows pending account takeovers.
- **SSH** reports when a machine refuses a connection on the local network or the connection times out, even if its VPN name is unknown.
- **Generated passwords** for LUKS, account exports and Jabber now have four groups of five characters separated by dots. Existing passwords stay the same.
- Kiwi turns off **Boot SSH** on servers that can start with Tang alone: with the first apply after a start that Tang unlocked. The control node keeps Boot SSH. Your own settings still apply. To keep Boot SSH on, use the switch in **Disk unlock** or set `unlock.ssh: true` under `defaults:`.
- **Boot SSH** also stays on machines set to *On demand* or *Planned restarts*, and where a Tang server is not on the machine's own LAN. Kiwi turns it on again when a machine comes to need it.
- **A Tang server that moves to another machine:** *Apply all* takes the new machine first, then the ones it unlocks, and the old one last. If a disk still needs the old one, that machine is skipped and the job says why.
- **Remove** of the machine with the only Tang server turns Boot SSH on again first on the machines it unlocks, and names those that do not answer. So does an apply of only the machine that gives its Tang server up.
- **A Tang server installed again without its keys:** the control node binds the disks to its new keys.
- **A Tang server that loses its keys without an apply**, because its folder was emptied for example: the control node sees it in the machine's next report, turns Boot SSH on again and binds the disks to the new keys. Before, nobody noticed until the next start.
- **Right after an apply** a machine no longer goes back to its files from before the change. Before, a Tang server that had just moved to it could be gone again for some seconds, and *Apply all* stopped.
- **After a master restarts, its devices are back at once.** With Podman some took up to two minutes (measured in a lab: 127 to 133 seconds before, 0 to 6 now). On a master with Docker the link to the other master comes back after a restart too.
- **Add smartphone / Add PC**: *Controller* picks a group that opens the admin services and offers only those. Whom a device is for is asked only when there is somebody to choose.
- **Two masters:** an update ends its wait for missing devices also when a master's VPN server starts over and over, and finishes the machines before one that failed. A machine whose maintenance window was skipped no longer counts as updated.
- **Update network:** the control node's own update shows as done once it is through, and Overview keeps showing how the machines are instead of "pending". An update that a full disk stops says so.
- **Two masters:** a queued restart of the second master is refused while the first one's VPN server starts over and over.
- **The installer** looks four times faster whether a disk is empty.
- **Backup:** a removed app's old database dumps go after 90 days, once a finished backup lists every one of them.
- **A PC at home keeps its VPN** when a master gets a new WireGuard key, or when the PC itself gets a new profile. Before, its tunnel to that master could stay dead after it left home, until its VPN connection was made again.
- Stack: kiwi-modules 0.252.0.

## 2.452.0 — logins of one's own in every app, jobs that wait in a queue, what somebody leaves behind goes to somebody else

- **Logins is a page of its own** (a machine's page, *Logins…*). It says whose each login is, shows one password at a time, and Activity names the login that was shown. It is for admins only.
- **When somebody leaves**, *Offboard…* asks per app who takes over. Their access in every app ends first: user off, sessions, app passwords, tokens and SSH keys. Then Nextcloud's files, calendars and address books, Forgejo's repositories and Paperless' documents go to the person you chose. *Handed over* is said only after a look at what that person has now. Nothing is deleted. It works without the accounts app too.
- **Whose a device or a controller is** is asked at *Add…* and stands under ⋮ *Person…*. *Offboard…* goes by it.
- **Single sign-on for an app that people use already:** *Enable single sign-on* asks which account takes over which of its users, so nobody starts with an empty one.
- **Paperless:** the network's admins are admins there with their own accounts. Whoever was made a superuser inside Paperless and is no admin of the network is a normal user after the next login through the accounts.
- **Jobs wait in a queue.** A job for a busy machine waits instead of being refused, and one job can follow another. Waiting jobs outlive a restart of the control node. Activity and Kiwi Server show them, each with *Stop*.
- **The saved LUKS password is tried** once a month and after each change, without opening anything. A disk it does not open is a warning. *Ways in* on the Recovery plan counts them.
- **Old LUKS passwords leave a desktop's disk** when the network has set a new one and another way in is proven.
- **Two Tang servers fit on every newly installed disk:** its LUKS header is larger. On an older disk the room is checked before a binding, and the old binding goes only after the new one has opened the disk.
- **Boards:** *Set up* finds a board at its new address by its own key. A board has one address before and after its disk opens, a missing SD card is named, and an image takes the newest Armbian commit whose kernel is ready.
- **A machine that was set up anew is reached by its name again.** Its new SSH host key counts once it is proven, and the key of the install before goes.
- **An encrypted board without a Tang server** no longer restarts by itself for updates, where it would wait for its password.
- **Linked networks:** a change of what they may reach no longer restarts the VPN. Connections that stay allowed go on.
- **Offsite copy after a rebuild** of the backup server goes on by itself when a clean-up had run before its first copy.
- **The control node's own apply** ends as it ended, also when it restarted the control node on the way. A check that could not be made counts as no wrong password.
- **Commands on a controller** that change the network go to the control node, or say that the change stays on that computer. An `apply` with an option the control node's job has no word for runs there as before, and the result is sent afterwards.
- **Offboard** says what no key rotation ends, names a controller without a person once, and ends a key's step by itself when a missing machine reports later.
- **A question an apply stops with** is kept whole and asked once. The old copy of an app's data goes only right after a last look at the containers.
- A new device reaches both masters at once, and one that leaves is taken from both at once. A stalled SSH connection no longer delays it.
- An apply from another controller leaves the network's names on the name servers as the control node wrote them. A machine without Python 3 no longer offers to write SD cards.
- Volume folders left by a change of the container runtime show their size without slowing down the machine's reports.
- A secret store whose making was cut off names the way out. It no longer asks for a key nobody saw.
- When an account is erased, Git deletes it as the owner of Forgejo's data, whatever user its container starts as.
- **An app that is removed takes its sign-in client along.** The accounts app forgets it, but only with the app's own secret, so a client that somebody else uses stays. When the accounts do not answer, the control node tries again by itself.
- XMPP sign-up refuses the names of its admins.
- Kiwi can offer its own screen for a credential reset. Without it the page says where, as before.
- Docs: web requests are in the system journal, and in files only on machines strangers can reach. A disabled person's Nextcloud files and calendar can be handed over.
- **Docker** holds restarts for the update window, updates on a nearly full disk and goes on without the registry, as Podman does.
- Operating systems: install media, boot login, disks, firewall, updates and recovery are in each system's own folder. Nothing changes for a network.
- Require 2FA: an account that has only a password adds a second factor at its next login on the control page and sees nothing else until then. The setting names these accounts before you save it. When the accounts do not answer, nobody is locked out.
- Credential reset: when the control node's answer is lost, the device asks again for half a minute and says to keep the new recovery key and password. Before, it could say that nothing had changed.
- Stack: kiwi-modules 0.251.0, kiwi-stack 0.14.0.

## 2.451.0 — admins log in as themselves everywhere, disk unlock for a VPN group, long lists

- **Admins with accounts log in as themselves everywhere**, also in Kiwi Server and on the phone. Then there is no network password any more: the recovery key is the one emergency key. A network with one admin and one password works as before. *Use accounts for admins* under Controllers makes the change, once each admin has logged in.
- **Add a phone or computer by logging in.** You say who you are, on the device or on another one of yours, and it has your role. Without a second factor another device of yours, another admin or the recovery key says yes. *Not me* stops every way in for that account at once.
- **Kiwi Server knows who is logged in**, with Lock, Switch user and Log out. A shared computer keeps nothing of the network's data.
- **The secret store in a network with accounts** is opened by an admin's own phone or computer, one button there. A warning says when only one such device is left; it can be muted.
- **Several VPN groups per device:** what they allow is added up, and what one of them blocks stays blocked. A new device without a group reaches nothing. *Blocked* is a choice of its own at each app.
- **Disk unlock for a VPN group:** its PCs and laptops can be Automatic for 1, 4, 8 or 24 hours, or until you stop it. The Tang servers end the time themselves, also while the control node is off. A Tang server takes part after its next apply.
- **Long lists are the same everywhere:** from nine rows on a search, what needs somebody on top, 50 rows and *Show 50 more*. With more than 30 machines the network map has a box per site. *Back up to…* opens such a list from five machines on.
- **VPN server:** one refused rule or one damaged entry closes its own group, never the whole VPN.
- **Gateway:** LAN groups are held to their rules during a start, a restart and an apply too. When the firewall refuses them, the VPN is closed for the LAN while Internet and SSH go on.
- **Virtual IP:** its messages (VRRP) are taken from the other machine alone, and the standby no longer takes the address for a moment at each start. An empty password is refused.
- **BTCPay** opens to others once it has an admin. Its database asks for a password, and moves to a new PostgreSQL version with Podman too.
- **Update cache:** the image cache keeps to its size, and both caches ask the network's DNS.
- **Backup:** the restore test fails for a copy that holds none of the app's folders.
- **A removal that was cut off** is finished by the next command or the control node. A machine keeps its onion address and its reports when its removal did not go through.
- **A computer that leaves the network** is no longer blocked by a kill switch the network had switched on. `desktop remove --ssh` changes nothing on another computer of that name.
- **The last admin:** two admins can no longer be taken away at the same moment by the page and a directory.
- **Boot SSH** is no longer on by default for CoreOS and uCore without disk encryption.
- **Rented servers:** `vps revert` is refused while that server is being installed. An install started from a computer with a slow clock is not forgotten.
- **Kiwi Server:** *WireGuard keys: Open* when somebody leaves, and *Secrets encrypted* under Compliance, open their place.
- **Operating systems are folders of their own** that say what each can do. Nothing changes for a network.
- **Docker to Podman, and back:** a machine whose container runtime changes takes the data in named volumes along. Every file is compared, and the images are fetched before the stack stops. If something fails or the power goes, the old stack runs on with its data. The old copy stays, and the apply says where. When both runtimes have data for an app, the apply asks before it touches anything.
- **An apply that stops with a question** shows it where the machine is, with its answer: *Update without backup…* when the backup before a new version failed, *Choose data…* when Docker and Podman both have data of an app. On the control page, in Kiwi Server, and as `kiwi-server apply --without-backup APP` and `--data-from APP:docker`, for that one apply.
- A machine's page shows the old copies of an app's data as one row, with their number and the last date.
- **End link…** (⋮ of a linked network, `kiwi-server link NETWORK --end NAME`, API) ends a link whole on this side and tells the other network. Linked networks keep the address they come from when another link is made or ended, and a node reaches a linked network's names from its first apply on.
- A network without a master opens its control page from the home network again. Since 2.393.0 it refused everybody once its machine was set up.
- Without a master the page and Kiwi Server send nobody onto a VPN.
- *Not me* on an emergency login ends that login at once. Before, it went on as an admin for up to twelve hours.
- A device that joins by login goes on after a wrong password at the accounts: the login page offers *Continue*, and Kiwi Server *Open page again*.
- *Use accounts for admins*: the row *Second factor* leads to *Require 2FA*. Overview shows viewers and operators no row whose action their role may not use.
- A command that meets a closed secret store on the control node says so, instead of "refused (role)".
- A Debian PC that unlocks through Tang starts at once after its typed LUKS password where there is no network. Before, it waited for an address for more than five minutes.
- Installs at Hetzner Cloud, Contabo, IONOS Cloud and Amazon EC2, all marked untested: Kiwi turns an existing server into a machine of the network, without a drive. It checks everything before it erases the server, keeps the proven SSH host keys through the first set-up, and sends nothing to another server at that address. A new volume key that was cut off goes on in the machine.
- While Accounts has not answered for more than 7 days, an admin's own device that opens the secret store counts as admin. That is an emergency login: it stands in Activity, and the other admins are told.
- A controller no longer makes a second network password. A push refused for other keys names the way back: `control push --take-keys`, in Kiwi Server *Take its keys*.
- One way to help on the login page: *Can't log in?*. *Log out* on the lock screen of a network with one password.
- Repaired: after an app had moved to another machine, the rules of a linked network could stay in force on the master although the last link had ended.
- No word of a VPN where there is no master.
- *Restart at provider* and server snapshots confirm the server's permanent ID, not its name. `apply --no-run` says what it uploads.
- Kiwi Server shows a desktop's install media with *Write stick…* and *Delete*.
- A master no longer goes back to its old WireGuard key when the control node lost power during the switch.
- With two masters, a desktop leaves a new WireGuard key that was cancelled before it had gone back.
- A power cut while a desktop's VPN connection was being made could switch Auto-connect off there for good, without a word (Kiwi Agent 70).
- The control node no longer takes a key switch that is still running for one that was cut off, and Activity no longer says that one goes on in the maintenance window.
- Around a master's key switch, a phone with Kiwi is no longer named as a device with a plain WireGuard app.
- After a power cut of the control node the audit log keeps its newest entries, and Compliance no longer calls it changed.
- **A closed secret store opens again with every key.** A file written just after a close could take the store's place in memory; then no password and no key opened it until the control node restarted. A store that does not open for another reason than its key says so and counts as no wrong password (`POST /api/store/open`: 409).
- **Boards** are built from Armbian's newest release, no longer from its development version (*Build version*: `release`; `main` stays possible). Armbian has the kernel of a release ready, so nothing is compiled.
- An apply over SSH works for machines with a long list of facts again: the script that installs the machine agent goes packed.
- A change back to what a machine agent ran before an apply over SSH brings the whole role, not the apps alone.
- The job of the control node's own apply goes on after the restart it brings, and ends as the apply ended.
- *New WireGuard keys*: Finish names the phones that have no VPN until Kiwi is opened there, and asks.
- A controller's login says that the store is closed, that the address opens on the VPN only, or that the control node starts. It no longer says that the controller was removed.
- A phone on a USB cable with the driver `rndis_host` or `ipheth` no longer gets the fixed address of a machine installed with CoreOS, uCore or an Armbian image.
- A long script sent to a machine runs byte for byte as it was written.
- **A phone or computer that was away while the control page got another address gets back in.** The former address stays until every controller has logged in at the new one, also for one the control node has no login on record of.
- **While the secret store is closed,** a phone with Kiwi no longer hears that it was removed. Its VPN page said so after a restart of the control node, until the store was open again.
- **Data disks open with the machine.** A machine *On demand* that a person opened with its LUKS password kept its data disks locked, and nothing said so. The control node opens them now, once at each start, and a locked or missing data disk is a warning with *Unlock disk*.
- **The offsite copy is done only when everything is there.** After a power cut or a broken connection at the other place, files could be cut short there while the copy said "done". Now it looks once more and sends again what differs. On an SFTP server a full place and the end of the window no longer count as a failed copy.
- A linked network can change what it tells this one at most seven times an hour.
- Stack: kiwi-modules 0.249.0, kiwi-stack 0.13.0.

## 2.450.0 — the control page locks, a backup can be opened, closing the secret store is safe

- **Make your install media again after this update.** The control node now signs its answer to a machine for that one report, and a machine or desktop agent takes no other. Media made before carry the older agent.
- **The control page locks after 5 minutes without use** (Settings: 5, 15, 30 or 60 minutes, or never). What you typed stays. You unlock it as the person who is logged in, or switch to another account.
- **Emergency login:** the network password, while accounts are in use, asks who you are. The login stands in Activity with that name, every other admin is told, and the person it names answers *That was me* or *Not me*. The login page shows the accounts used here before, and the network password only when it would be taken.
- **Disks show their health:** what each drive says about itself (SMART), read once a day, with one warning when a drive reports a fault.
- **Secret store:** a damaged file is said as damaged; until now it looked like a changed password. The copy from before is kept, and the audit log says where.
- **CA rotation:** *Finish* can be pressed again when its last step was cut off.
- **Updates:** a machine whose restart is held keeps both system images until its update went through, and the page names each such machine.
- **Adopting:** a Debian machine whose SSH takes your key needs no password. **Accounts:** the app keeps its address when it moves to another machine. **DNS:** when the first server is silent, the control node asks the next one after half a second.
- **The secret store closes after 5 minutes unused** (it was 30), as in Kiwi on the phone. A running command keeps it open until it ends, the app's looks at the status do not. A time you name yourself (`secrets open --for 8h`) is no longer shortened by the next command. *Close after* and `secrets autolock` change it.
- **The last admin:** before the last account with the role admin goes, the page always asks once more. A directory (SCIM) cannot remove, disable or replace the last one, unless the new admin is really in.
- **Kill switch:** only an admin makes a computer's kill switch binding, on the page and in the app.
- **Encrypted boards:** a board whose image a builder made takes the password from `armbian.passphrase` at its first Apply; before that Kiwi Server shows the one-time password. A password no boot screen can take is said. A change that was cut off on the card before is kept with the earlier passwords.
- **Pi-hole's own lists are in the backup** (blocklists, allowed and blocked names, groups and clients that somebody set in Pi-hole itself). They come back with a restore.
- **Jabber:** *History (days)* deletes older messages for real. The default is now 0: nothing is deleted. The compliance documents say so.
- **Fail2ban** tells its jails the network's own addresses again when it was still starting.
- The restore test no longer says now and then on a busy machine that an app is not restored from here. The same kind of search is repaired in Nextcloud's sign-in, the direct VPN connections at home and Vaultwarden's people.
- **Update network ends as what it was.** Since 2.449.0 it said failed at the control node although every machine was updated, and *Update* of one machine reported no result.
- **Closing the secret store is safe again.** Something written at that moment could leave a plain folder in its place, and then no password and no key opened the store. A folder an older version left is put out of the way, encrypted, once a key has opened the store.
- **A new fixed address, gateway or name server** goes out with an apply. Until now the page said the machine takes it within a minute, and nothing happened.
- **Starter stick:** it says what every disk holds (Windows, a Linux, empty), checks a saved image without the Internet, and does not erase a disk that was swapped after you chose it.
- **Tang keys:** a disk with a full LUKS header gets new ones too, an unplugged data disk holds nothing up, and the page gives the exact reason when a binding fails.
- **SSH key change:** the old key leaves a machine only when the new one is in the same file and the file was written whole.
- **Rented servers:** providers are plug-ins now, netcup is the first. A server is known by its recorded number. *Remove and erase* works for a machine at a provider Kiwi does not know.
- **Managed laptops:** the LUKS password stands right under the laptop's actions.
- **Reports:** an older report never replaces a newer one, and an order's result no longer waits a minute.
- **Documentation:** 42 pages checked against the code sentence by sentence.
- **Open a backup:** *Open…* beside a machine on the Backups page shows what its backups hold, also while the machine is off. For Nextcloud you go through the folders of each person, tick files and download them, one as it is, several as a ZIP. Admins only, and every look stands in Activity.
- **Not this time:** a machine's next update window can be left out, on its page under *Automatic OS updates*. *Undo* takes it back. Once its update has begun, the page says so and leaves nothing out.
- **"Its disk may have been copied"** is no longer said of a machine that one master sees in its LAN and another on the Internet, nor of a tunnel that just ended.
- **Writing a drive:** a drive with something on it is written only with its name typed.
- **A master's new WireGuard key** is told to computers with the plain WireGuard app before the old one ends. A switch that was cut off goes on where it stopped.
- **Admin pages with a public name are closed to the Internet.** Portainer, Pi-hole, Vaultwarden's admin page, Jabber's admin page and the downloaders answer in the VPN and at home only. One switch per page opens it, `public_admin` in its settings.
- **VPN server:** its firewall starts closed and opens as a whole. It starts on a kernel without IPv6. One linked network that cannot be set up no longer stops the others, and a group whose rules cannot be read stays closed until a good file is there; admins keep SSH and the control page.
- **Gateway:** the LAN stays behind the VPN as long as the gateway is on, also while the machine starts.
- **Linked networks:** a machine reaches the other network's services itself, and Nextcloud shares work between two linked networks.
- **ufw:** on a server with ufw only the ports Kiwi needs are opened, for VPN traffic only where the service is for the VPN. With Podman the containers reach their DNS and the Internet. Your own rules and bans stay, and an apply without a change writes nothing.
- **Accounts:** a setup that failed is tried again, also in Git, Immich, chat and calls.
- **Rotate keys in Kiwi Server** opens again. Since 2.417.0 it ended in an error; the control page was not affected.
- **Docker:** an apply that adds a public name goes through, also before the name has its certificate.
- Stack: kiwi-modules 0.245.0, kiwi-stack 0.11.5.

## 2.449.0 — plain WireGuard, nothing deleted offsite that no clean-up took

- **The VPN server is plain WireGuard; wg-easy is gone.** Its page (`wg.…`), its login and its port go with the master's next update. Devices are added, changed and removed on the page, in the apps or with `kiwi-server`; one added or removed is loaded without a restart, and the others keep their connection. `wg_easy` and `wg_password` in a fleet file are said once and do nothing.
- **A lost phone counts as off the VPN only once the master answered.** Otherwise the page names the machine that still takes it and offers Remove again. One taken off while a master is being updated stays off: the update wrote its older list back.
- **A master's new WireGuard key counts as switched only once the master itself says that it runs with it.** Switch now names the machines, desktops and phones that have not fetched the key and would be cut off, and waits for a yes; without a control node `--switch` asks for `--anyway`. A switch or the way back that broke off can be continued either way.
- **Two masters:** a standby gets its VPN peers in the folder a person chose (`docker_dir`); `--ssh` is the first master's address only. A phone's one-time place ends on a standby whose VPN server is stopped too. A master with a config of one's own says with every change of the peers that its next update brings that file back.
- **The network's CA:** an exchange that is cut off at any step can be continued or undone, and the control node goes on with an undo by itself. A CA of one's own is exchanged with the certificate that signed it. A machine's certificate, key and chain always fit each other. The end of the CA's certificate is noted a year before and warned about 90 days before.
- **Offsite copies delete only what a clean-up here took**, file by file (kiwi-modules 0.243.0). When any other backup file is missing, nothing is deleted there and the copy counts as failed until somebody looked. The copy works with the `sort` of Ubuntu 26.04.
- **Secret store:** saving, opening, closing and restoring can be cut off at any point (power, a full disk or memory), and the next command finishes or undoes it. Changes that have to give way are kept, encrypted, beside the store. A second copy of the same network on one computer is refused while the first is open. After 60 seconds a command names the process that holds the network data.
- **Logins:** wrong passwords sent at the same moment all count. Changing the network password beside a login with the old one never leaves a network without a working password. Logouts and the ends of logins hold when the clock is changed.
- **Updates:** two masters are never taken down together, also when one's reply never arrives. A machine that Kiwi switched off is skipped by name and gets the update later. A machine whose update left something for later says so by name. A second Update network is refused while one waits. The last master restarts only on a person's word, and a restart waits until enough Tang servers can open the machine.
- **A new image of a rented master that does not carry the network makes way for the one before it.** A person's own image at the provider is never removed.
- **Installing:** one install per server at a time; the question names the server, its addresses and what is erased, and is asked again when any of that changed. Install media whose record does not name every disk they erase are built again. The app writes only the stick its question was about. A data disk in a RAID is known as every disk under it.
- **Machines:** one button for the ticked machines that fits them, all other actions behind ⋮. A machine that cannot be woken has a badge, "WoL off" or "no WoL", with the whole reason behind it.
- **A machine's page shows all its disks:** what each is for, how full it is with a bar, its model, size and connection, and whether it is encrypted.
- **Unlock:** minutes a person gave and an update's own are kept apart. When a changed boot key was accepted, the disk's password is sent to that key only. No Tang server is forwarded to a machine before its first apply. Self-unlock reaches every installed kernel.
- **Erasing and leaving:** Erase looks at each disk again right before it is formatted. An erased person's logins end before the accounts forget them, and a login that is left is named. A second master can be removed for good. An unknown VPN peer can be removed on the page.
- **Accounts from outside (SCIM, CSV):** roles count only once the accounts list answered; the emergency password's use is kept across restarts. A controller named admin gets no page login. *Download their data* makes an encrypted zip whose password is shown once.
- **A new control node** whose setup was cut off while it wrote its files (a full disk, a power cut) opens the setup page again. It asked for a password that opened nothing.
- **A lost network** can be brought back from another machine or from the offsite copy by the phone app too (`POST /api/setup/fetch`, `/api/setup/offsite`). At most three such requests wait at a time (`setup-busy`).
- **Linked networks:** renewing a link keeps its settings, its CA history and the date of a rotation. Allowed IPs keep their VPN groups. A linked network cannot drop the names its CA is limited to.
- **Boards:** the last check of an adoption is tried again, and the next step is Set up. Neither the page nor `next` offers install media for an adopted machine. A build that breaks off leaves no half image.
- **Kiwi Server:** Add app, the guests' QR code, the incident report, the CA download, a file button for the CSV import; reset links stay until Back.
- **Runbook and recovery plan** say what the code does. The suspend window is set with the role, and a changed time counts at once.
- A request with a host name that cannot be read is answered with 400, also with Python 3.14.
- Stack: kiwi-modules 0.243.0, kiwi-stack 0.11.1. An update goes back only when every container could be checked; applies on one machine wait for each other.

## 2.448.0 — 2.448.0: updates take turns more carefully, actions hit the machine they name

- Updates: the other master asked again before each step, and a reboot waits for a backup or firmware update.
- Control node: a save beside a controller's sync writes the settings and the secret store together or not at all. A sync that stalls is named where it holds something up: the page answers "try again" instead of waiting, and a job waits 20 seconds for it, not 5 minutes.
- Control node: when a controller's network data replaces changes that were never saved, Overview, the audit log and the API say so.
- Masters: a turn that could not be given back keeps its timer and is tried again.
- Kiwi Server: Find's Reboot and Power off act on the machine they name, not on the one that is open. Remove and "New LUKS password" name their machine.
- Command line: `unlock` asks before every option that changes something (`--pause`, `--at-boot`, `--all`, `--settle`, `--tang`); so do `backups --to` and `control controllers --person` / `--admin-here`.
- The settings API gives a setting of the kind object (Tagged VLANs, a proxy's sites) also as the text it takes back, so Kiwi (Android) can change it.
- A rented server that was installed once is never installed again by `kiwi-server next`, Retry or a follow-up; *Install at …* and `--install-again` ask for it by name, and Kiwi Server offers *Set up* first.
- Wake-on-LAN: where the network interface of the default route cannot wake a machine, another wired one that can is used, and the machine's row names it or says why none can.
- The runbook, the recovery plan and incident notifications say what really happens: a machine is rebooted only where its page says so, `tries` for an overdue backup count per week and are kept across restarts, `after` counts as six hours at least, a master's own runbook line is read, and the team's notification links to the machine.
- Control node: the six-hourly looks (certificates, overdue backups) go on after a clock that was ahead is put back, and one that fails does not keep the next from its turn.

## 2.447.0 — 2.447.0: passwords stay in the secret store, Power on says what happened

- The first-run setup (Linux, the control page and Kiwi) keeps the VPN provider's key and the offsite password in the secret store, never in plain text in fleet.yaml or the network's fleet data. A first run whose secret store cannot be made leaves no store, no key and none of its files behind, and says so.
- Kiwi Server offers Set up beside Install at netcup once the install media are made, as the control page does; after an install, `next` says to set up only, never to install again.
- The first-network guide and the first-run texts say what the code does: TPM 2.0 and 4 GB for an encrypted node, Later makes no backup, the phone on the VPN before the first node, the LUKS password to keep before a power cut.
- Restore: a controller's keyring key is kept (its password too); a key the network backup does not list is added to the restored store; one of the other kind (classic, hybrid) is kept and the restore goes on.
- Restore and join: a keyring that does not answer, or holds something that is no key, is never written over; a key removed from the network before the backup is not let in again; a computer named emergency gets another name; when this controller gets no key of its own the restore still ends.
- Secrets: opening notes the sum of the very bytes it decrypted; a private copy's save no longer lets an older open store save over it; a save by another controller while the store opens is no longer written over by the next save here.
- Restore all leaves an app whose data came another way and is newer, such as the control node's network data, and tells an app whose move broke off to leave it too (with kiwi-modules backup 1.7.4).
- Prune: the offsite copy is told of a shrink only after the forget worked, and only for that repository.
- A machine's System fold says its settings in one group on the page, in Kiwi Server and in Kiwi: each row leads to where it is set; Automatic OS updates is a switch there and the maintenance window's days, start and length are chosen in place.
- Devices, Access rules, a desktop's pages and Backups: a device's exit, a device in no group, a desktop's tunnel and disk unlock, and a warm standby lead to where they are set.
- Power on (Wake-on-LAN) goes by what the machine last said of its network card: where Wake-on-LAN is off, the card has none or it is on Wi-Fi, it sends nothing and its row says why, with the way to its setting; a machine that never said is tried, and that is said.
- Power on waits for the machine to answer and ends "is on", "is on and waits for unlock" (Unlock disk next) or "did not come up" with the likely cause; a machine that answers already is sent nothing.
- A machine's report says its network card's Wake-on-LAN (ethtool), and `list --porcelain` has `wake` for each machine.
- Kiwi Server: Protect and the control node's setup show the recovery key also when a step after the secret store was made failed; what went wrong never repeats the key.
- Docs: network backup file, offsite network backups, backup retries, two backup servers, Nextcloud external storage, service passwords.

## 2.446.0 — 2.446.0: a CA rotation no longer locks phones out

- A CA rotation no longer locks phones and older Java clients out: a new CA and the cross certificate of a rotation carry the name constraint without a leading dot (home, not .home), as RFC 5280 writes it. Android 16, Java 21.0.1 and Java 17.0.9 refused the dotted form (measured); OpenSSL, Go and Java 21.0.13 take both. The domain's own name is now permitted too. A rotation begun before this release keeps its dotted cross certificate: undo it and begin another one.
- tls.name_constraints is checked entry by entry before any key is made: an empty entry, a dot at the end, a wildcard, a comma or a line break inside, and a value that is no list are refused with a sentence that names the entry. Left out or an empty list still means no constraint.
- Every node refuses its admin pages to a group without the admin switch however the group reaches it; a new group never gets a master's plain or isolated subnet; with two masters, access changes give both the same groups and say when they differ; reach, LAN group subnets and plain peers take IPv4 only, and never a master's or a boot name's address; federation.yaml's share and from are lists.
- The Flatpak build names GNU's mirrors as further tries for xorriso and cpio; the pinned checksums are unchanged.
- Tests: 394 new tests for safety checks that no test noticed (secret store, backups, erase, network delete, recovery, access, sign-up); a test of shown times no longer depends on the order the tests run in.

## 2.445.0 — 2.445.0: a board's build stops instead of compiling a kernel

- A board's image build stops with a plain sentence when Armbian's cache has no kernel for it, instead of compiling one for hours; its settings offer Build version (armbian.build_ref: branch, tag or full commit ID) and Build kernel (armbian.kernel_build).

## 2.444.0 — 2.444.0: write a board's SD card

- Write card… beside a board's Download: its SD card written in this computer or in a card reader of a machine of the network, read back after the write; only plainly removable cards are offered, never a disk in use or one the network knows, and anything else only with its name typed (`kiwi-server card`).
- secrets autolock and secrets screen-watch ask about this computer and need no network; a bare machine with a plain system disk is no longer refused over a data disk key it never gets; the move plan lists only encrypted data disks; docs/words.md names the machine agent and Kiwi Agent.
- adding a device or setting up a machine names the master that was not told and why (the page, Kiwi, Kiwi Server, the control node's log); before, enroll's warnings were dropped when it ended well.
- a master's WireGuard endpoint in both forms: the unlock gate reads IPv6 handshakes, an IPv6 master is written in brackets in configs, the masters' link and the standby list, the OpenWrt script takes one; a Tang server at an IPv6 VPN address gets no IPv4 forward, with a warning.

## 2.443.0 — 2.443.0: hardening

- Hardening: the kernel settings of the security baseline are written on every server, on Fedora CoreOS, CoreOS in RAM and uCore too (before: Debian and Armbian). New in it: no answers to broadcast pings, `secure_redirects` off.
- Hardening: a master's VPN client opens nothing towards its exit tunnel (kiwi-modules 0.238.1).
- /unlock/all takes at most as many machine names as /api/jobs, with the same answer. An apply whose Boot SSH update failed says "its Boot SSH was not updated", no longer "not all of its Tang servers answered".
- A desktop's agent keeps watching its connection when the system bus goes at the moment a round ends (agent 62).

## 2.442.1 — 2.442.1: a board's image builds on a Podman machine

- Fixed: a board's image builds on a machine that runs Podman and also has Docker installed (uCore). Before, the build ended at once with "failed to connect to the docker API". The builder takes the container runtime the machine's stack runs under, if it answers; else the one that answers.

## 2.442.0 — 2.442.0: installs over the VPN finish again, a board's image to download, the control node answers during jobs

- Fixed: an install over the VPN finishes without a hand on the machine again. With two masters the one-time VPN key is on both, so a control node behind the second master reaches the machine. Install media made right after the key's group was made or changed wait until the masters have its rules, and say so, where they asked for applies before. A one-time key that cannot be taken off a master that does not answer is said and taken off at that master's next apply. (kiwi-stack 0.9.98, kiwi-modules 0.238.0 with mesh 0.10.2)
- Fixed: Boot SSH and Clevis's time limits for a silent Tang server reach every kernel's boot system on Debian and Armbian, not only one. A machine started with an older kernel from the boot menu waited at its screen. Each image is checked at every apply and made again where it lacks what is set, so a machine in that state is put right by its next apply.
- New: a kernel whose boot system could not be made (a full boot partition, a failed hook) is named in the apply's output, with why. The others are made all the same, the apply ends as not all applied, and the next apply tries again. An update does not restart a machine while the boot system of the kernel it starts is not as set.
- Fixed: on an Armbian board, /boot/uInitrd is the boot system of the kernel /boot/Image names, also after another kernel's was made.
- Fixed: a look at the machines writes what it found within its turn, so a slower look before it no longer puts back an older answer (the Local AI page could show a machine as not running). kiwi-standby-pull ends after the word on its way.
- Changed: the audit log's row shows what was set: At boot's value, whether automatic unlock was paused or resumed, and which Tang server was switched or rotated.
- API: GET /api/settings gives a field its own buttons as the settings place has them, each with its act; Use for data…'s place gives what each way does as its form's desc.
- New: Add a machine > Board ends in a built image to download. It is encrypted (LUKS) by default and built on a machine of the network that has 4 GB RAM and 30 GB free; the form names those machines, the default gateway and the DNS server. Image ready shows file, size and SHA-256 with Download on the page, Save… in Kiwi Server, and the same for Kiwi. Set up unlocks, adopts and applies its first start. Orange Pi 4 LTS is suggested.
- Changed: the page and the apps show no kiwi-server commands as a machine's next step. A controller's Download of install media is an act with the file's address, name, size and SHA-256.
- Fixed: the control node answers every request while a job runs. Before, a phone that set its key for the boot systems and then asked for its watch token held every request (the agents' reports, the page, the app) until that job ended. At most 16 requests wait for a running job; one more is answered at once with "A job is running: try again in a moment."
- Fixed: a controller whose join answer did not arrive gets it again with the same invite and key, also while its request waits for a yes.
- Fixed: the network backup on a boot partition: the copy before it stays until the new one is read back; the writer removes only its own files there; a /boot that is read-only gets the copy and is read-only again afterwards on every way out (before, a file system mounted ro stayed read-write); a boot partition not mounted for a moment keeps the record of its copy.
- New: Delete network's end names, in Left, each machine whose network backup stays or may stay on its boot partition. Before an erase, a data disk known only from the record of a machine that does not answer has its row.

## 2.441.0 — 2.441.0: Boot SSH really off, Erase and joining hardened

- New: Boot SSH that is turned off is removed from a machine's boot system at the next apply: its SSH server, its keys and its relay, and its tunnel key on the masters. On Fedora CoreOS and uCore from the next boot on; the previous deployment, kept for a rollback, has it until the next OS update.
- New: Remove and erase deletes the network backup on a machine's boot partition before the first key slot goes (its own files alone), and names a copy that stays or may stay, also at the end of Delete network; Remove alone names it.
- New: install media of a machine installed over the VPN make the group kiwi-join where the network has no group for its one-time VPN key, as the first phone code does.
- Changed: Delete network runs once at a time on a controller: a second run says which one runs. At its end it names a removal by the control node that did not come back, with its data disks as not known.
- Changed: the question before an erase shows data disks known only from their LUKS password's record; a disk seen twice is no longer called a copy.
- Fixed: Remove keeps the note of a data disk its erase did not take; when it cannot be written, the machine stays and the command says so. Delete network keeps what a removal noted across a cut.
- Fixed: a machine that opens only at its screen and does not answer is said to perhaps wait for its LUKS password there; a person's Reboot opens the disk as long as a planned restart does.
- API: the CA certificate's Download is a download act ({download, name, size, sha256}); a machine's Disks and Use for data… answer a controller as places; a place's JSON leaves out buttons and menu entries the page has no way for.
- Hardening after outside reviews: Disk unlock (Unlock disk minutes, new bindings, restarts in the maintenance window, the audit log), Erase and Remove, and joining (a machine's one-time VPN key, the first run).

## 2.440.0 — 2.440.0: a phone's key is on the masters before its join is answered

- Fixed: a phone's own WireGuard key is on each master before its join is answered (it took 10 to 15 s after, because each master loaded a changed config only every 10 s); the answer of POST /api/devices says per master whether it has it (`masters: [{name, ready}]`), and a join with a master off no longer waits 15 s for it (kiwi-modules 0.237.0, vpn-server 1.17.0).
- Fixed: a Pi-hole no longer loses the network's names when an apply moves them between its names file and the zone's view (kiwi-stack 0.9.97).
- Fixed: with a second master in use, machines without their place on it yet keep their names on every Pi-hole.
- Fixed: two applies of one machine at once: the first one's end no longer removes the second one's role script (kiwi-stack 0.9.97).
- Fixed: a standby master added with Add gets install media with Boot SSH (and the Tang servers at home), as a master does.
- Fixed: the first admin account is made when the Accounts app comes later, also when the first-run answers had no Accounts.
- Fixed: `desktop set` on a controller finds a desktop the control node enrolled since the last sync.
- Fixed: a machine's name that no DNS server answers no longer holds a command for minutes: after 3 s its addresses are tried.
- Fixed: App naming's help no longer shows another network's name as its example.
- Tests: the app's walk waits until Access rules has read its rules; a failed wait of the quiet watch's test says whether the watch still runs; a drill that measures a join in a simulated network with two masters.

## 2.439.0 — 2.439.0: Review for sign-ups, settings set where shown, Kiwi Server as a Flatpak

- New: Accounts: a sign-up request has one button, Review; it opens the request (who, their words, when, what Accept makes) with Deny and Accept inside.
- New: a machine's Overview, its Next step and Rebuild…, and Erase everywhere lead from the words that name a setting to where it is set (Restart scheduled, Suspended and Wake-on-LAN, After install, Role, Restore after rebuild, Apps, the backup server's retention); a muted warning has Unmute, a data disk Disks…, and the Apps chips on Machines open a machine's apps.
- New: Machines: the load's three bars stand under CPU, RAM and DISK; on a phone and in a narrow Kiwi Server the same as a line under each machine.
- New: Kiwi Server as a Flatpak does what the installed app does on this computer (Connect, Kiwi Agent, kill switch, timers, operator Tang, certificates) and has the build tools of install media; `kiwi-server stick`, and Write stick… in the app, write install media onto a USB stick through UDisks2.
- New: Kiwi Server shows the bar of a job on the control node that someone else started, and its sidebar counts a machine waiting for unlock.
- Changed: a rotation of the service secrets ends the desktop enrolment codes that are out; make new ones after it.
- Changed: words: Power on (was Wake), Kiwi (was Kiwi app), Use old key (was Restore old key and Revert key).
- API: /api/home has waiting, waiting_all and each fact's to; /api/watch has restarted; /api/v1/events sends applying; POST /api/settings answers with said; /api/steps carries links; a sign-up request row has opens.
- Hardening after an outside review: joining (enrolment codes, controller invites, one-time VPN keys, the first contact), and what the reverse proxy's log keeps of a request (kiwi-modules 0.236.1).
- Tests: the drills of Disk unlock run on the VM host they are given.

## 2.438.0 — 2.438.0: Disk unlock with one setting and one button; a master at home; the applying bar

- New: Disk unlock: one setting, At boot (Automatic, Planned restarts, On demand), for every machine and PC, asked in the first-run wizard and every Add; one button, Unlock disk (also Unlock all), on Overview, Machines, a machine's page and Disk unlock, in Kiwi and the CLI. Each machine has a key of its own on each Tang server, so a Tang server is silent for one machine without a change to its disk; Pause automatic unlock for the whole network; a Tang server's own switch; Rotate keys per machine. A machine's Tang servers, Required responses, Boot SSH, Allowed networks and Reboot on Tang loss are set in its row of Disk unlock too. Where Tang is silent the control node sends the LUKS password over Boot SSH on its LAN. A restart nobody planned sends a message.
- Removed: the dedicated Tang server, At boot Manual, `unlock --window`, `unlock --automated`. A fleet file that still has `unlock.opens` or `unlock.switch` is refused: set At boot instead.
- New: a master at home behind a router: the machines at its own site connect to it at its LAN address, everyone else at its public address or name. A machine with direct connections off stops using the LAN address once the master is no longer at its site (kiwi-modules 0.236.0, mesh 0.10.0).
- New: desktops follow a master named by a DNS name to its new address, both masters, also while it is silent; with the kill switch armed the agent takes the address the kill switch found (kiwi-killswitch 0.8.0).
- New: while a job runs, the control page and Kiwi Server show a bar on every page with how far it is, what failed and Open job; a failed one stays until opened.
- New: each machine keeps the newest network backup on its boot partition too, encrypted as the offsite host gets it, so that the emergency recovery finds one when every disk is locked.
- Changed: Overview shows problems first and the counts as chips, and its first line is never green while a disk waits for unlock; Domain, VPN subnet and the masters lead to where they are set. The Settings foot counts the changes and has Discard.
- Fixed: after Save the page says what is true: the machines take most settings within a minute; only Disk unlock, Tang servers, a warm standby, the runbook and the SSH port wait for Update network.
- Fixed: Remove and erase and Delete network say which data disk was not erased instead of calling the machine erased.
- Fixed: texts and docs that said something untrue or named labels that changed.
- Hardening after outside reviews: the secret store (how it opens, closes and changes its keys, how secrets reach machines, what the audit log records); backups and restores (network backups are stored one at a time and whole, restores do not write over other files, prune reaches every client and frees space each time, failed steps of a move or a standby copy are no longer counted as done); Disk unlock (a Tang server answers for a machine until its disk is bound anew).
- Tests: a drill that builds a simulated network in the lab (two masters, a home with Tang).

## 2.437.0 — 2.437.0: first-run fixes; validate names VPN peers that belong to nothing

- Fixed: first run: a machine with Backup server ticked takes the backups of the others, instead of the gateway.
- Fixed: `kiwi-server connect` puts the network's first computer into a group that opens the control page.
- Fixed: a role given to an account on a controller (and other notes a controller makes) stopped with a Python error; it reaches the control node at once again.
- New: `kiwi-server validate` names VPN peers on a master that belong to nothing in the network.
- Tests: a drill of a Debian 13 machine's data disk across restarts (tests/drills/debian-data-disk-vm.sh); the Delete network lab fails when its VM host does not answer.

## 2.436.0 — 2.436.0: Delete network checks the recovery key before it erases

- Changed: Delete network asks for the recovery key when a network backup is kept (Check recovery key), first of all, and checks the file with it before the first machine goes. A wrong key stops it before anything is started. Skip (`--skip-key`) goes on without it; `--key-stdin` takes it on stdin.
- A warm standby's copy that broke off no longer makes the next copy of a database go in place on a tight disk; the docs say how long a big database stands still at each copy (45 to 59 s with 5.9 GB).
- Fixed: a power cut while a new recovery key was written could leave the old signing key for network backups in the secret store; every network backup after that was refused by the new recovery key. The signing key now names the recovery key it belongs to; one that names another signs nothing, and that is said.

## 2.435.0 — Maintenance windows by role, Delete network, the LAN cache with DHCP addresses

- A machine that runs an app with a warm standby starts its maintenance window after the windows of its standbys' machines and the control node, and the standby's machine does not restart in the app's window; a time of its own is kept, with "Maintenance windows overlap" beside it on its page and in Kiwi Server; on Fedora CoreOS such a machine stages its updates and reboots in its window instead of Zincati (backlog 481).
- A machine with an app that has a warm standby reboots in its maintenance window only while its standby's machine or the control node answers; else it leaves the window out, and its page says so, also when the check fails, from the second window in a row with how many and how long (backlog 481).
- Added: Delete network. Every machine of a network is erased: the nodes first, the control node last. It needs a network backup or a clear no, and the typed name. Each machine is compared with what was shown right before its turn, and after a power cut the same command goes on. In Kiwi Server it is the last entry of the menu, and `kiwi-server delete-network` on the command line.
- Kiwi Server says *Restarting* or *Switched off* for a machine that goes down on purpose, and who planned it, not *Unreachable*; while the control node restarts, a line above every page says so. A job that failed says why at the top of its page and in the API (`error`), in one line and in words. A machine that does not answer is no longer said to have no backup. Filters of the audit log no longer add up in its address.
- **The LAN cache works with addresses from DHCP.** Every node at its site finds the cache itself before it fetches container images, packages or a system update, and goes to the internet when it is off.

## 2.434.0 — Start an app on its warm standby; a reported disk becomes a data disk

- **Start an app on its warm standby while its machine is dead:** *Start on NAME*, or `kiwi-server switchover NETWORK APP --gone`, with the replica that is there. It says first how old it is and what is lost. The machine that comes back does not start the app again and becomes the warm standby. **An app with a warm standby waits after a reboot** until its standby or the control node says that it runs nowhere else, normally less than a minute. *Start anyway…* starts it when neither can be asked. **The same switchover given twice at once** is done once. The second one could start the app on the old machine again. **An older copy of the network cannot undo a switchover:** its apply is refused on both machines and says which app runs where, since when. **A switchover that was cut off** begins again from its stop as soon as the machine it leaves answers. **A replica's age counts from when its copying began.** It counted from the end, which made it look newer than it was. 🤖 Generated with [Claude Code](https://claude.com/claude-code)
- **Data disks:** *Use for data…* makes a disk a machine reported its data disk: an empty one gets a filesystem, one with data is kept as it is or erased after you typed its name. A data disk of a machine that opens with Tang servers is bound to them, with the machine's LUKS password as the second way in; `unlock --data` opens it while they are away. A machine installed anew keeps its data disk. **Security:** no data disk key is in a role script, and a machine whose system disk is not encrypted keeps none. **Fixed:** a Debian 12 machine showed no disks; a data disk stays set up when a change does not apply on its machine. 🤖 Generated with [Claude Code](https://claude.com/claude-code)
- The Use for data windows say what happens in one short line; how the disk opens is behind an ⓘ. 🤖 Generated with [Claude Code](https://claude.com/claude-code)

## 2.433.0 — The offsite host alone brings a network back; a spare control node proven

- **Offsite copy and network backups (kiwi-modules 0.235.0, kiwi-stack 0.9.96):** the copy to the offsite host runs within a nightly window, stops before the offsite host is full and says how it ended; the LAN cache serves images and packages to its site.
- The network backups go to a backup server's offsite host too, and `kiwi-server restore --offsite` (first page: From offsite copy…; Kiwi Server: Offsite copy) brings a network back from there with its login and the recovery key alone. The offsite copy's row says how its last night ended, how full the offsite host is and when the last complete copy was. 🤖 Generated with [Claude Code](https://claude.com/claude-code)
- Spare control node: a rotation on any controller goes on once the spare has the new keys and passwords; a new control node confirms itself by its spare's word right after a takeover; `control take-over` asks the new machine first; a job a takeover cut has its end in the audit log; an older release on the spare is shown on both sides. 🤖 Generated with [Claude Code](https://claude.com/claude-code)
- Taking over: a control node that handed over starts again as soon as its spare answers that no takeover runs there any more, instead of after 15 minutes. 🤖 Generated with [Claude Code](https://claude.com/claude-code)
- **Network data and network backups:** a push over SSH takes one at a time and installs only when it holds the fleet file, the store, its list of keys and the salt; a pull opens the store before anything is replaced and needs the fleet file and the store; a rekey keeps the controller key of before, its note and the open store's key until this copy is the node's and opens with the new key; a new recovery key counts only with the control node's yes; a network backup on a machine replaces an older one only once it is whole on the disk, and the one just stored is never pruned; an empty signing key makes no network backup; the recovery report knows, for each place, which recovery key opens the backup there. 🤖 Generated with [Claude Code](https://claude.com/claude-code)
- **An app with a database goes on within about a minute** when its warm standby loses power or connection in the middle of a copy. A slow standby still gets its copy. 🤖 Generated with [Claude Code](https://claude.com/claude-code)
- A controller that joined at a former name of the control page moves to the present one at its next login; a former name stays served while a controller still uses it. 🤖 Generated with [Claude Code](https://claude.com/claude-code)
- The control node and the controllers trust only the network's own CA when they ask who is in charge or log in: without its file nothing counts. 🤖 Generated with [Claude Code](https://claude.com/claude-code)
- An apply that waited for another apply of the same machine no longer finds its role script gone (exit 127). 🤖 Generated with [Claude Code](https://claude.com/claude-code)
- **Two masters:** a machine that reaches a second master only through the first one, because that master's address is a LAN address, says so at once and names the cause. `validate` names the master. 🤖 Generated with [Claude Code](https://claude.com/claude-code)
- Fixed: on a machine low on memory, adding the LUKS password for the console failed, because cryptsetup's memory warning was read as part of the key from the Clevis binding. The agents' rebinding and Self-unlock's check had the same fault. 🤖 Generated with [Claude Code](https://claude.com/claude-code)

## 2.432.0 — a removed machine loses its VPN access at every master

- **Remove** takes a machine off the VPN of every master in use. Before, the second of two masters went on accepting its WireGuard key. A machine that was removed before this release from a network with two masters is still accepted there. The fleet file without the machine is checked before anything changes, and a machine whose name stands in quotes can be removed. A standby master can be removed again.
- **Remove and erase** compares the machine, its disks and its server at the provider with what was shown when its name was typed. It lists more of what would be lost: apps without a copy of their own, old backups after a move, server snapshots, volumes that are not mounted, and a rented server nobody could look at. An erase counts as done only when every disk has said so. Data disks are erased first and the system disk last, so that an erase cut short by a power cut can be finished.
- **Unlock from outside:** with two machines waiting after a power cut, unlocking the first no longer disturbs the second. A disk is reported open only once its boot system is gone, so the word comes about 10 seconds later on the LAN and 40 seconds later through a master. On CoreOS a lost connection no longer sends the LUKS password twice. With two masters, a new address is asked about on each one that does not know it, and another address takes the place of the allowed one only when a master accepts it.
- **Self-unlock:** a machine with a TPM 2.0 can unlock its own disk at its next reboot, once, for a reboot while nobody is there. An admin turns it on before, with `kiwi-server unlock NETWORK MACHINE --self`, for 8 hours at most by default; *Self-unlock for updates* does it for the reboot of an update, off by default. Not secure if the machine is stolen meanwhile: it unlocks its own disk, also if it was switched off in between. The buttons on the page and in the app follow.
- **A postponed image update** of one of two masters asks the other one before its retry too.
- **When a person is disabled:** their public links in Immich and Paperless close too, and Enable opens them again. Whoever leaves the group of the game page is logged out there. Without a control node, `status` and `apply` ask an app again that has not confirmed it. An app whose script is missing counts as waiting.
- **Fixed:** SCIM could not make an account (503). Invite codes, sign-up requests and SCIM work when the accounts app runs on Docker. More than 100 names in one `accounts group` command are refused; before, the rest was dropped without a word.
- **Allow once by phone:** after a power cut at a home whose Internet address changed, an admin's phone can allow the new address at the masters while the control node waits at boot itself. It holds for 30 minutes and for the unlock tunnel alone. The Kiwi app gets its button in its own next release.
- **Fixed:** setting up a standby master, installing it at a hoster and `ssh-config` use the standby's own address. They used the address of the master in use, so the set-up ran there.
- **The control node keeps no change that it cannot save.** After a restart of its page it could accept a change while network data from a computer still waited to be opened; the change was shown as done and was gone after the next login. Now it takes that data first, or refuses the change and says why. The store's key stays in RAM beside the open store, so an update of the page needs no new login. Not on a machine that swaps to an unencrypted disk.
- **IPv6 beside the VPN:** a PC without the kill switch that sends everything through the VPN refuses IPv6 beside it also when the site's router announces the Internet in two halves, and has its IPv6 back when the VPN goes down after NetworkManager was restarted; before, it stayed without IPv6 until its next start (machine agent 57). A gateway says when its site's router advertises IPv6 that bypasses the VPN. A Tang server at an IPv6 address gets a valid URL.
- Needs kiwi-stack 0.9.95 and kiwi-modules 0.234.0.

## 2.431.0 — only the machine's own encrypted disk, and two masters in turn

- **Encrypted disks that are not Kiwi's:** a machine that has other LUKS disks in it, for example a laptop with a system of its own on its inner disks, has only the disk of its own system looked at and changed. Before, a step that sets up, renews or removes disk unlock went through all of them. A system on more than one encrypted disk gets no new LUKS password or binding: the disks are named.
- **A new LUKS password** whose change was cut off is kept until the disk has confirmed it, also when the disk is not found meanwhile.
- **Two masters never reboot at the same time:** in their maintenance windows each asks the other one first, also without the control node, and waits until the machines and devices have reached it. One that has been away for two days holds up no update. It works once both masters have this release applied.
- **Update network** waits two minutes at most for devices that do not move, and an apply of both masters waits for the first one also without `--careful`.
- **An app that needs two data disks** starts once both are there. Before, it waited for the first one only. A data disk on LVM, or one named by its path, that comes late is mounted and its app starts. An apply with the apps' folder on a disk that is not mounted ends before it writes anything.
- **Retry of a failed restore** to the newest backup restores the newest from before you asked, not one made since. `backups --restore --before TIME` does the same.
- **A job starts as it was asked for or not at all:** the page and `POST /api/jobs` refuse a machine, a time or an app that an action does not take, with the reason.
- Two backup servers whose prune is due at the same time are both pruned, *Erase everywhere* takes every ticked part, and a restart of several machines keeps who unlocked each of them.
- Needs kiwi-stack 0.9.94.

## 2.430.0 — Remove and erase, and a new address at home

- **Remove and erase:** a machine that leaves the network can lose the LUKS keys of its disks first and power off. Before you type its name, it lists every disk (it goes, it stays, or it cannot be made unreadable) and what is only on that machine. A rented server's disks are formatted at its hosting provider; that part is tested with stand-ins only, not at a real provider. A machine needs one apply with this release before it can be erased.
- **A new public address at home:** after a power cut a home may come back with another one, and its machines that wait at boot could not be unlocked from outside. They are named with the new address now, and an admin allows it once: *Allow…* beside the machine, or `kiwi-server unlock NETWORK --addresses`. Several addresses at once are a warning.
- **Unlock disk** asks the masters where an unlock tunnel comes from before it sends the LUKS password through it. A CoreOS machine's unlock tunnel works from its first apply on.
- **An app whose data disk is missing stays down** and is neither backed up nor restored. The disk is named, the rest of an apply arrives, and the app starts by itself once the disk is mounted. Before, it could begin anew in the empty folder.
- **Nextcloud:** a stop of the machine or of its apps lets it finish the upload it is writing.
- **A second master's first update** brings its own VPN file. Before, it got the first master's, and the link between the two broke. *Apply all* names the step that is missing.
- **Who unlocked it:** on Debian and Armbian, a disk that its Tang server opened is no longer told as "Unlocked at its console". It counts from the second restart after the update on.
- **Audit log:** a new boot key that somebody accepts and an OpenWrt router's setup are in it now, with who did it.
- **IPv6:** a home that reaches the master over IPv6 is never banned by fail2ban.
- Needs kiwi-modules 0.233.0 (backup 1.7.2, cloud 2.8.2, mesh, fail2ban) and kiwi-stack 0.9.93.

## 2.429.0 — A second master becomes a standby again

- **A second master becomes a standby master again:** *Use as standby…* in its ⋮, or `kiwi-server masters NETWORK NAME --standby`. It says first what goes with it, and the second master stays in use until the first one carries the network without it.
- **At home with two masters:** a PC or phone at home renews its place at the second master also where the site's gateway node reaches that one only through the first.
- **Restore on a rebuilt machine:** an app that something else starts while the restore stops it is stopped again. Before, nothing of it was restored and the next try came an hour later.
- **Two networks on one computer:** the SSH connection that Kiwi keeps for two minutes is kept per network, no longer only per machine name.
- Needs kiwi-modules 0.232.1 (vpn-server 1.16.1, backup 1.7.1).

## 2.428.0 — A phone at home, and Unlock disk after an update

- **A phone at home:** a phone with Kiwi reaches the machines at home through its site's gateway node, as a PC does since 2.427.0, and keeps its one VPN address and its one name server. It asks the control node for the way with a key of its own VPN config (`GET /api/device/near`). Needs a Kiwi for Android with the same feature; until then nothing changes for phones.
- **Unlock disk after an update:** an update renews the Boot SSH of a machine also when its Tang servers do not answer, and says so when it could not. A rebuild of a Debian machine's boot system that failed is done again with the next update. Until now such a machine could keep a boot system that takes no password over the network.
- **Checking your machines:** the app shows each machine as soon as it answers. One that is off, or a control node that is off, no longer keeps the others back: a network of eight machines with six of them off now shows a machine that waits for its LUKS password after 5 seconds instead of not at all.
- Machines and PCs whose control node was replaced by its spare go on to the next address with their question for the way home (421 instead of 409).
- Needs kiwi-modules 0.232.0 (mesh 0.9.0, control 1.10.0, control-spare 1.2.0).

## 2.427.0 — A PC at home

- **A PC at home:** a PC keeps its VPN and its one address at home too. There its site's gateway node is the other end of its VPN, over the LAN; away from home, or when that node is silent, the masters are again, within seconds. Home is where the gateway node answers with its key: no LAN is trusted for its router any more.
- **Split tunnel at home:** the Internet goes through the LAN's own router, never through the node. Names are always asked inside WireGuard.
- **Full tunnel at home:** the node carries the Internet too, and other devices on the LAN stay closed. `lan_allow` in a desktop's block names what a managed PC may reach there.
- Needs Kiwi Killswitch 0.7.0 on PCs that use it, and kiwi-modules 0.231.0 (vpn-server 1.16.0, mesh 0.8.0, gateway 1.4.0).

## 2.426.0 — Credential reset, and CoreOS installs that spare a second disk

- **Credential reset:** the network password and the recovery key are both lost, and a controller is still at hand. A controller of an admin asks for new ones in Kiwi Server or with `kiwi-server control credential-reset`. All other controllers and the notification channels are told. After 24 hours, or as soon as a second admin's controller confirms, both are replaced. Every controller can stop it.
- **CoreOS and uCore install:** a second disk with another Linux system stops the install and is named. CoreOS could have taken its partition for its own and erased it.
- **Fedora CoreOS and uCore:** a node on a system without systemd-networkd gets its VPN: it stayed without one before. Needs the mesh app 0.7.1 (kiwi-modules 0.230.1).
- **A standby master that becomes the only first master:** the machines are connected to it at once. The VPN to it came back up to 15 seconds late.

## 2.425.0 — PCs at home use the LAN, and synced folders are signed

- **A PC at home uses the LAN:** a managed desktop on the LAN of one of the network's sites reaches the nodes there directly, encrypted, at the same VPN addresses and names, with the kill switch and without it. When a node does not answer there, the master takes over within seconds. A VPN group that is not given all of a node stays with the master and its rules. It belongs to *Auto-connect*. Needs the mesh app 0.7.0 (kiwi-modules 0.230.0).
- **Auto-connect** is part of *The person may change it* now, with full and split tunnel. Its info text says what off means.
- **Synced folders are signed:** a controller takes only what a controller of the network saved, asks when it was saved by one that does not know who was removed, and names whom it lets in or takes out. A controller that asks to join shows its key's fingerprint, and *Accept* lets in only that key. What is saved on a controller during a sync goes with the next one.
- **Unlock disk** works on Fedora CoreOS and uCore when no Tang server answers: the LUKS password goes to the boot system's SSH on port 22. A machine with `on_demand` that was switched on and waits for its password says so, with *Unlock disk*, not Suspended.
- **Add machine:** with two masters in use a new node's next step is *Connect to VPN* again, not a setting that is missing.
- `kiwi-server ai load` no longer reports a failure when the model was loaded already.

## 2.424.0 — DNS over TLS on every master, and restores that survive a rotation

- **DNS on a master without a VPN client** goes over TLS (Cloudflare, port 853), as through a VPN client: the hosting provider no longer reads the names the network looks up. Apply the masters. A provider that blocks port 853: empty *Fallback resolvers over TLS* in the DNS app's settings.
- **First run:** devices reach the Internet through the master's own connection by default; Riseup or a VPN provider is a choice. Networks that exist keep theirs.
- **A PC with its own VPN behind a gateway node:** its tunnel to a master goes straight out through the router again, not inside the node's own tunnel. Apply the gateway nodes.
- **A network restored from an older backup works again after a rotation:** when the service secrets were rotated after the network backup was made, *Rotate keys*, **Service secrets** brings every machine and app onto one set again. Until then an apply says so and changes nothing. A lost `secrets/seed` is refused before anything changes, by an apply and by a rotation.
- **A restored app gets the service secrets in force,** also when its backup is older than the last rotation; one whose password a person had set in the app is named, with what to do. A backup holds none of these secrets.
- **A data disk's LUKS key** on a machine is never replaced by one that does not open the disk.
- **Two masters in use:** a warning while both use one WireGuard key at a VPN provider: give the second one its own, or take its VPN client out.
- **Reboot and Power off** of the control node: says that Kiwi can send its LUKS password too. **Preview** shows one version where nothing changes, no arrow.

## 2.423.0 — A phone joins from outside again, and two masters have a link

- **Phones join from outside again:** a QR code works away from the LAN. Its one-time VPN key may reach the control page only, and the masters did not know that page by its own name. Apply the masters.
- **Two masters in use have a link to each other** (UDP 51823, open at one of them at least): a machine or device that only one of them reaches is reached through the other one too, by the same VPN groups. Apply both masters, then the nodes. A master whose link is down says so, with the port.
- **Access rules:** a VPN group or a linked network that is given a page with a name of its own, such as the control page, reaches it.
- **Add a master:** a VPN provider that nodes used so far moves to the new master from the window too; page and window say what became of it.
- **SSH port:** going back to port 22 over the VPN keeps both ports open until SSH itself is reached on 22.
- **Restore a network:** a file that is no network backup is refused with a reason of its own (`copy`).
- **Remove a master:** says which machines to apply next.
- **Forgejo, when a person leaves:** its script no longer gives up when another temporary file goes at that moment.
- **Docs:** restart, snapshots and rescue system of a rented server; *Erase deleted user*; what a master that was taken over can do.

## 2.422.0 — Your own LUKS password, a recovery key you can try, and a recovery without dead ends

- **LUKS password:** type your own for a machine, or leave the field empty and one is generated, before its install and later. Letters, digits and signs of a US keyboard only: a boot screen cannot type others.
- **Recovery:** Move app from an unreachable machine on the control page, in Kiwi Server and in Kiwi; the case of a lost control node in the Recovery plan; a new network password with the recovery key in Kiwi Server and with `kiwi-server control new-password`; a check for a master whose public endpoint is an IP address; one row on Overview for data nobody backs up.
- **Recovery key:** *Try…* in the Recovery plan compares the one you kept with the network's: nothing is opened or changed, and the day is kept. *Ways in* below lists every key and password and what it opens. Also `kiwi-server recovery NETWORK --try`.
- **Restore a network** on a new control node from Kiwi (`POST /api/setup/restore`).
- **First machine on a site:** it takes its LUKS password over Boot SSH from the start, so Kiwi can unlock it after a power cut.
- **Second master:** *Use as master…* puts a standby master in use from the control page and Kiwi Server, with a preview first. *Give addresses* then gives every machine and device its VPN address there.
- **Offboarding:** a VPN device that was cut off stays off, also when a master's VPN server starts anew, on every master and standby master. *Skip* puts it back, as does `kiwi-server device cut … --undo`. A rotation of the service secrets names the machines it skipped.
- **Secret store:** a controller opens it with the network password also when the control node cannot tell yet whose that controller is, so no phone is locked out after an update.
- **Network backup:** it gets every file, also one that is replaced in that moment; what is no file is left out and named.
- **kiwi-modules 0.227.0** and **kiwi-stack 0.9.91**.

## 2.421.0 — One way to add a machine, a recovery key that is asked back, rotations side by side

- **Add machine and Add device are the same steps** on the control page, in Kiwi Server and for the phone app, with the same fields and words.
- **A new recovery key is asked for once,** right after it was shown: its last 8 characters, on the control page, in Kiwi Server and in `kiwi-server init`.
- **The network password** has one name on the control page, in Kiwi Server, on the command line and in the docs. Shorter texts in Backups, Recovery plan, Disk unlock and Activity.
- **Rotations of different keys can run at the same time:** each keeps its own notes, and one that was cut off goes on with the same command.
- **Two masters in use:** a machine that gets no answer from one of them says which one, and Overview names it beside that master. A careful update asks each master for the sites it can reach; the other master's own are no longer named as silent.
- **After a failed change** a machine that goes back to its settings before it keeps waiting restarts for its maintenance window. Kiwi Server shows such a restart on the machine's page, with *Restart now*.
- **The mesh app or the gateway not starting is an error of the apply** (mesh 0.6.2). An apply that is held back for the window no longer fails for a service that waits for it (kiwi-stack 0.9.90).
- **A machine's page and the notification after a restart** say who unlocked its disk and when. *Disk unlock* says that the provider of a rented Tang server could unlock the disks too.
- **A careful update and `check`** ask a master with Docker too, and say when no name could be asked. *Errors only* leaves out lines of success. The job list is there after a restart of the control service.
- **Recovery plan and Compliance** count a rented node as standing at its hosting provider, not at your site.
- **Removing a machine** sets the keys of its onion services aside with its other secrets.
- **A full disk:** the runbook removes the old images of the machine's apps only, never an image of something else on it.
- **Sync** names a controller that was removed on one side and is a controller again after the merge.
- **`control former --remove`** asks before it ends a name that a desktop still uses (`--yes`: no question).
- **Lock** on the control page waits for a desktop's report that is on its way; no signing key stays open in memory.

## 2.420.1 — OS update of a master in RAM: Tang check and way back

- **OS update of a master in RAM:** a master with a Tang server was taken for not well after its new image had started, and the update stopped there. The Tang server is asked behind its gate now, also after an ordinary reboot.
- **Several Tang servers on one machine** are each asked after its reboot. With two or more, none was.
- **The way back is checked first:** *Update network* looks whether the provider still has the image the master runs from, and says so when there is none. In a maintenance window the change is not started then.
- An app that was not well before the change is not counted against the new image. A master whose VPN server or Pi-hole is not well gets no new image.

## 2.420.0 — Roles on the control page, signed answers for desktops, OS updates for a master in RAM

- **Roles:** an account in the group `operators` starts jobs and updates on the control page and in Kiwi, and changes no settings and no accounts; one in `viewers` only reads. Neither sees secrets. The role is under the account's ⋮, and people are shown only what their role may do. `GET /api/me` says what one may do.
- **Controllers have their person's role.** A shared controller is an operator at most, unless an admin turns on *Admin here* for it. Only admins' controllers, the control node and the recovery key open the secret store.
- **A role that ends takes with it** the admin's open controller invites and waiting jobs. The controllers of a deleted account belong to nobody.
- **The last admin:** the network password logs in whenever no admin account could, also with *emergency only* on.
- **Phones:** an admin decides per phone whether its person may change full or split tunnel; off unless turned on.
- **The control node signs its answers to desktops with a key pair of its own.** Only the control node can use the private half, and a controller cannot put another pair in place. Desktops enrolled before this release need a new enrolment code.
- **A master in RAM gets its newer OS image** with *Update network* and in its maintenance window, one master after the other: made on the control node, uploaded to the provider, and back to the image before when the new one does not start.
- **New recovery key** from a controller: the control node puts it in place, with the network password. After a password change that was cut off, the recovery key opens the control node again.
- **The proxy's log has no queries** (reverse-proxy 1.5.8): a password's reset link or a share's token is not in there any more.
- **Kiwi Server:** the switches in the rows of NBDE, Controllers and an account's groups work again.
- **Audit log:** each time a secret is shown or downloaded, with the account's name.
- **Secret store:** saving it no longer stops when another job writes a secret at the same moment.

## 2.419.0 — Access that ends with a person, machine keys that rotate, a restore that loses nothing

- **When a person leaves:** *Disable*, *Delete* and *Offboard* end their access in Nextcloud, Forgejo, Immich, Paperless and Vaultwarden at once. Their files stay.
- **The machines' WireGuard keys can be rotated** (*Rotate keys*, `kiwi-server rotate NETWORK machine-key`): each machine makes its new key itself, and the old one works until its master heard the new one. A machine that missed two rotations of the service secrets takes the third.
- **Restore:** a control node restored from an older network backup keeps what controllers added since, and the differences are named. The backup's date and controllers are shown before *Publish network*, and removed controllers can be left out.
- **Sync:** a folder put back to an older copy, and a sync that was cut off, no longer remove anything without a word.
- **Kernel stuck** is a fault of a machine now: a CPU that hangs in the kernel turns it red, with *Reboot* beside it.
- **A managed desktop's watch** uses under 0.5 % of a core at rest (it was 3 to 5 %), and two VPN connections of one name no longer make it reconnect without end.
- **A second master with a linked network** answers a name with one address.

## 2.418.0 — One address per device, public accounts, app passwords that follow a rotation

- **One address per machine and device:** a machine, a desktop and a phone have one VPN address on both masters, and every name has one answer everywhere. Machines at one site talk directly. A phone that moves between two masters keeps its connections and its name server. A machine that waits at boot has a name (`lime-boot`) instead of a port; the unlock kit and `GET /api/devices/NAME` say so (`boot` replaces `tunnels`). **A network is set up anew for it.**
- **A new node is on the VPN by the mesh app;** the VPN client is there for the apps that need it. Plain WireGuard is the VPN server's default, `wg_easy: true` brings wg-easy.
- **Every app can go through the VPN** (`through_vpn`): what it opens on the Internet leaves through the machine's VPN client, or not at all.
- **Public accounts:** people from outside have accounts of their own (the new app *Public accounts*), with sections on the Accounts page and in Kiwi Server, and `kiwi-server accounts --public`. The network's own accounts stay on the VPN.
- **Accounts by their id:** Nextcloud knows people by their account's id, so a renamed account keeps its files and a new account with an old name starts empty. *Erase everywhere* and the export go by the id in Nextcloud, Forgejo, Immich and Paperless. What cannot be told to be theirs is shown, not ticked and not exported.
- **Accounts, a name that was in use before:** creating or importing an account says when a deleted one had its name. The sign-up page gives such a name to nobody, and *Erase everywhere* frees it.
- **People change their own display name** at `https://<accounts name>/display-name`.
- **Rotate the service secrets changes the apps' passwords too:** the admin's in Nextcloud, Immich and Paperless while it is the generated one, Talk's secrets and Firefox Sync's database. A password you gave an admin yourself stays.
- **Keys of the secret store:** when both sides changed who opens it, a sync makes the two lists one, key by key. It asks only when both gave one name another key. `control push` and `control pull` over SSH keep what another controller pushed in between.
- **A first sync loses nothing:** a controller's first sync with a control node or a folder keeps everything of both copies and names what only one had. An answer to *Which side counts?* counts for what differs only; devices and settings that only one side has stay. A network with a synced folder and a control node no longer loses a change that went to the folder first.
- **A push that removes the last linked network** no longer stops the control node's jobs.
- **`kiwi-server secrets remove`** no longer removes the recovery key, nor the network password's key while there is a control node.
- **Linked networks, a rotated CA:** the control nodes of two linked networks tell each other over the link: the new CA, and the certificates each signed for the other's machines. Finishing the rotation waits for them; *Skip* leaves one out. No new link file.
- **A master in RAM says how old its OS image is:** its page, Kiwi Server and `status` name the image and its age, and warn when a newer one has been out for two weeks. Compliance counts OS updates that wait that long.

## 2.417.0 — Logins by person, a rotation that loses nothing, desktops that look after themselves

- **SSH logins by person.** The audit log records who logged in to a machine by SSH and which programs they ran there with `sudo`. Every new network gets an SSH CA at its first run. kiwi-server logs in with a one-day certificate that names the controller, and `kiwi-server ssh <network> <machine>` opens a shell named the same way. The control node's own logins are left out.
- **Rotate the service secrets no longer cuts off desktops:** a desktop has a signing key of its own, made when it is enrolled, and a new seed does not touch it. Each takes a new LUKS password while it is on, however long it was off, and the page shows the one that opens its disk at any moment. Data disks, game servers' passwords, onion addresses and the virtual IP's password keep their value. The page names the desktops that have not taken theirs.
- **A new seed loses nothing:** a machine that was skipped in one rotation takes the next one; an app that is switched off, a data disk that is away and a desktop that is removed keep their passwords in the secret store; a password changed halfway is tried again; *Rotate* pressed twice makes one new seed. Every seed from before stays in the secret store, set aside with its date.
- **Offboarding:** *Service secrets* is done only when every machine and every app has the new ones; what kept its value is named, on *Rotate keys* too, with **Retry**. A spare control node that takes over during a rotation goes on with the offboarding.
- **A new recovery key opens the network's data at once.** Before, it did only after the next change of a setting. The spare control node drops what the old key opened.
- **A change of who opens the secret store reaches every copy:** a sync encrypts the store for the merged list, also when no secret changed.
- **Desktops, full or split tunnel:** an admin sets it for each managed desktop, and whether its person may change it.
- **Desktops, the kill switch looks after itself:** a managed desktop's agent installs kiwi-killswitch from its signed release and updates one that is too old. It puts the kill switch's file and the VPN connection back when they were changed or lost, starts a kill switch that was stopped, and runs no Tailscale there. *Enforce again* does it from the page. The page says when the kill switch refused the network's file, why, and when there is none.
- **Desktops, two masters:** the Internet moves to the other master 6 to 7 seconds after a master is gone. A gateway stands in for the VPN only on a LAN the agent has checked, again every 20 seconds.
- **Desktops, limits:** *Overview* says when the network has more gateways, machines on one moving address, subnets or DNS servers than the kill switch on its desktops takes.
- **Desktops, IPv6:** with a full tunnel and without kiwi-killswitch no IPv6 traffic leaves beside the VPN.
- **Backups and Recovery in plainer words:** what is late, what is lost and what to do. *Restore…* is a button of its own at each machine. The steps for a lost site no longer promise data of a machine without backups, and no longer reinstall the machines of another site. An offsite copy that is late is reported.
- **Compliance counts what was seen:** a backup, an offsite copy or a restore test that is only set up is "no evidence" until a status check saw it.
- **An app that stays down because its restore broke off** says so on Home and with its machine's backups, with *Restore again* and *Start anyway*.
- **Restarts:** a restart of several machines says for each who unlocked its disk. After its own start the control node asks its machines first and lists nothing as open before they have reported. Open pages say when the control node restarts on purpose, by whom, and load again when it is back.
- **The control page can change its name without losing anyone:** machines report to the address before until the new one takes their reports, the page is served at its former names until each desktop reported at the new one, and desktops move over by themselves. An apply says that the address changes.
- **The spare control node:** a control node that was replaced refuses every read and change over the API by name and says where the control node is. During an update the spare does not take over data of a newer release that it cannot read; it says which machine to update.
- **A word after every action,** once, on the page and in Kiwi Server: what came of it, or why it was not done.
- **Times** on the control page, in the app and on the command line are in the network's time zone. The control node showed some in UTC and reported a sleeping machine as unreachable for the hour between.
- **A setting saved while the list of machines is worked out** is no longer missing under *Not applied yet* for up to an hour.
- **Public apps on the VPN** (kiwi-modules 0.222.0): Paste, Paperless and BTCPay with a public name answer directly on the VPN, under a second name that follows the app's own access rule.
- **The reverse proxy takes a new address or certificate without a restart** (kiwi-stack 0.9.88), also while restarts wait for the update window. An apply on docker replaces only the containers that changed.
- **A machine that is not installed yet** no longer offers Reboot, Power off, Apply and Update. **Data disks:** the last one taken out of `mounts` leaves the machine's `/etc/fstab` and `/etc/crypttab` too.
- **The control service's unit names one exact release:** an update with no newer release restarts nothing.
- **Erase everywhere with Immich 4:** the person's shared albums go at once.
- **Docs:** proposals for IPv6, another VPN subnet or domain, read commands in one grammar, a security key for the secret store, and two accounts apps.

## 2.416.0 — A spare control node, jobs that wait their turn

- **A spare control node.** A second machine keeps the control node's data, encrypted, and says how old it is. It becomes the control node when a person says so: on its page, in Kiwi Server, on the command line or over the API. The one before becomes the spare when it comes back. Never two that act.
- **The control page has one address:** `https://control.<domain>`, without the machine's name. It stays when another machine is the control node.
- **Jobs wait in a queue** on the control node: in the order asked, yours before the ones it starts itself, past jobs on other machines. A waiting job says what it waits for, and *Stop* takes it out. A job's log is still there after the control service restarted, which is the end of every update.
- **Two masters, never both away.** Update network takes the second master only when the first is back (VPN server, names, its peers, its report). A restart or a power off of one waits for the other, 10 minutes at most.
- **One maintenance window for everything on a machine.** Where a network sets a window, the apps' weekly image update runs inside it (before: always Sunday 00:00). Two masters in use start theirs at least 30 minutes apart. A window moved to an earlier time no longer reboots a machine when the change arrives. A restart that waits for its window is no warning any more.
- **A backup before a new version** (kiwi-stack 0.9.87, kiwi-modules 0.221.0): an app is backed up before its new version starts. If that backup fails, the app keeps the version it has and the rest of the apply goes on. When nothing is newer there is no backup and no restart.
- **Reboot several machines at once:** tick them, or `kiwi-server machine restart NETWORK MACHINE MACHINE …`. One after the other, a master only while the other one is up, machines that wait for a LUKS password at the end, the control node last.
- **The audit log says who, not only which controller.** Under Controllers each phone or computer gets its person: an account of the network, *Shared* (a computer names whoever is logged in there) or nobody. New entries, jobs and planned restarts name the person, and the entry keeps the controller behind its ⓘ. Older entries stay as they are.
- **Roles, the rules:** every route and job of the control page has a rule for what a viewer, an operator and an admin may do. Nothing changes yet: every login is an admin's until the roles follow.
- **Texts for people** on the control page, in Kiwi Server and in Kiwi: titles of at most three words, no cut sentences, no file names or setting keys. After an action one sentence says what was done, or why it was not.
- **One name for each place** on the page, in Kiwi Server, on the command line and in the docs: *Disk unlock* (was NBDE), *Overview*, *Network settings*, *Activity*, *Recovery plan*. Settings and buttons say what they do, and Find still knows the old words.
- **Command line:** each action has its own help (`kiwi-server secrets open --help`), a command shows only the common options it reads, and bash completion offers the actions. `--dry-run` says what a command would do and changes nothing, now also on `apply`, `update`, `remove`, `next`, `move`, `switchover`, `firmware`, `netboot`, `vps` and `accounts`. `kiwi-server device list` shows the devices on the VPN.
- **Backups:** a move, a backup and a restore wait up to 15 minutes for a backup that runs on the machine, instead of failing. After an app moved, its old backups age out with the new ones. A backup server's page tells its own backups from those it stores for others.
- **The offsite copy keeps its history through a power cut.** A backup store that was put aside and whose move finished without being noted ended, two nights later, with the new store over the old one: the old history could not be opened any more, and the run said it went well. Cut at every step of that move, the old store stays whole now.
- **A user name stays with its person.** Only admins change it; everyone changes their own display name. Nextcloud knows people by the user name: whoever took a name somebody else had given up opened that person's files. `self_rename` brings the old way back.
- **TURN with expiring logins:** the master's `turn` app and a hub share one secret; before, the login was fixed. `turn.username` and `turn.password` are gone: remove both from the master's `turn:` block in the fleet file; a login of your own becomes `turn.secret`.
- **An apply that changes nothing leaves a machine alone:** no SELinux build and no sshd reload on a Fedora CoreOS machine with a moved SSH port (16 seconds on a small master), no restart of the machine agent's timer, no restart of systemd-resolved, no restart of a container whose image only has another name.
- **Machines and desktops ask a master whether it is stopping only when it does not answer a ping.** With two masters in use every machine asked every 10 seconds, about 48 MB of Pi-hole log per machine on each master.
- **Old images go** after an update that ended well: only those of the stack's own repositories, and never the one before. A control node held 80 images of its control service, 6.5 GB of them unused.
- **The control node's own update** puts the image before back under the name its unit starts, when the new one does not answer.
- **A machine that moved to another site** gets its new resolver and Tang server address within minutes, not with the next job.
- **Security:** with `names: service`, Portainer's login page was open to VPN groups without the admin pages; it is closed to them. The control page no longer serves the list of its routes (`/openapi.json`) without a login. *Open in Kiwi app* names the app on Android, so no other app can take a phone's join code (Kiwi 0.1.344 or newer).
- **Kiwi Server:** the action *invites* opens Controllers again instead of failing. Four pictures on its page in Kiwi Apps.

## 2.415.0 — Updates people do not notice

- **Back within a second after a restart** (kiwi-modules 0.218.0): each container keeps its hardware address. The machine and the containers beside it went on sending to the old one for 25 to 45 seconds after every restart of the proxy, of a VPN server or of an app. Every container restarts once with this release.
- **With one of two masters away,** a node and its containers ask the other master for the network's names (kiwi-modules 0.218.0). A page opened by name on a node failed for 5.7 seconds before when a master went down for an update, and not at all now.
- **A master that stops on purpose says so first** (kiwi-stack 0.9.85, with two masters in use): its names lead to the other master 35 seconds before an update or a restart takes it down, and desktops move their Internet in that time (desktop agent 35). Until now everyone waited until it had not answered for 15 seconds.
- **Never both masters down:** an apply of the network leaves the second master alone while the first one is away or not well. Apply it by itself to do it all the same.
- **An update of the network no longer restarts parts that did not change:** the control node forgot at its own restart which machines ask the network's DNS servers for names. The update that follows wrote every container without them and the next one with them again, and Nextcloud, Accounts and the proxy restarted each time.
- **A machine without a TPM 2.0** can be set to install without disk encryption where people are: *Disk encryption* under its settings, Next install. The installer named a line of the network file. Its secrets still need a yes of their own.
- **A machine that is not installed yet** was listed as "not encrypted", though its install media encrypt the disk.

## 2.414.0 — Release images, backups that say what they lack

- **kiwi-stack 0.9.84, weekly image update emptied means never:** a machine that had its timer went on updating every week.
- **Desktops get this release's and 2.413.0's fixes of their agent** (agent 34): 2.413.0 changed it without a new number, so no desktop fetched it.
- **Desktops, a new VPN profile** is put in beside the one in use, and only then the old one goes. The old one went first, and when the new one could not be imported the computer was left without its VPN.
- **The control node's image holds releases only:** `kiwi-server-control:2`, which every control node follows, was pushed again with every merge, so a weekly update could bring code that was in no release. It is a release's now, and rebuilt every Saturday for the newest Debian packages; unreleased code is under `:main`.
- **A new router, or other name servers, reach machines with a fixed address:** only the address itself was compared, so a changed `gateway`, prefix or `dns` stayed in the settings and nothing said so. What does not work is put back by the machine.
- **Network backup:** what `backup.extra` names and is not there is said, when the backup is made and under Recovery; it was left out without a word. One larger than the control page takes (64 MB) says how it is restored.
- **Restoring a network** that was cut off, by a full disk or a power cut, goes on with the same command. It refused, for its own half-written files.
- **Install media that cannot encrypt the disk** say what helps: with too little memory they told people to switch the TPM on.
- **The control node's own machine, an apply that fails:** it counted as applied from the moment its apply started, and stayed so when that failed later. Now it counts as changed again, and its next apply is a whole one (the outside review of 20 Dec 2026).

## 2.413.0 — Install media with a key of their own

- **Joining, prepared and still off:** a new controller waits until a device that is already in allows it, with a fingerprint to compare on both screens. The same code used a second time shows as a second request beside the first. It is switched on once a Kiwi that knows it is out (docs/design/controllers.md).
- **Settings, a refused save** no longer forgets a password the secret store keeps, and a password the store did not take is not saved (it stayed in the fleet file while the page said saved). From the outside review of 20 Dec 2026.
- **Data disks:** one that is not there changes nothing in the boot configuration; before, the disks after it were gone from it at the next start, and their apps started on empty folders.
- **Desktops:** the disk the network unlocks is the one the system starts from, kept by its UUID; it was the first encrypted disk the system listed, which could be a stick. A join code that is too old no longer spends the good one on the install stick.
- **kiwi-modules 0.217.0:** the netboot node's alarm, a new machine's first contact through the control node's proxy, TURN bandwidth limits.
- **Install media no longer carry the machine's own key** (the security scan of 20 Dec 2026). Bare media (an ISO, a stick, a netboot install file) bring a key of their own; the machine trades it once for its own key at its first contact. A second use of the same media, media older than the ones the machine was installed with, or older than 400 days, are refused and said once: in the audit log, and a closed Kiwi tells it. So are media used while the machine runs. A stick in a drawer no longer opens the machine's secrets on the control node.
- **Netboot: somebody else may have a machine's install file.** When it is asked for again after it went, or by another device, the control node says so once (audit log, Kiwi). Needs the netboot node of kiwi-modules 0.217.0.

## 2.412.0 — Who unlocks, and one switch for each

- **A machine nobody opens is not restarted:** the control node sends LUKS passwords on its own LAN only. A machine behind another router counted as one it opens, so its maintenance window and *Update network* could restart it, and it waited for a person. It is asked now whether the control node can reach it at boot.
- **Times in a job's log** are the network's, not UTC.
- **NBDE, who unlocks:** one group for all that unlocks machines by itself, each with one switch for all of them: the control node, which sends waiting machines of its LAN their LUKS password, and the Tang servers. The page called machines that the control node unlocks "Manual". Off, all of them wait for a person from their next restart on; at once, without an apply. A Tang server that several machines use could not be switched at all until now; off, it stays off over a restart of its machine, and the control node does not step in for it.
- **Use this network** (Devices): a QR code for people who only use its services. Kiwi scans it and then trusts this network's CA and no other; without a camera, both show the same fingerprint to compare.
- **Notifications for a closed Kiwi:** an emergency nobody has taken, and what should not have happened: a new controller, a changed page password, five wrong passwords in a row, a refused unlock, another boot key, a restart nobody asked for (a power cut is one entry). Nothing that happens as planned, and not what you did yourself.

## 2.411.0 — Whole backups, a standby that is always whole

- **Warm standby, big databases:** an app stood still for as long as its whole database was read, every minute: 26 seconds of each with 1.8 GB. The database is read once while the app runs now, then again with it paused, for what changed in between. When the pause is long all the same, the next replica comes later (2 % of the time at most), and the machine's page says so.
- **Warm standby, always whole:** a copy of a database is made beside the replica and takes its place when all of it has come. Until now it was written into the replica: when the first machine failed in the middle of a copy, the replica was half old and half new.
- **Switchover:** the last copy is one made after the app stopped. One that had begun before could pass for it when the last one failed. The app's name follows it once it runs on the other machine, not before.
- **Warm standby on a disk of its own:** after a switchover it never got a replica again, because what the folder held could not be set aside. It is kept on that disk now, for 14 days, in `.kiwi-kept-…`.
- **Update network waits long enough:** for an app that is still starting or being restored it waits up to 30 minutes before the next machine, also for one without a site. It gave up after two minutes, or went on.
- **Stop means stop:** *Update network* stopped while the control node updated itself started the network's update all the same, twenty minutes later. Nothing follows now, and the page says so.
- **Who unlocked a machine:** an unlock from Kiwi is in the audit log and in the machine's history, with the time it happened and the way it took, also when the control node itself was the one that waited. A refused password is there, too.
- **Unlocked means unlocked:** a machine whose disk was just opened is shown as starting. Every page went on asking for its unlock until the next check.
- **A restart tells its whole story:** asked for, unlocked by whom, back. On the job's page, also after the control node's own restart, where the log was empty.
- **Backups, one point in time:** all parts of an app come from the same run. A folder that is suddenly empty, such as a disk that did not come up, is not backed up over what is there: the backup says so and fails for that app.
- **Restores:** one that breaks off leaves the app stopped until it is whole, and no backup is made of what is half there. Its machine's page says so.
- **Offsite copy:** what was deleted or overwritten is kept there for 30 days. When a store has shrunk to less than half, nothing is deleted there until somebody looked.
- **Accounts, fixed:** 2.410.0 told Immich that an admin is "admin" and "user" at once. The next apply sets it right.
- **A restart takes 90 seconds less** on machines with plain WireGuard: two services waited for each other at every shutdown.
- **Updates:** none without its backup on a machine that has the backup app. On a nearly full disk the running image stays until the new one can be had.
- kiwi-modules 0.216.1, kiwi-stack 0.9.83.
- **Retry:** a job keeps all it was asked for, and *Retry* runs the same again: a restore with its app and its snapshot, and "set up, never install" stays that. Until now Retry sent the machine's name only. Kiwi has it too, by the job's id.
- **Jobs:** `/run` with several machines took the last one alone, and `/api/jobs` cut a list to 50. Both run them all now, or refuse.
- **Security, linked networks:** a new link whose domain is a whole ending of the Internet (`com`, `kiwi`) says what that means: its DNS server answers your devices for every name that ends in it. A partner's CA for names of the Internet is no longer offered to your devices.
- **API:** each button of a place says what it is (`type`: page, download, copy, job, form); a job says whether it restarts the control node.

## 2.410.0 — What a security scan found

- **Security, control page:** what a request may send is counted while it arrives, in front of every route. Until now a stranger who reached the page could fill the control node's memory through the report, setup and join addresses.
- **Security, admins:** who is taken out of `admins`, disabled or deleted is logged out of the control page at once. Controller invites they made are void, too. Their login was good for up to 12 hours, long enough to add themselves as a controller. Changes made at the accounts directly are found within ten minutes.
- **Security, small ones:** the recovery key cannot be removed through the form's address any more. A change over `/api` with the page's login has to come from the page, not from another app under the same name. A controller's login test (`/api/controller/hello`) keeps nothing in memory and runs a few at a time. Without a login folder of its own (`XDG_RUNTIME_DIR`), the app runs its commands directly instead of through a socket in `/tmp`.
- **Security, linked networks:** the link's private key was in a script that every user of the master can read. It is in a file for root only now. If others can log in to your master, change the key afterwards: the VPN server's settings, Generated, Link secret; then send your partners the new card. The VPN server restarts once where a network is linked.
- **Security, access rules:** a VPN group that may not reach an app could still open the app's addresses with rules of their own (Vaultwarden's `/admin`, the hub's calendar). The same held for a linked network, and one an app is shared with reached its admin area.
- **Security, apps:** every app says how much may be sent to it. The paste app's limit counts by the visitor's real address. A flood of questions for a partner's names no longer takes a thread each on the master. Paperless' login for the accounts could end up in a unit file every user can read.
- **Security, Immich:** a new Immich has its admin from the start (the password is under Logins). Until now whoever opened it first became the admin. One you have already keeps its admin. Who is taken out of `admins` is no admin there any more from their next login.
- **Security, Nostr relay:** sealed notes to a member need no sign-in, and nothing counted them: one person could fill the relay's disk.
- **Fixed:** taking several machines off the waiting list took only the first. A job waiting for a machine was dropped once 500 newer ones existed. A network backup counted as downloaded although the download broke off. The command line took a busy control node for one that does not know it.

## 2.409.0 — Planned restarts are shown as planned

- **Planned restarts:** a machine that was restarted or switched off on purpose is shown as that, with who did it and when, and no longer as unreachable. The control node tells every open page and app before it restarts itself. A restart that takes longer than ten minutes is a fault, as before.
- **backup-server 1.5.3:** the offsite copy makes its folder at a WebDAV place itself. Without the folder, every copy failed.

## 2.408.0 — A lost VPN comes back by itself

- **VPN:** a machine whose VPN interface is gone, down or without its address sets it up again by itself, within about half a minute. Nobody could reach it to do that. To keep it off on purpose, stop `kn-mesh-watch` on the machine first.
- **Status:** with one service stopped, a machine's page lost everything else about it and said "no role has been applied here yet". It names the stopped service now.

## 2.407.2 — Update network goes on after the first machine

- **Update network:** it stopped with an error at a gateway or master when an ordinary machine was updated before it. Since 2.401.0. If it stops for you, update the control node's machine first, then run it again.

## 2.407.1 — A new Nextcloud has time to install itself

- **Nextcloud:** a new one has 15 minutes to install itself, and one that was updated to rebuild its database. After 90 seconds it counted as unhealthy: a machine's first apply failed although all went well, and an update could have gone back half way.
- **Computers:** Tang servers that cannot be reached no longer hold a computer's report for two minutes, nor its own updates.

## 2.407.0 — An unreadable key is not a missing one

- **Keys:** a key or password file that cannot be read, or is empty, is never replaced with a new one: the command stops and names the file. With the secret store closed, no SSH key is made beside it.
- **Rotate keys:** a rotation of the SSH keys or the service secrets that was cut off at its start goes on with the old ones kept. Before, starting it again could delete the only SSH key that opens the machines.
- **Setup:** an apply that runs while apps are being restored from the backup waits for that instead of reporting a failure.
- **Warm standby:** one that ends leaves no failed service behind.

## 2.406.0 — No backup and no password lost on the way

Ten findings of an outside review of the code, each reproduced or checked first, each with a test:

- **Offsite copy:** an empty folder in the backup store no longer deletes that machine's copy at the other place. A new backup server that got only some backups back asks for the rest.
- **Restore:** a database and its files come from one run. Nothing is restored under an app that still runs. A rebuilt machine whose backups are not there yet waits, instead of backing up its empty apps.
- **Move and switchover:** an app that does not stop is not copied. A switchover goes on only with a whole last copy, a move only with the backup made after the app stopped, whatever the clocks say. Otherwise everything stays as it was.
- **Setup:** a machine's new LUKS password is saved before its disk changes.
- **Updates with Docker:** a postponed update starts nothing.

## 2.405.0 — Nextcloud switches over; Auto-connect

- **Warm standby:** Nextcloud switches over to its warm standby with nothing lost (it was refused before). It keeps its database on a machine that never ran it, after a switchover; its containers start once instead of twice; both machines' agents wait while an app changes machines.
- **Auto-connect:** with two masters, a managed desktop's VPN stays on a master that answers, and trusts the home network only after a check. Needs kiwi-killswitch 0.4.1. On by default; a switch in the desktop's settings.
- **Games:** the game page shows each server's password. An Abiotic Factor server without one gets its own.
- **Backups:** an offsite copy on WebDAV tried end to end, and the 3-2-1 rule in the docs.

## 2.404.0 — Unlock from outside

- **Unlock from outside:** a machine waiting for its LUKS password at boot can be unlocked from Kiwi and the control page from anywhere, not only on its home network. Each master relays the machine's boot SSH through the VPN to the machines allowed to unlock it; only their keys get in, only while the machine waits.
- **Watch:** `GET /api/watch?device=NAME` also says which master the device should use next (`vpn_next`).
- **Backups:** after a restore, Nextcloud rescans its files (kiwi-modules 0.206.0).

## 2.403.0 — The AI model kept loaded; the control node's name on both masters

- **Local AI:** the chosen model is kept loaded and comes back after every start; Model and Load on a machine's Services tab, in Kiwi Server and in Kiwi.
- **Two masters:** the control node's name answers through either master.

## 2.402.0 — Machines ask for names

- **Names asked (step 3):** machines ask for the network's names (their own DNS, the site's gateway, then the masters) instead of a fixed copy, so with two masters a name answers through whichever master is up.

## 2.401.0 — DNS servers answer from the zone

- **Names asked (step 3):** a master's Pi-hole and a gateway's DNS answer the network's names from the zone their agent holds, each master in its own VPN subnet, a gateway its site's LAN addresses; a machine without the zone stays as it was.

## 2.400.0 — Two masters: access from both

- **Two masters:** the control page and admin areas let in from each master's VPN subnet; a VPN group's limits hold on both.

## 2.399.0 — No VPN client beside the mesh app

- **Two masters:** a node with the mesh app runs no VPN client beside it (only for an app that sends its traffic out through one: downloader, BTCPay); the two had the same WireGuard key.

## 2.398.0 — Everything onto a second master

- **A second master in use:** `kiwi-server masters FLEET NAME --places` (and the control node) gives every machine, desktop and device its place there, with the key it has.

## 2.397.0 — A second master in use; Firefox policy on managed desktops

- **A standby master made a second master in use:** `kiwi-server masters FLEET NAME --in-use` (and the control node's API) gives it its own VPN subnet and VPN server; it lists what to do next.
- **Managed desktops:** Firefox sends nothing to Mozilla and takes only the admins' extensions (machine agent 31).

## 2.396.0 — Plain WireGuard for new networks, the kit's About, quiet game servers

- **New networks run plain WireGuard** on their master (no wg-easy); adding or removing a device is no change to apply on the master.
- **Kiwi Server's About** is the kit's, as in every Kiwi app (developer, kiwi-icons credit).
- **Game servers:** only people at home or on the VPN wake a sleeping one; the Internet's scanners no longer do.
- **SCIM:** accounts it makes get no reset link nobody reads; a drill tries it against a network's real accounts app.

## 2.395.0 — SCIM, quiet logs, gateway tunnels

- **SCIM 2.0** for Entra ID, Okta and HR tools: they create, change and remove people through their own on-premises agent; Accounts ⋮ → SCIM token….
- **Quiet logs, listed:** two known noise lines (setroubleshoot, systemd-ssh-generator) are silenced by narrow filters; a machine's Details show what is silenced.
- **Gateways:** a LAN host's own tunnel reaches the masters (a desktop's kill switch on a gateway's LAN); a gateway set up by its preset alone is in desktops' kill switch policy.
- **Drill:** machine-over-vpn takes a preset, apps, a LAN and a site.

## 2.394.0 — notifications, sites, VPN groups, old data

- **Unlock notifications** on the control page (the browser's, asked once) and in Kiwi Server (the desktop's), once per wait.
- **Sites follow where a machine reports from:** Wake-on-LAN, LAN unlock, runbook site rules and backup checks use it; a quiet "Reports from office" row with **Take office**.
- **VPN group change** for a device or a desktop (its ⋮ → VPN group…; a desktop's Settings).
- **Old data of a moved app** goes after 30 days (Defaults: Moved app data), announced 3 days before.
- **New networks:** stack networks in 198.18.0.0/15 instead of public ranges.

## 2.393.0 — unlock watch, keep on the node, site words

- **Unlock notifications:** a controller gets a read-only watch token (POST/GET/DELETE `/api/watch`) that lists the machines waiting for their unlock; Kiwi notifies with it even while locked.
- **secrets keep / forget** go to the control node when the network has one.
- **First run:** controllers reach the control node from the home network while the VPN is down.
- **Wording for organisations:** site, office, branch.
- The control page no longer shows the unmasked role script (Inspect shows it masked); Kiwi Server drops the extra ⚙.

## 2.392.0 — CSV import, installs through the cache

- **Import CSV** under Accounts ⋮, on the control page and in Kiwi Server, and as `kiwi-server accounts NETWORK import FILE`: columns name, display name, groups; each new person's reset link shown once; one wrong line imports nothing. A CSV from Active Directory: PowerShell recipe in the docs.
- **Debian installs** at a site with the package cache take their packages through it while it answers, else straight from the mirror.
- **Machine agent 30:** new role rules load into the running fapolicyd, without a restart.
- Shorter texts in the CLI help and the docs, kept so by CI.

## 2.391.0 — desktop roles

- **Desktop roles** on a managed desktop: people (the login groups) have no terminal and run no programs or scripts of their own, **Tech** (a new switch on each account) gets a terminal, their scripts and KVM, admins everything. The machine agent (29) sets it with fapolicyd by group and polkit; the phoenix image brings fapolicyd. No sudo for anyone but admins, as before.
- **First run for organisations:** the Accounts app on the first machine that keeps files, and your own admin account, made once that machine is set up (Controllers → Admins, Set password).
- Account login for the control page connects the control page again (it connected Forgejo: "does not run git").

## 2.390.0 — admins by name

- **Admins:** each admin logs in to the control page with their own account and its second factor; Controllers lists them with their last login (Add admin, Remove), and the audit log names them. **Network password · Emergency only**: then it logs in only while the secret store is closed or the accounts are down. Kiwi Server shows the same (`kiwi-server control admins`).
- **Shorter words everywhere:** headlines and buttons in three words at most, sublines and ⓘ texts as facts; tests keep it so, in the page, Kiwi Server and the page templates.
- Unlock disk for a machine at another site says after 30 s that its boot system is unreachable from the control node, and what unlocks it; `unlock --address` takes a boot key on record under the machine's name.

## 2.389.1 — the right LUKS password at once

- **The page shows the right LUKS password right after New LUKS password**: a desktop's machine agent (28) works out which password its disk takes before its first report. With 2.389.0 a freshly updated agent said nothing of it in that report, and the page showed the new password while the disk still took the old one (found on a managed desktop on the test network).

## 2.389.0 — a desktop's own LUKS password

- **A desktop gets its own LUKS password**: a desktop added under the name of a removed one no longer gets that one's password (it came from the name alone). **New LUKS password…** is in a desktop's ⋮ too (`kiwi-server rotate NETWORK luks DESKTOP`): its machine agent (27) adds the new one with the one its disk has, checks it and takes the old one off; the Clevis binding stays. Until its next report its page shows the password that still opens it.
- Opening a machine whose Tang servers this computer cannot reach (its NBDE switch off, or Tang servers at another site) says so in one plain line instead of a warning cut off in mid-word. The NBDE switch on a Debian control node is proven on kiwi2 (`tests/drills/nbde-switch.py`).

## 2.388.0 — a person's data from Forgejo and XMPP

- **Download their data takes Forgejo and XMPP too**: their repositories with their wikis, and those of the organisations they own alone (`repositories.tar`, streamed into the encrypted file); for each XMPP address, their contacts, vCard, rooms, when they were last seen and how many messages wait. Not in it, and the README says so: their Forgejo issues and comments in other people's repositories, and their chat history. Tried against a real Forgejo 17 and the module's ejabberd.
- For the passwords app the README now says how its data comes out: it is encrypted end to end, so only the person can export it (in the app: Tools, Export vault).

## 2.387.0 — a person's data from Nextcloud, Immich and Paperless

- **Download their data takes the apps' data** (`kiwi-server accounts NETWORK export NAME`): besides their account, sign-up request and audit lines, now their Nextcloud (details, each calendar as an .ics, each address book as a .vcf, their files with older versions and trash), their Immich (each photo's and video's record with EXIF, albums, people, faces, tags, shared links, partners, the originals with their sidecars) and their Paperless (each document's record with tags, notes and text, the documents as they came and as archived). Large files go straight from the machine into the AES-256 zip, so their names are encrypted too and nothing large sits in memory; the room is checked first. Tried against a real Nextcloud, Immich and Paperless.
- **Restart now and Try again say why** an order for a machine's agent could not be given, on the machine's page and in Kiwi (as `error` in the page's data).

## 2.386.0 — an update no longer waits at a disk the control node opens

- **An update no longer waits at a disk the control node opens.** *Update network* restarts a machine for its system update when the control node opens its disk by itself (its LUKS password over SSH, or a Tang server forwarded to it). The control node's watch, which opens it, waited for the update's lock, and the update waited for the machine: kiwi2's second master sat at its LUKS prompt for 11 minutes on 17 Dec. The watch no longer waits for a job: such a machine gets *Unlock disk* beside the update, once per restart.

## 2.385.0 — Debian time servers with NTS, newer Forgejo and registry

- **Debian time servers with NTS** (kiwi-stack 0.9.73): a Debian or Armbian master, or a machine that serves the time itself, gets chrony in place of systemd-timesyncd, so it asks PTB and Netnod with NTS as Fedora CoreOS and uCore do. Machines that ask the network's time servers keep what they have.
- **The right update window in a machine's settings:** where a Tang server's machine is a Fedora CoreOS or uCore whose disk only its LUKS password opens, the settings form named the wrong maintenance window; it now looks at the password on record.
- **First run on a starter that cannot find its own address:** the master question says up front that *No master yet* needs this machine's static IP address.
- kiwi-modules 0.194.0: **Forgejo 17** for the git module (tried on 15's data), **registry 3.1.4** for the LAN cache (serves what 2.8.3 cached), **Python 3.15** for the link DNS.
- A drill for a machine removed while it runs and a new one of its name (tests/drills/same-name.py).

## 2.384.0 — a removed machine's key opens nothing of the next one, time that proves itself

- **A removed machine or desktop holds nothing of the next one of its name.** The key with which a machine reports and fetches its settings and secrets came from its name alone: a machine removed, and still running, could read its successor's. Each removal now leaves a fresh mark for the name, from which the next one's key is made. A last report of the removed machine also no longer counts the new one as set up.
- **The control node knows machines added after it started by name.** It brings its own hosts file up to date from the network's zone; the Accounts page reached a newly added accounts server only after a restart.
- **The network's time from servers that prove who they are** (kiwi-stack 0.9.72): a master, and a machine that serves the time itself, ask PTB and Netnod first with NTS, where chrony runs. The public pool stays behind them.
- kiwi-modules 0.193.0: **BTCPay Server 2.5.0**, **Tika 3.4.0**, and a gateway switched back from `mesh` takes out the mesh rules.

## 2.383.0 — Install media that take no room, open ports, a new LUKS password

- **A control node makes the install media of uCore and Fedora CoreOS in a second and keeps them in 200 KB.** It kept the whole image of 939 MB in
  its memory, so one with 2 GB had room for one machine at a time. Now only what is the machine's own lies there; the rest is read from
  Fedora's public image while you download. What you get is the same file, byte for byte.
- A desktop's enrolment code made by hand no longer ends the one on its install media. Whichever is used first ends both.
- **Open ports, in a machine's settings**: for a service of your own on it, such as Home Assistant on a board you adopted. Its firewall keeps
  everything closed that is not one of its apps, and until now only switching the firewall off and on opened more. uCore's firewalld too.
- **The network map's lines are whole again**: the one along the top of each site was missing on wide screens, so a machine's line ended in the
  air. Captions stay inside their boxes, and no line runs through a site's name any more. Kiwi Server's map says the same words.
- **New LUKS password, for a machine whose password somebody was told** (its ⋮ menu, or `kiwi-server rotate NETWORK luks MACHINE`). The new one is
  kept before the disk changes and tried there; then the old one opens the disk no longer. It goes on running, and its Tang servers go on
  unlocking it. *LUKS password* in Kiwi Server shows the one-time one too, before a machine is set up.

## 2.382.0 — A firewall on every machine, and a VPN group's Internet is the Internet alone

- **A machine at another site: its setup step says what to do there.** At its first start the disk asks for a password, and the step shows it;
  the page said there was none. It no longer asks for an IP address that nobody at the other site has.
- **A new machine that gets a removed machine's VPN address is within reach.** The control node kept the old one's SSH host key and refused
  to log in. A removed machine's keys go with it now.
- **Docs: [An app of your own](docs/own-apps.md)**, from an empty folder to a running app. A test builds its example as it is written there.
  The [fleet file](docs/fleet.md) has a short page too; the long one is [in detail](docs/fleet-reference.md).
- **A machine that has not joined the VPN yet is a step, not a mistake**, also where the fleet file says nothing of its VPN config.
  `validate` named two settings nobody has to set.
- **A VPN group's Internet is the Internet alone** (kiwi-modules 0.191.0). A group that may reach nothing here still got to the master's own
  containers at their addresses, Portainer's page among them, and without an exit to the LAN of a master at home or a hosting
  provider's internal services. Groups that reach everything, with the admin services, keep both. No restart: the rules load by themselves.
- **A managed desktop's apps no longer hold up its first start.** It downloaded Firefox and LibreOffice before it had its VPN connection, so on
  a slow line nobody could log in for that long. Apps now install last, in a job of their own, and one that failed is tried again by itself.
- **Fedora CoreOS machines get a firewall too**, a master in RAM included: only SSH and the ports of their apps are open, as on
  Debian. CoreOS ships none, so everything that listened was open to the network it stands in. What listened there before stays open.
  The switch *Firewall* is in the settings of CoreOS and Armbian machines as well.
- **Newer images for nine apps, most of them for security** (kiwi-modules 0.192.0): 2FAuth 9.1, OpenCloud 9.3, Paperless 3.6.1, CoreDNS 1.15,
  restic 0.20, rest-server 0.15, rclone 1.76, coturn 4.19, certbot 5.12. Tried with data in them, a backup and a restore included.
- **A desktop's install media go by themselves once it has joined.** Their code works once, and they filled the control node's memory: the
  next machine's media ended in "No space left on device". Where there is no room, the message names whose media are in the way.
- A download of Fedora CoreOS that breaks off in the middle is tried again. It ended the making of install media.
- **`POST /api/settings` refuses a key it does not know.** A misspelt one was answered with 200 and saved nothing.

## 2.381.0 — A browser and an office on new managed desktops, Restart for several, Kanidm 1.12.4

- **A new managed desktop starts with Firefox and LibreOffice.** The image brings a file manager and a store that its people may not use, but no
  browser to open your services with. Its settings change the list.
- **Install over VPN works for a desktop that is installed anew.** Its old system was still reporting while the new install media were made, and
  the control node took that for the new one: the one-time key was gone before the stick was used. A desktop now names the key it came in with.
- **A managed desktop knows its people as soon as it has joined.** It took two to three minutes until the login screen took them.
- **Kanidm 1.12.4** (kiwi-modules 0.190.0). It closes a hole rated high that no machine or desktop set up by kiwi-server was open to.
- **Restart for several desktops at once**: tick them under *Machines*. Managed desktops restart; whoever is logged in has five minutes to save.

## 2.380.0 — Install over VPN for desktops, and one-time VPN keys that reach nothing

- **Install over VPN for desktops**: for a person who works from home, where no machine of the network stands. The install media carry a
  one-time VPN key in the desktop's own VPN group. It is deleted once the desktop has its own connection, or after 14 days.
- **A machine's one-time VPN key reaches nothing.** It was in no group, so until the machine's first apply it reached everything on the VPN,
  and with it whoever found the stick. Now it is in the group that reaches nothing; only the control node gets through to it
  (kiwi-modules 0.189.0).
- **A desktop whose system has no place for the network's CA says so** on its page and in its journal. It was passed over without a word.
- **Kiwi Server's sync messages name its buttons**, not commands to type.

## 2.379.0 — Apps and Restart for managed desktops, example setups for organisations

More for managed desktops, and shorter docs for organisations.

- **Apps in a managed desktop's settings**: tick Firefox, LibreOffice, Thunderbird and others, or name any app of Flathub. They are installed
  for everyone on it, and uninstalled when you take them off.
- **Restart for a managed desktop**: a new system image starts with it. Whoever is logged in sees a notice and has five minutes to save.
- **A desktop's disk can unlock with a Tang server on the master**, at its public address, as machines do. Where a desktop could not reach a
  Tang server at boot, its settings say so.
- **Home says which change waits for its maintenance window, or failed**, with the button, in Kiwi too. Until now only the page did.
- **A network update no longer stops over an apply that went well.** When a machine's apply was a blink slower to start than kiwi-server was to
  look, it was called "restarted before it was through", and the machines after it were left out.
- **Making install media survives a short outage**: half a minute of no answer from a download server or the DNS, not seven seconds.
- **Example setups rewritten**: four networks with pictures, from one office to two organisations that share a service. *Other ways to start*
  is one short page; the details and the tables have pages of their own.

## 2.378.0 — Managed desktops work from the stick to Nextcloud

Managed desktops work from the stick to Nextcloud: one was installed, joined, used, updated and rolled back on a test network for the first
time, and what stood in the way is fixed.

- **People log in at the login screen with their network account.** SELinux refused the login screen the accounts' service, without a word
  in any log.
- **The desktop starts with its login screen**, not with a text console: the installer had switched it to text starts.
- **Firefox trusts the network's certificates**, also as a Flatpak. Every service was "Not secure" in it.
- **Nextcloud's *Login with accounts* works with Nextcloud 35**, which refused to ask a server at a private address (kiwi-modules 0.188.0).
- **A desktop joins at a site whose router does not know the network's names**: it asks the control node at its LAN address too.
- **Access rules load while the VPN runs.** A machine added to the network was out of reach for every group without *everything* until the
  master's maintenance window, because its VPN server had to restart for it (kiwi-modules 0.188.0).
- **A machine installed over the VPN stays within reach** after its first setup: *Accounts*, *Logins* and the next apply found no address
  they trusted.
- **Add says when a managed desktop lacks its accounts**, before the form: on the page, in Kiwi Server and in the API (`missing`).
- **Install media for all six Phoenix Desktop images**: with NVIDIA's driver, and for the ThinkPads T14 and P14s (AMD).
- New page *Managed desktops* in the docs.

## 2.377.0 — DIN SPEC 27076 in Compliance, and docs that speak to organisations

- **DIN SPEC 27076 (CyberRisikoCheck) in Compliance**: twelve of its 27 points are technical, and the network answers them; the fifteen about
  people are listed as that. *Documents for audits* has a sheet with all of them. New page *For companies* in the docs.
- **Compliance has three more checks**: the network's firewall (one door from the Internet, and the access rules behind it), a firewall on each
  machine as a second layer (Fedora CoreOS comes without one and is named), and whether the way in from outside is encrypted.
- **First run: the VPN providers stand under a heading of their own**, below the two ways that need no account. Eleven choices in a row were
  too many for a first network.
- Page texts no longer name keys of the network's file that the page has no field for.
- **The short docs pages speak to organisations**: sites, offices, branch offices and partners in the examples, where they spoke of a home,
  parents and friends. The software's own labels are unchanged.

## 2.376.0 — Docs written for users

- **Docs written for users**: *The control page*, *Add a phone or PC*, *Accounts for people*, *Status page and notifications* and *Using your
  network* are short pages, one per task, with the words on the buttons. The long page about the control node is now *The control node in
  detail*, for developers, with the API.
- **Short pages for *Machines*, *The network*, *Backups*, *Recovery*, *Security* and *Kiwi Server* too**, 300 to 740 words each. What the long
  ones said is kept as *… in detail*, with every command and setting.
- **Kiwi's *Controllers* says who the phone is**: logged in with its controller key. It said "logged in with the control page password", with a
  *Log out* that did nothing for it.
- **Guides for single apps**: *Open a service to the Internet*, *Your own messenger*, *Game servers*, *Your own AI*.
- **A Tang server switched off is named as that** in a machine's status, not among the running ones (kiwi-stack 0.9.71).
- **Bluefin is called Bluefin Classic** where a desktop's install media are made, as its project calls it since December.

## 2.375.0 — Docs for users: an index by task and a list of all apps

- **The documentation is sorted by what you want to do**, with a new page **Apps**: all 37, what each does and where it runs. It is written from the modules themselves and cannot go out of date. The design papers have an index of their own; kiwi-network.eu will not show them any more.
- **The link to how a module source of your own is made** leads to the module reference.

## 2.374.0 — NBDE sets up the Tang servers for networks that exist, and says which password a power cut needs

- **A Flatpak of Kiwi Server**, built and tried for every change of it (`packaging/flatpak/`); not published yet.
- **Install media without programs for them.** On a computer that has neither podman nor the programs (a Flatpak, a fresh one), *Make install
  media* has the network's control node make them and fetches them, checked (`kiwi-server build --on-node` asks for it). It asked to build
  tools before, which needs podman.
- **NBDE: *Set up* for networks that exist.** Where machines wait for their LUKS password at boot and a Tang server at home could unlock
  them, NBDE says which ones and sets it up with one button, as new networks have it since 2.373.0 (`kiwi-server unlock FLEET --tang`).
- **A removed machine's Tang servers go with it.** The machines it unlocked kept naming it ("Unlocked by nobody"), and no disk could be
  bound any more. They keep the Tang servers that are left; one that has none left is named, since it waits for its LUKS password again.
- **A machine whose adoption from the starter stick failed offers *Adopt it again*.** Its card said to make install media.
- **After a power cut: which machine waits for its LUKS password, and which follow.** NBDE and Recovery named two machines at home that
  unlock each other as a fault ("no machine that could unlock them is up"), and a network with one machine at home got two gaps in
  Recovery that nobody could close. They say now whose password is enough and who unlocks by themselves then.

## 2.373.0 — the Tang server at home unlocks the master, a second one the first machine

- **A rented master is unlocked by the Tang server at home**, as every other machine is: new networks and *Add a master* set it up so.
  Before, the control node sent it its LUKS password at every restart. The control node brings the Tang server to it at boot, and the
  machine that runs the Tang server does the same while the control node is away. The master is bound by itself as soon as the first
  machine at home runs. Networks that exist stay as they are.
- **The second machine at home runs a Tang server too.** It unlocks the first one, which waited for its LUKS password at every restart
  until now, and either of them unlocks the master. After a power cut that takes both, one LUKS password is still needed.
- **NBDE: every machine with Tang servers has its switch.** Automated unlocking can be turned off and on for one machine that shares its
  Tang servers with others; before, only a machine with a Tang server of its own had the switch.
- **A Tang server that cannot open a disk gives way to the LUKS password.** The control node brought a waiting machine its Tang server and
  stayed for good when the disk was not bound to it; after 90 seconds it sends the LUKS password now, where the boot system takes one.
- **The first machine at home brings the master its Tang server too while the control node is away.** Until now only machines that use a
  Tang server themselves did that.
- **A machine from an older starter stick joins while it installs its first system update.** Taking it in failed with "Transaction in
  progress"; it waits for the update now.

## 2.372.0 — a rented master restarts for its updates, a rebuilt control node keeps its network

- **A rebuilt control node keeps the network it got** (kiwi-modules 0.187.0). After a lost first machine its network came back from the
  newest network backup, and minutes later the machine's own restore put last night's copy over it: settings changed since went back,
  and the control node refused its own machine, because the lost one's SSH host keys had returned.
- **A master whose disk the control node opens restarts for its updates.** The control node sends it its LUKS password at boot, or brings
  it the Tang server that stands at home; its maintenance window did not know that and never restarted it. So in every network
  made by the first-run setup with a rented server, the system updates of the one machine on the Internet waited for a person. The
  control node says with every report that it is there for it, and the window restarts the master while it does (five minutes at
  most since the last word). Without a control node, or with `recovery: {unlock: false}`, it waits for you as before.

## 2.371.0 — a lost first machine can be replaced, every command starts in half the time

- **Every command starts in less than half the time** (0.18 s instead of 0.46 s here): the installer and the control image prepare
  Python's bytecode. Before, each command compiled the whole library again, in Kiwi Server, in a terminal and in every job of the
  control page.
- **After a lost first machine, the new one can take its place.** Once the network was restored on a machine from the starter
  stick, its page said "It sets itself up now" and nothing ran. Now it asks you to look at your machines and publish the restored network,
  and then offers **Set it up**: this machine gets the lost one's name, its apps and its data from the backups. Until you have
  published, the page makes no network backup by itself: an older one would have become the newest.
- **A lost backup server gets its backups back by itself** from its offsite copy, once it is installed anew, and then restores its own
  apps (kiwi-modules 0.186.0). In a network with a single machine at home, that copy is the only one left.
- **A new machine does not restart while you set it up.** A starter stick a few weeks old installs a system with an update waiting, and the
  machine restarted for it about three minutes after its first start, in the middle of the questions. Until a network gives it its own
  window, it restarts for updates at night only (02:00 to 04:00 UTC).
- A fixed address arrives on Fedora CoreOS and uCore with the next apply (kiwi-stack 0.9.70), and at the end of the first machine's own
  set-up: one that takes a lost machine's place answers at home under the address its name has.
- **Kiwi Server no longer stands still** where it waited for a command or built everything at once: *New network* opens at once and
  says that it looks at this computer, *Add a machine* opens its forms without a wait, and a machine's settings build the section you
  look at first.

## 2.370.0 — a lost first machine comes back, NBDE has its switch

- **Automated unlocking off for a machine with one Tang server** (NBDE): a machine whose only Tang server serves no other machine has its
  switch now, without a setting. Off: that Tang server is stopped at once, and the machine waits for you after a restart
  (*Unlock disk*, also in Kiwi). *Unlock window* lets it unlock itself for five minutes. A Tang server switched off no longer
  counts as down (kiwi-stack 0.9.69).
- **A lost first machine comes back without a file** (backlog 73): on a new machine, *Restore network…* takes the address of any other
  machine of the network, the recovery key and the control page's password, and fetches the newest network backup
  itself. Before, it asked for a file that lay on a machine nobody could log in to any more. Without the password the
  recovery key alone opens no door; *From a file* stays. Machines learn it with the first network backup after the next
  login to the control page. In a terminal: `kiwi-server restore --fetch ADDRESS`.
- **An apply outlives its connection** (backlog 69): it runs as a unit of its own on the machine. When it restarts the VPN it was asked
  over, or the line drops, it goes on, and the one who asked finds it again and shows the rest. Before, the role
  stopped at its next line of output, wherever it was.
- **Fedora CoreOS reboots for updates only while its Tang servers answer** (backlog 70), as every other machine does: with Tang
  servers its updates are staged by rpm-ostree and started by its maintenance window's own timer, not by Zincati.
- A Fedora CoreOS or uCore machine that stood alone first and got its Tang servers later reboots in its maintenance window
  again. It kept the mark "opens with its LUKS password only", and its OS updates waited for a person for good.
- **The LUKS password over SSH on Fedora CoreOS and uCore** (backlog 71): with *SSH in the initramfs* on, Kiwi and *Unlock disk* send it
  to a machine that waits at boot, as they do on Debian. It had to be typed at the machine's screen, the one machine
  at home most of all.

## 2.369.0 — no settings lost after an update, Compliance one law at a time

- **No change of the network's settings is lost any more when the control node's machine restarts.** Since 2.342.0 the open secret
  store outlives an update of the control page. The page that came after it did not know the network's file: what was
  saved on the page, in Kiwi or by a job stayed in memory, and the machine's next restart brought back the settings from
  before that update. What a controller synced to it was not taken in either, and a new password did not open the file. The
  first start of this release saves what is in memory; the file it replaces is kept on the control node.
- **Compliance, one law at a time**: a click on a law's number (NIS2 7/9) shows only what that law asks for, each with its article;
  once more shows all. On the control page and in Kiwi Server.
- Kiwi Server: the text of an ⓘ no longer opens highlighted. It can still be selected and copied.

## 2.368.0 — a first Nextcloud with all its apps, updates that always arrive

- **The first machine's apps reach the Internet from their first second**: until its set-up was through, the starter stick's page
  answered every HTTPS request of the machine's containers, whoever it was for. Pi-hole got no blocklist at first, and a
  Nextcloud without calendar, contacts and Office was the result.
- **A new Nextcloud has its apps, whenever the app store answers** (kiwi-modules 0.185.0): it asks the store once, in its first minute.
  When the store did not answer then, calendar, contacts, notes, tasks, Deck and Office were missing for good, and its push
  service started anew every fifteen seconds. Its installation waits for the store now, and what is missing is fetched
  later. An app its admin removed stays removed.
- **An update arrives on a machine where something is down** (kiwi-stack 0.9.67): *Update network* ended before the new images as
  soon as one container was not up, although a newer image may be what it needs. On the control node's own machine the job
  said "ok", and no new release ever reached it.
- **Back to the OS image before, when an OS update fails** (the runbook's `update-failed` with `do: roll-back`; Fedora CoreOS and
  uCore): apps that ran before the reboot into a new image and do not run in it send the machine back, once, and OS
  updates wait for a week. Its page says so. Nothing happens without the line.
- One container in a loop of restarts no longer fails every apply of its machine (kiwi-stack 0.9.68): it is named, and the
  apply goes on. One that the apply brought down still fails it.
- Ten more containers say whether they are well (kiwi-modules 0.184.0): Tor, the relay for calls, SFTP, Tika, BTCPay with its Bitcoin
  node and NBXplorer, the local AI and a linked network's DNS. An apply waits for them, and the pages show one that does not
  answer.

## 2.367.0 — every machine keeps its time, backups paired in one step

- **Every machine and every managed computer keeps its time.** A Debian or Armbian adopted as it runs may have no time
  service at all: it gets one, and its clock is right before the VPN starts (kiwi-stack 0.9.64). A managed computer's
  time service is switched on when it is off. A client whose clock is off says so on its row, "Clock 23 minutes ahead": its
  reports are refused then, and it was only "Away".
- **Back up to another machine in one step** (backlog 114): on *Backups*, a machine's ⋮ offers *Back up to lychee too*, and
  one without backups has it as a button. Both machines get the app they need and are brought up to date; before, it
  took the settings of two machines. `kiwi-server backups NETWORK MACHINE --to MACHINE` in a terminal, the job
  `backup-to` for Kiwi.
- **A master that restarts is back within two minutes.** The control node opens its disk; it looked for it only once the
  machine counted as silent, or at its next look ten minutes later, and the VPN was away that long. It looks every minute
  now for a machine that said it restarts. One that was up in between is opened again at once.
- A machine added as a backup server before any other machine backs up to it is set up (kiwi-stack 0.9.65): its empty list of
  users counted as a missing file, and its set-up stopped.
- **A machine or site added to the network keeps its name** (kiwi-stack 0.9.66): from the next apply on, Pi-hole forgot the
  names that had come since its start, and `https://backup.plum.home` was "no such name" until Pi-hole restarted. An
  apply brings lost names back.

## 2.366.0 — a first network that works from start to finish

- **The download of the starter stick always works**: for some minutes after every release the newest one had no stick yet,
  and the link in the docs answered 404. A release is the latest one only when its stick is there.
- **A first network cannot lock its maker out any more** (the first-use walk on real virtual machines, 15 December): *Set it
  up* of the first machine moves the control page onto the VPN. Until a device that may open it has connected there, its
  card puts that first and says what is missing. The first device of a network is suggested the group `devices`, which
  opens the admin pages (`family` has the apps only), and a controller's own phone goes there by itself. A device added
  before the master runs is refused in words instead of an SSH error.
- **Set it up needs one press**: a machine that waits for its LUKS password at its first start gets it, and its set-up
  follows by itself once its system answers (up to five minutes); before, a person had to press again.
- **The starter stick's screen always shows the setup code**: the redraw of the login screen could get lost, and "The page
  is starting" stayed for good. It is drawn a few times more. A name that a DNS server answers with no address (`::`,
  as ad blockers do) is no machine: a login went to the computer itself.
- **The control page opens by its name after it moved onto the VPN**: the master was set up before the first machine had its
  VPN address, so its DNS server did not know `control.NAME.home`, and nobody could open the page. *Set it up* has the
  master take the names first. While the machine sets itself up, Home says so instead of offering *Apply* for it.
- The control node logs in to its own machine after a start from the starter stick: its status stayed "no role applied
  yet", and it kept no copy of the network backup there. Networks made before mend themselves.
- The setup page takes the keyboard, the language and the time zone from the browser with one table, the one Kiwi has:
  Swedish, Danish, Czech and Slovenian got a keyboard that does not exist. A backup server that is not set up yet is
  not pruned.
- **A new Nextcloud installs itself again** (kiwi-modules 0.182.0): since kiwi-modules 0.11.0 its first installation failed
  and it restarted for ever. One that failed so starts over by itself. A Nextcloud that runs already was never affected.
- **The backup at another place works from the first night**: at an account without the folder yet, on a gateway, and at
  a server with a host certificate. What helper containers print (the outside account's password in a form that can be
  read back, accounts' reset links and client secrets) no longer lands in the machine's journal.
- **"This page opens on the VPN only"** is said in words instead of "403 Forbidden nginx" (kiwi-modules 0.181.0).
- Containers of your own on a gateway (Portainer, `podman run`) reach the Internet (kiwi-modules 0.183.0): their answers
  went into the VPN. Devices at home go through the VPN as before.
- **Adopting a machine that runs Debian works from the control page and Kiwi**: it stopped with "a password given once needs
  the kiwi-server launcher", on every control node. A wrong password is said as that, and the same machine can be tried
  again: its card offers *Adopt it*, not install media, which erase it.
- **A machine with a static IP address always has a DNS server**: its router, when none is set. One added later had none
  once its network was configured anew, and could not download its apps.
- *Backup* ticked for a new machine uses the network's backup server by itself. The control node's own machine takes new
  settings when no job runs: its restart cut a running job off.

## 2.365.0 — choose each machine's apps in the first run

- **The first-run setup lets you choose the apps** of each machine, in the page, Kiwi Server, the terminal and Kiwi: the
  preset's are ticked, every other app a machine at home can run is one tick away. Each app says in one short line what
  it does (kiwi-modules 0.180.0), here and in Add machine. `GET /api/setup?apps=1` gives Kiwi the
  picker, and `POST /api/setup/code` checks the setup code before the questions instead of after them.

## 2.364.0 — a guide to your first network, a firewall on Debian machines

- **Your first network, a guide, and what a newcomer stumbled over** (backlog 113): the first-run setup has a preset for
  one machine that does both, files and gateway (`cloud-gateway`), and asks where backups go: another machine at home,
  an outside provider (SFTP or WebDAV, encrypted before it leaves) or later. It then gives every machine its backups and
  a restore test every week. Kiwi asks on the phone what the first machine does. A backup server takes its own machine's
  backups too (it answered 401). `add` writes `disk: auto`, without which the next step made no install media. Recovery
  counts an offsite copy and no longer says that all is well while a machine has no backup. A VPN provider that does not
  answer is no longer called a fault of the fleet file. The guide: docs/first-network.md.
- **A firewall, an SSH guard and kernel settings on every Debian and Armbian machine** (backlog 35, the Roadmap's
  security baseline): an nftables table of its own (`inet kiwi`, input only, policy drop) opens SSH and exactly the
  ports its apps open (the same list kiwi-stack opens in firewalld on uCore), each rule named after its app, VRRP for
  `vip`, and trusts its container networks and the VPN that comes through them. Forwarding is not touched: published
  container ports, the gateway and the VPN client stay with podman, docker and the apps. New SSH connections are
  limited to 20 a minute from one address where the `fail2ban` app does not run. `/etc/sysctl.d/60-kiwi-baseline.conf`:
  loose reverse path filter, SYN cookies, no ICMP redirects taken or sent, no source routes, kernel addresses and
  log for root, protected links. A small step after every apply (the machine agent's too) writes and loads only what
  differs; new rules are checked with `nft -c` and rules that do not load leave the old ones; SSH stays open at every
  port sshd listens on; `kiwi-firewall.service` loads them at boot. `firewall: false` on a machine, or firewalld or
  ufw running there, takes the table away. A service of your own that listened when the firewall came on stays open; the
  apply names one that came later and is closed. uCore and CoreOS are not changed. Tried on two Debian
  machines of the test network (docs/design/debian-baseline.md).

## 2.363.0 — an update that failed shows on the page, errors in words

- **A container its update did not leave well is said on its machine** (backlog 101): kiwi-stack 0.9.63 notes a
  container that went back to its earlier version, one not well on its new version whose earlier version it keeps,
  and one that starts its earlier version at its next start; `status`, the control page and Kiwi Server now read
  those notes (at most 20, names and image names of plain characters only, the reason cut short) and show each as a
  problem of the machine, named by its part ("vault", not kn-vault), the image IDs only in its ⓘ. Each row has its
  main way on as a button (*Go back…*, *Try again…*, *Restart*), the others under its ⋮ (*Keep the new version…*,
  offered only while the container runs, *Restart*, *Log*); each asks first. They run `kiwi-server container NETWORK
  MACHINE NAME go-back` or `forget` (new), which calls `kiwi-stack update --go-back` or `--forget` on the machine,
  but only where that kiwi-stack knows them: an older one ran a whole update with those words, so it is not started
  and the machine is said to need *Update network* first. From the control page as a job in its audit log. A
  container that also reports unhealthy or is stopped has one row, not two (backlog 109): the note's words with how
  it is now, the worse level. The made-up network of the previews has one note of each kind (lychee, quince, lime).
- **podman's default network (10.88.0.0/16) is a range a LAN group keeps out of**, beside Docker's default bridge:
  `access`, the control page and Kiwi refuse a LAN group in it, and `validate` warns about one there from before.
- **The page and Kiwi say what failed in words, never with a command** (backlog 105): what a command the control
  node ran said when it failed reached the page as it was, the command it named too: `kiwi-server build …` under a
  machine's install media, `kiwi-server apply … --changed` after a move, `kiwi-server device remove … again` beside a
  device a master kept, `kiwi-server next` beside *Apply over IP address*, `kiwi-server secrets open`, … Now each of
  these errors (about sixty, in the command line and in the modules it uses) has the apps' words beside the command
  line's: the button that does it (*Make its install media*, *Apply over IP address*, *Apply on Home*, *Check tools*,
  *Create…* under SSH CA, *Boot key*, *New address*) or what is missing ("this network has no secret store yet"). The
  control node runs its commands as an app, so they say those; Kiwi Server's commands too. *Remove again* is a button
  beside the words on Devices. The page reads every command's error one way, its name kept; a command that still
  names a command there (an older kiwi-server) loses it, as does a job's one line about a machine. Its full log keeps
  what it said. The command line says what it said before. A test finds every error that names a command: it has
  words, or its reason to stay the command line's (how a command is typed, a computer's own sync).
- **The machines on the way to a Tang server count for the maintenance window too** (backlog 99): a machine that
  reaches its Tang server through the master's Tang port forward (another site, no shared LAN, or `unlock.via` to the
  master's public address) starts after the master's window as well, and a machine whose Tang server the control node
  opens the tunnel for (`unlock.via` to 127.0.0.1, the Tang server's own machine no opener) after the control node's.
  The same rules as for the Tang servers' machines: only as many as its Clevis binding needs, a master in RAM is never
  in the way, a time of its own is kept with the warning, machines that need each other keep their times.
- **A maintenance window kept at the time Defaults have** (backlog 99): Defaults' `updates.time` typed on a machine
  whose window would move after its Tang servers' machines' is saved on the machine (the page's Settings, the control
  node's API for Kiwi Server). Before, a value equal to Defaults' was always dropped, and only an edit of the fleet
  file kept it. The field says "Kept at 03:30 on purpose". Every other value equal to Defaults' still means "as
  Defaults".
- **Updates switched on after an install with them off get installed** (backlog 104): every apply now brings
  `updates.enabled` as an install would have set it, not only the reboot timer. Debian and Armbian get
  unattended-upgrades (through the LAN's package cache, as every package of the role) and its apt settings
  (`20auto-upgrades`, `52kiwi-updates`) when updates are on; switched off, unattended-upgrades stays installed and
  `20auto-upgrades` tells it not to run. uCore's `rpm-ostreed-automatic.timer`, which stages updates, is enabled or
  disabled with them. Only what differs is done, as a small step of its own beside the window's (the machine agent's
  `--window` too), and nothing is installed while updates are off.
- **Linked networks say it in words, with the way there** (backlog 100): a linked network whose link file brought no
  CA said "link it again (kiwi-server link)" beside *CA certificate* on the control page, in Kiwi and in
  `/api/federation`'s `ca_why`; now "Take their link file again to bring it", with *Their link file…*, which
  leads to *Link a network* on the same place. The command line keeps its own text. After *Save* the page said
  "Saved. Now apply the master" with no button; now it names the machines that take the change (the master, and
  the machines something is shared of, when their apply waits) with their *Apply* beside it, as *Link network* does
  since #754. `POST /api/federation` gives them as `apply` for Kiwi. What is wrong in a pasted link file or in a
  change is said without a command or the path of `federation.yaml`, and a network backup with no fleet file
  points to Kiwi Server's *Restore network* instead of `kiwi-server restore`. A test renders every place the page
  and Kiwi draw and finds no command to type in any of them.
- **Older machines get the current maintenance-window reboot** (backlog 108): Debian and Armbian machines installed
  before 2.338.0 still rebooted at once in their window, from one line in their unit, without the window script: no
  wait for fwupd or backups, no stop at the window's end, no last check of their Tang servers. The window step of the
  next apply (and the machine agent's) writes the script, then the unit, as install media and `adopt` write them. The
  Tang-server and LUKS-password guards are drop-ins and stay. Nothing starts: the unit does not run, and the timer
  stays on or off as it was. A machine without the unit gets nothing. uCore and Fedora CoreOS had no such gap.

## 2.362.0 — maintenance windows after the Tang servers, apps checked for health

- **A machine reboots after its Tang servers' machines, not in the same hour** (backlog 75): a machine without its
  own `updates.time` whose Tang servers run on machines with an overlapping maintenance window starts 30 minutes after
  those windows end (past midnight on the next day), as far as its Clevis binding needs: with `threshold: 1` of two
  Tang servers, one whose machine is up is enough. With the usual Sunday 03:30 for 90 minutes the machines a Tang
  server unlocks now reboot from 05:30; before, a Tang server's machine that took longer than the 30 minutes its Tang
  servers are asked for sent them to the next week. Chains are placed in order; machines that unlock each other's
  disks keep their times. Time zones are compared in every week of a year (clocks change on other weeks), and a start
  in the hour clocks skip in spring moves past it. A machine in RAM and one with `encryption: false` move nothing. An
  `updates.time` of its own is kept as it is; `validate` and the machine's Settings (page and Kiwi Server) warn when
  it overlaps. The page's Details (new: *Maintenance window*), Kiwi Server and `show` show the window a machine keeps,
  with an ⓘ that names the machine it waits for.
- **A changed maintenance window reaches running machines**: the reboot timer, the window's restart script and
  Zincati's strategy were written only by install media (and `adopt`), so a changed `updates.time` never reached a
  machine that runs. Every apply now writes them anew where they differ (a step of its own: a window moved alone runs
  it after the stack's steps, on the machine agent too, not the whole role), and the timer or Zincati takes the new
  time. `updates.enabled: false` now switches a running machine's reboot timer off, and `true` on again, except where
  unlock keeps it off (a disk that waits for a forwarded Tang server).
- **The window's restart waits for the machine's backups**: while its nightly backup, its restore test or a backup
  server's offsite copy runs, the restart waits, until the window's end at most, as it does for fwupd. A backup that
  waits to try again holds nothing back. One that runs through the window is a problem on the machine's page ("held
  back: its offsite copy ran through the window"), and the next window does not wait for backups, so a job that
  always runs long cannot hold an update back for good.
- **A machine whose window is every day** (`updates.days: []`) now gives its machine agent that window; it had none.
- **The control page's Settings of a machine say its first problem**, as Kiwi Server's banner does: not a step still
  to take (not enrolled yet), not "no disk" on a machine that is installed, and never a command.
- **kiwi-stack 0.9.63 and kiwi-modules 0.178.0**: an apply's check waits for the apps it started to be healthy; an image
  update that never starts goes back by itself, one that runs but is not well goes back only for stateless apps (nginx,
  VPN client, Tor, Tang …), every other keeps the new image and says so.

## 2.361.0 — more changes go to the control node, Kiwi shows Inspect

- **Link network says what happened, in words** (backlog 97): after *Link network* the control page and Kiwi showed
  the command line's sentence, "share and from in /…/federation.yaml, then apply the master": a file and a step to
  type. Now: "kiwi2 is linked. Nothing is shared yet: set what each may reach." (or that what is shared stays, when
  its link file is taken again), and, when the master waits for its apply, "papaya takes it with its next Apply."
  with the master's *Apply* beside it on the page. The control node does not apply by itself after a link. Every
  line that names a file, a folder or a command stays the command line's. POST /api/federation/accept gives the
  master as `apply` (start it with POST /api/jobs). The command line's own output is as it was.
- **A LAN group keeps out of every range the network uses** (backlog 98): a LAN group's subnet was checked against
  the VPN subnet and the other LAN groups only. Now also against the VPN groups (one beside the VPN subnet too), each
  master's VPN subnet, range of devices in no group and isolated subnet, the linked networks' VPN subnets and groups
  as they are seen here, each machine's Docker subnet and Docker's default bridge (172.17.0.0/16), one list
  (`config.Fleet.ranges_in_use`) with a name for each, so the refusal says what it collides with ("172.17.5.0/24
  overlaps Docker's default bridge (172.17.0.0/16)"). `kiwi-server access` refuses a new or changed one, and with it
  the control page's New group and Kiwi (POST /api/access runs that command); a LAN group that is a site's own LAN is
  taken, as before. One in the fleet file from before is a warning at `validate`, and the network goes on applying.
- **`access --new` and the LAN groups go to the control node too** (backlog 5, step 2), when the network has one: a
  new group is made there with what it reaches and the switches named (POST /api/access takes the new group's own rules
  in `who`), a LAN group is made or changed there (its subnet too: `subnet`), and this copy follows. Kiwi Server's
  Access rules run the same command. A control node that does not answer: nothing is changed here; an older one: said
  ("update it first"), never as saved. POST /api/access refuses a switch that is not true or false and a subnet for a
  VPN group with 400 and `wrong`.
- **`link --invite` writes the link file the control node makes** (backlog 5, step 2), when the network has one (POST
  /api/federation/invite, *Download link file* on its page): from its data, not this copy's, and no CA is made here.
  The file and the line said are as before; Kiwi Server's *Download link file* runs the same command.
- **A desktop's settings go to the control node** (backlog 5, step 2): Kiwi Server's Save sends a desktop's settings
  and how it is installed there as its page saves them (form.doc_changes, through `control settings`), instead of
  writing its file. The new `GET`/`PUT /api/desktops/NAME/settings` (`managed`, `killswitch_mode`, `rings`: the
  page's checks, in the audit log, a controller's token only) carries them, beside `/install`. The new `kiwi-server
  desktop set NETWORK NAME KEY=VALUE…` does the same from the command line (a Wi-Fi's password on stdin), and without a
  control node changes the file here with the same checks. A control node older than this API: Kiwi Server saves the
  desktop's settings here and says so; the next sync takes them there.
- **Kiwi shows a machine's Install media and Inspect**: Kiwi 0.1.270 draws the page's file part and fetches install media itself, so the two ⋮ entries are no longer left out for it.

## 2.360.0 — saves as changes, a short command line, Inspect on the page

- **Linked networks on the control page: their link file from a file, and the certificates to send back** (backlog 24,
  page parity): *Their link file* has *Open…* beside *Link network*, as Kiwi Server has it; the browser reads the file
  into the field. When the other network has this network's domain (translated at the link), *Link network* now shows,
  once, the certificates this network's CA signed for its machines, under *Send this back to* it, to download or copy
  (`<this>.signed-for-<other>.yaml`); before, the page made them in a folder that went at once, and the other network
  never got them. POST /api/federation/accept gives them as `signed` for Kiwi. Linking another network of yours from
  its fleet file stays Kiwi Server's: that file holds the other network's secrets.
- **A machine's ⋮ on the control page has Install media and Inspect, as Kiwi Server's has** (page parity): *Install
  media* makes the machine's install media on the control node (the `build` job, asked first), then *Fetch* and
  *Remove* them there; *Inspect* has *Full status* (its last answer as the control node knows it, and its facts), its
  *Compose file* and its *Role script*, rendered now with every secret as `••••` and its setting's name. Masked are
  the values of its secret settings (generated ones too), the files its settings name, what the fleet file and the
  secret store keep, every value of role variables, of an app's extra environment and of a game server's env, its
  data disks' and its agent's keys (a value a setting says is a password from 3 characters, as a word of its own),
  in every form a file writes them (YAML's, a shell's, JSON's, an address's); every value given to a name that sounds
  secret, also inside a line; and any key material left. The Compose file is masked as data before it is
  written; a file the role script carries and its post script show only their size. The render works on a copy of
  the secrets that is thrown away: Inspect makes nothing (no seed, CA or certificate) and says what is not made yet.
  With the secret store closed it shows nothing. Each file shown is in the audit log; install media are fetched
  `no-store`. In a terminal: `kiwi-server script NETWORK MACHINE --masked [--compose]`. Kiwi Server's two submenus
  read the same list (`areas.MACHINE_SUBMENUS`).
- **A short front for the command line** (backlog 13, review item 8): `kiwi-server` alone lists the eleven everyday
  commands, `kiwi-server help all` every one. The network may be left out: a command takes `KIWI_FLEET`, else the one
  set with `kiwi-server network use`, else the one network this computer knows (`~/kiwi*/fleet.yaml` and the ones Kiwi
  Server opened); with two and none set it stops and asks, and a fleet file named always wins (`network list` shows
  them). The network it takes is said first on stderr (`network: ~/kiwi/fleet.yaml (the only one here)`); with a
  default, only the forms that read (`status`, `list`, `logins`, `preview` …, a list in `front.READS`) run without a
  question; every other asks with the network's path and refuses `--yes`; a working folder that holds another
  network's `fleet.yaml` stops it. A folder that holds a `fleet.yaml` stands for it (on the command line, in
  `KIWI_FLEET`, for `network use`). `kiwi-server update [machine…]` is Update network: with a control node, its update
  job there (its own newer release first, its log followed here); without one, `apply --update --careful --reboot`
  over the machines that are set up, the control node's own last, chosen as the job chooses them
  (`control.update_hosts`); a network with a control node this copy has not joined is refused, unless
  `KIWI_NO_FORWARD=1`. New names by what they act on, each the old command with the same arguments: `machine
  list|show|add|adopt|remove|restart|off|wake|history`, `data backup|snapshots|restore|prune`, `network
  backup|restore|recovery|renumber`, `app move|switchover|warm-standby|list`, `disk list|unlock`, `device add|remove
  --this-computer` (`connect`). Every old spelling works as before. Bash completion knows the new ones, asks the
  network on the line (also `~/…` and a folder), and asks at most two seconds with `KIWI_COMPLETING=1`, which fetches
  no module source and writes no seed.
- **A job on the control node followed from a computer ends when it was stopped or cut by the node's restart**
  (`control run`, Kiwi Server's jobs through the node): it waited for ever. `control run NETWORK update` follows the
  network's update the node hands over after its own update.
- **The control page restores an older network backup too** (`fleet-….tar.enc`, backlog 20): *Restore network…* takes it
  with its backup passphrase in the recovery key's field (the field asks for it once such a file is chosen). It is
  unpacked in memory, its `secrets/` becomes the node's secret store, and the page shows the new recovery key once. A
  wrong backup passphrase counts as a wrong try, as a wrong recovery key does. The page with a recovery key on it is
  kept by no browser (`Cache-Control: no-store`), after a first run too. The restore form takes one network backup at a
  time, and none from an address locked out after five wrong tries (it was read whole before its setup code was
  checked); an upload that takes over three minutes, or breaks off after a while, makes its address wait ten minutes. A
  restore that stops half way removes what it wrote, after a power cut when the control node starts again, so the
  machine is fresh again.
- **Kiwi Server's Save sends changes to the control node, not its file** (backlog 5, step 2), when the network has one:
  what was changed since the network was read goes there field by field, as the control page's Settings saves it
  (form.doc_changes, the new `kiwi-server control settings`, POST /api/settings), and this copy follows. Muting a
  warning goes there too. A refused setting is opened and marked with why; what the node took before it is said and not
  sent again, and a setting another role does not keep is named. What those settings cannot say (a desktop's settings,
  a machine removed before saving, a list emptied where the machine would otherwise take the defaults') and a save
  while the control node does not answer at all are saved here, as before. When the node took it and its copy did not
  come back (three tries), or no answer came in time, the file here is left alone and the save says so (Save and apply
  then waits for this copy; closing the window goes on). Without a control node nothing changes.
- **The settings API names the field of a refusal by `validate`** too (`wrong`), not only of a mistyped value.

## 2.359.0 — a gateway with two masters, the names zone on the machines

- **A control node's link file names the network after its domain, not "fleet"** (its folder, /fleet): `kiwi2.home`
  gives kiwi2, on the node and on its computers alike. A network without a control node keeps its folder's name. Once
  linked, the name stays: `federation.yaml` keeps it with each link (`our_name`); links made before keep the name they
  were made with.
- **The update a control node's self-update hands over is taken also when it ends at once**: the hand-over names
  its job before the job starts (a start that fails names none, for the next try), and is taken before the job's end
  is written.
- **A podman health check left failed by a container's restart is no failed unit of the machine** under any podman's
  name for it (`<id>.service`, `<id>-startup-…`, `libpod-healthcheck-<id>-…` of podman 6 besides `<id>-<random>`), and
  the machine's report leaves out every unit whose description is podman's health check run. The container is judged
  by its own health.
- **The agents of the masters and of each site's gateway take the network's zone** (backlog 4, engine step 3): they
  check the signed `names` line, fetch the zone, check its checksum and keep it beside the one before
  (`/var/lib/kiwi-server/engine/names`, root's alone; no secret in it). Their reports say which zone they hold (agent
  5). Then they ask kiwi-stack for their view of it (`kiwi-stack names`), which does nothing until a machine's pieces
  say so. Nothing uses the zone on a machine yet: every name answers as before.
- **A gateway with the `mesh` app and two masters in use gives its LAN groups both masters' addresses** (backlog 89):
  what a group of the home network may reach is given at each machine's address on the first master and on the
  second, as the gateway checks both VPN subnets (kiwi-modules 0.176.0). With `vpn-client` or one master: as before.
- **`validate` warns about a gateway with `vpn-client` while two masters are in use**: `vpn-client` reaches the first
  master only; with two a gateway runs with `mesh`. Kiwi Server shows it on the machine's Settings. Nothing is refused.
- **A gateway's moving address can check every master in use** (`vip.check_ping`): with the `mesh` app and two
  masters, each master's address, where the vip app takes a list of them; the vip app of kiwi-modules 0.176.0 takes
  one, the first master's, as before.
- **kiwi-modules 0.177.0 and kiwi-stack 0.9.62**: the moving address holds while any master answers; mesh uses the
  network's MTU; `kiwi-stack names` writes the names view when asked (nothing asks yet).

## 2.358.0 — changes go to the control node; a person's data as one file

- **`client add`, `client remove`, `add`, `access`, `onion`, `sources` and `link --accept` send this copy to the
  control node first**, as a job does, so the node works from what this computer has (a group made here with `--new`
  is known there then). What the node made is said before the copy here follows; a pull that fails then is a warning.
  `KIWI_NO_FORWARD` keeps `client add` and `client remove` here too. A join code is printed also with `--quiet`.
- **`add --take-over` sent to the control node waits for the adoption job** and ends as it did: its log here, its job id
  said. Kiwi Server's Debian form goes by that. Done here, a failed adoption now fails the command too.
- **`add` stays here when the control node's form cannot say it**, with a note: no apps (`--modules ""`), `--os coreos`,
  `--accept-plain-disk` for install media, another router than the network's, a second master.
- **`remove` sent to the control node still deletes the machine's files on this computer** (its install media, its
  rendered files). With `--master`, `--ssh` or `--api` it runs here.
- **Access rules change a group by what was added and taken away**, not by the whole list again: an entry naming a
  machine no longer on the VPN no longer makes the control node refuse the change.
- **Kiwi Server shows one join code per new desktop**: the one `client add` made (`--porcelain`: as JSON), not a second
  one asked for.
- **The control node makes the network's zone** (backlog 4, engine step 3; docs/design/names.md): every name under
  the network's domain in one file, with its address on each master, its LAN address and site, and whether it
  answers on the mesh only; the moving names, `dns.extra_records` and the linked networks' TXT records too, no
  public name. It is made with the pieces and offered to the masters and gateways as a signed `names` line, beside
  their `want` line. No machine uses it yet: the agents pass over that line, and nothing else changes.
- **`onion` on a computer changes the onion service on the control node** when the network has one (backlog 5, step 2):
  the change as the options say it goes to the new POST /api/onion, which works it out from what the node has; the
  copy here follows. `--show` stays here.
- **`sources add/update/remove` on a computer change the module sources on the control node** when the network has
  one (backlog 5, step 2): there they are Module sources (POST /api/modules), which fetches and checks the repository;
  the copy here follows. A folder of this computer (`--path`, `file://`) stays here.
- **`link --accept` of a link file on a computer links on the control node** when the network has one (backlog 5,
  step 2): it is Link network there (POST /api/federation/accept); the copy here follows. `--invite`, the certificates
  a linked network sends back and linking two networks of this computer stay here.
- **`add` on a computer goes to the control node** when the network has one (backlog 5, step 2): it is the page's Add
  machine there (POST /api/machines/add): a node with `--home` (install media), a board with `--board` (its disk
  image), `--take-over` (adopted as it runs; its password once, from stdin), a master with `--address`, a standby.
  Kiwi Server's Add, which runs `add`, goes there with it. `bare` and a node without `--home` stay here.
- **`client remove` (desktop remove) on a computer goes to the control node** when the network has one (backlog 5,
  step 2): there it is the page's Remove… (DELETE /api/desktops/NAME); the copy here follows by a pull, it is not edited.
- **`remove` on a computer goes to the control node** when the network has one (backlog 5, the control node's data
  as the truth, step 2): it runs there as the page's Remove does, and the copy here is not edited (it comes back
  with what changed). Without a control node, or on it, nothing changes.
- **`mtu --write` on a computer is measured and written on the control node** when the network has one (backlog 5,
  step 2), as the page's button does; `--master` or `--ssh` keep it on this computer.
- **`client add` (desktop add) on a computer goes to the control node** when the network has one (backlog 5, step 2):
  there it is Add on the page (POST /api/add: desktop or managed, its group, its traffic, with or without its VPN), and
  the join code for Kiwi Agent comes back; the copy here follows by a pull.
- **`access` on a computer changes the rules on the control node** when the network has one (backlog 5, step 2): a
  group's or a linked network's new rules, worked out here as before, go to Access rules there (POST /api/access); the
  copy here follows. A new group and LAN groups are still made here.
- Review of the day's changes: `access` sent to the control node a group's Internet and peers as off where the fleet
  file did not write them (their default is on), which would have cut a group off the Internet at its next change; a
  moved part's pins never make a plain secrets folder in a closed store; `device seen` on a master that has no stack
  yet says not seen instead of no answer.
- **A person's data as one encrypted file** (backlog 40, step 1): `accounts NETWORK export NAME --out FILE` puts their
  account, their sign-up request and (on the control node) the audit lines naming them into one AES-256 zip; its
  password is printed once. The control node's job `export` keeps it in control/exports/. No page yet.
- **kiwi-modules 0.176.0**: the gateway works with mesh (a node on two masters), DNS asks every master in use, and
  the network's own names live 30 s in a cache.

## 2.357.1 — the fleet file never on the control node's disk

- **A move or switch on the control node no longer leaves the fleet file on its disk in plain text** (found 13 Dec
  2026): `move` and `switch` wrote the fleet file beside its link into RAM and put it in the link's place, so the
  network's file rested unencrypted on the control node's disk until someone noticed. It is written through the link
  now, as every other change; the pins of a moved part likewise, and never into a closed store. kiwi2's control node
  was checked: its fleet file is still the link.

## 2.357.0 — a phone shows when it is on the VPN; the window waits for Tang servers

- **A machine waits within its window for Tang servers that restart in the same window** (backlog 75, the owner's yes
  of 13 Dec 2026): its restart in the update window asked its Tang servers once, found them silent while their own
  machine restarted, and waited a week. Now it asks again every 30 s, for up to 30 minutes, and restarts in the same
  window once they open its disk again; still never past the window's end.
- **Adding a smartphone shows when it is on the VPN** (backlog 83): after its QR code, the page and Kiwi Server show
  "Waiting for NAME on the VPN…" until its first handshake with a master's VPN server, then "NAME is on the VPN."
  New: `kiwi-server device seen NETWORK NAME` and `GET /api/devices/NAME/seen` (its public key asked, never another's).

## 2.356.0 — every image pinned, no morning VPN restart at home

- Docs: engine.md, clients.md and disks.md say what is built (backlog 54).
- Docs: ROADMAP, TODO, the design index, two design pages and two notes say what is done (backlog 54, 55).
- **A ⋮ menu on the page no longer cuts long lines** (backlog 25): a line that did not fit ran out past the menu's
  edge ("Update…" on a machine: "…a reboot where one waits"). Lines wrap now, and the menu keeps its width.
- **kiwi-modules 0.174.0 and 0.175.0, kiwi-stack 0.9.60 and 0.9.61** (backlog 7, 11, 72, 76, 85): every app's
  image pinned, and a weekly check proposes newer ones; nginx, Pi-hole and the VPN server killed and started again
  when they stay unhealthy, the relay has a health check; no daily VPN restart on a node whose tunnel goes to the
  network's own master (the timer that was there goes); one image that cannot be pulled no longer stops the rest of
  a stack's start.
- Old job files are swept before a job's end is written, so whoever sees the job ended sees them gone (a test caught
  the moment between, under load).

## 2.355.0 — Kiwi over the LAN, power on and apply over IP for Kiwi

- **kiwi-modules 0.173.0**: the control module's `controller_lans` (control 1.4.0), for Kiwi's way in from the LAN.
- **Power on, Apply over IP address and Install and reboot now are shared rows** (the research of 13 Dec 2026, D7;
  Kiwi's session): they were the control page's own HTML, so Kiwi had none of them. Now in a machine's Overview on
  the page, in Kiwi and in Kiwi Server; Apply over IP address is a form with its address.
- **Kiwi reaches the control node over the LAN too** (the research of 13 Dec 2026, B6; Kiwi's session): with the
  control module's `controller_lans` (kiwi-modules 0.173.0) a controller's token is taken from those networks, never
  the page's login, and `GET /api/control/where` tells Kiwi the control node's name and LAN addresses.

## 2.354.0 — updates said and by themselves, Update for one, agents over the LAN

- **A machine's agent reaches the control node over the LAN too** (kiwi2, 13 Dec 2026: crumble-b, the standby
  master, never reported: its route to the VPN led into its own idle VPN server). An agent on the control node's LAN
  knows its LAN address and takes it when the name gives no connection, as long as it works; a home machine whose
  tunnel is down keeps reporting the same way. Reports and pieces are signed, and the control node took them from any
  address already.
- **The control node asks for the newest kiwi-server release** (every 6 hours) and Home says "kiwi-server X is out"
  with Update network; with the new setting "New kiwi-server releases by themselves" (`updates.release`, off unless
  set) it starts the network's update itself in its own maintenance window, once per release (the owner, 13 Dec 2026).
- **Update… in a machine's ⋮**: that one machine as Update network does it (OS, apps, a reboot where one waits), on
  the page and in Kiwi Server; before, only by ticking it in Machines.
- **A machine with `vps.server` counts as rented at netcup** (`vps.provider` unset): its ⋮ offers Restart at provider
  and Server snapshots (kiwi2: crumble had neither).

## 2.353.0 — server snapshots, boot key, recovery key on the page

- **kiwi-stack 0.9.59**: each machine runs the weekly app update at its own fixed time within two hours of the set one,
  not every machine in the same ten minutes (the owner's yes, 13 Dec 2026).
- **A new recovery key on the page** (the research of 13 Dec 2026, D2; the owner's yes): Controllers, This controller,
  Recovery key, New…: shown once, typed back with the control page password, then in place; the old one opens only
  the network backups made before. Before, only Kiwi Server could, and a network started with a phone had none.
- **Boot key… for a machine that waits with a boot key not on record** (the research of 13 Dec 2026, the owner's yes):
  its banner's button shows the fingerprint of the key its boot system shows; "It is my machine" puts that key on
  record (only while it is still the one shown), and Unlock disk sends it its disk's key again. On the page, in Kiwi
  (a place) and in Kiwi Server; `kiwi-server unlock NETWORK NAME --boot-key` / `--accept-boot-key SHA256:…`.
- **Server snapshots…** in a rented machine's ⋮ (the page and Kiwi Server): its snapshots at its provider, Take, Go
  back… (asked first: what it wrote since is gone), and its provider's rescue system on and off, its root password on
  asking, in the audit log. It replaces the menu's one-click Server snapshot (Take is on the page).
- **A machine's LUKS password is under its ⋮, not in its Overview** (the owner, 13 Dec 2026): "LUKS password…" shows
  it on its page, each time in the audit log; Kiwi Server's ⋮ the same.

## 2.352.1 — fixes from a review

- **kiwi-modules 0.172.0 and kiwi-stack 0.9.58** (the review of 13 Dec 2026): the Tang gate gathers its addresses
  before it flushes; a postponed update is tried again every 6 hours until it goes through, and an update that went
  through clears both marks.
- **Fixes from a review of 13 Dec 2026's changes**: the masters' watch skips a round while a long job holds the network
  instead of holding the looks, the runbook and the notifications (a weekly prune could take hours); a prune holds
  only its backup servers; a job whose state cannot be written (a full RAM disk) still ends, kept in memory; Stop
  reaches a job's process that was started in the same instant; "an update has waited N days" counts from when the
  machine first said so after its last boot, not from the newest update staged.

## 2.352.0 — a home's name opens the Tang gate, a RAM master keeps its keys

- **kiwi-modules 0.171.0**: a home's dynamic DNS name opens the Tang gate on the master (vpn-server `relay_names`):
  after a power cut that gave the home a new address, its machines wait at boot without the VPN and could not open it
  (the research of 13 Dec 2026); netboot says why a machine waits no more before its files go.
- **kiwi-modules 0.170.0 and kiwi-stack 0.9.57**: the VPN, DNS and proxy are the last the kernel stops when memory
  runs out; nginx's log files are cut to their last lines past 50 MB, hourly; the role log keeps its last 5,000 lines.
- **A RAM master's own keys win over the network's copy** (the research of 13 Dec 2026): the copy kept of a running
  master (its Tang keys, its certificates) was put back before every apply unless its certificates' folder was there,
  so a master without public names (crumble, with a Tang server) had its Tang keys unpacked over the live ones each
  time. Now any kept folder that is there means it did not boot empty, and nothing is put back.
- **An update that has waited two weeks for a reboot is a warning** (the research of 13 Dec 2026): it stayed a note for
  as long as a machine's window never took it (a guard, a lock, no window). The machine says how long ("an update has
  waited 20 days for a reboot"), with Reboot…; it can be left out as other warnings.

## 2.351.0 — buttons for what had none

- **Server snapshot** in a rented machine's ⋮ (the page, Kiwi Server): a copy of its disk at its hosting provider,
  taken while it runs (`vps snapshot`; the research of 13 Dec 2026). Going back to one and the rescue system stay in
  the command line for now.
- **Write it** on the MTU measurement's page (the job `mtu-write`): the MTU found is set for the node and its master
  with one button, where the job ended "or run this again with --write"; and **CA certificate, Download** on Devices,
  for a phone or PC that has only the VPN (it was offered only while a CA rotation ran). The research of 13 Dec 2026.
- **Kiwi Server names its buttons**: what it says when it syncs with the control node ("Sync now", "Open it first",
  "Update network on its page") instead of `kiwi-server control push`, `secrets open` or an `apply … --update` line; a
  terminal keeps the commands (the research of 13 Dec 2026).
- **Check names** on Services and **Unlock window** on NBDE for a machine whose automated unlocking is off (the
  research of 13 Dec 2026: both jobs were there, with no button), on the page and in Kiwi Server.

## 2.350.0 — hung jobs stop, the control node prunes, buttons not commands

- **Stop takes a job that is just starting**: a Stop in the instant between "running" and its process was ignored,
  and the job ran on.
- **kiwi-modules 0.169.0**: a machine's own names lead to its proxy (a master's led to 127.0.0.1, where nothing
  answers: seen on crumble); the images a part's scripts run (restic, certbot, rclone, Kanidm's tools) are pulled at the
  apply and kept by the prune; backup-server 1.4.0 with `prune_every`.
- **The control node prunes the backup servers by itself** (the research of 13 Dec 2026): once a week (kiwi-modules
  0.169.0, backup-server's `prune_every`: week, day or off), by each server's `keep_*` rules. Before, only a timer on
  a PC pruned, and the server's note told people to type `kiwi-server prune --every week`. Each server keeps its own
  last prune, so one run no longer makes another look never pruned; the compliance documents say who prunes.
- **Buttons, not commands, in the apps** (the research of 13 Dec 2026): a machine that waits for unlock says
  "Unlock disk opens it", "Unlock disk sends its LUKS password" or "type its LUKS password at its screen" on Home, the
  page, Kiwi and Kiwi Server, no command and no file path; the apply's lines say "Update on its page", "Apply on its
  page", "Apply on Home", "kiwi-role's log on its page says why". A terminal keeps the commands.
- **"It follows within a minute" only while it can** (the research of 13 Dec 2026): a machine that keeps itself
  current and has not reported for over two minutes says "No report since 14:02: it follows once it is back", not
  "within a minute" for ever while it is off, asleep or refused.
- **A job whose log cannot be written ends as failed** (the RAM disk full) instead of standing "running" for ever, and
  the files of jobs beyond the newest 300 leave the control node's RAM.
- **A job that hangs is stopped by itself** (the research of 13 Dec 2026): one that says nothing for an hour is stopped
  as Stop stops it, by the control node, with the reason in its log and the audit log, and the next job goes on. Jobs
  that copy data (backup, restore, move, switch, prune) may be quiet for hours: Stop is theirs.
- **No reboot unless the Tang servers can really open the disk** (the research of 13 Dec 2026): the guard of a
  machine's own reboots and of Update network asked only whether its Tang servers answer; one that made new keys after
  a power cut answers and opens nothing, and the machine would wait at boot. It now asks for the disk's key itself
  (`clevis luks pass`, the key thrown away at once); where clevis cannot, as before.

## 2.349.1 — apps not updated are said

- **kiwi-stack 0.9.55 and 0.9.56**: `kiwi-stack address` works again (broken since 0.9.9), and the home's group
  rules, podman's DNS port, systemd-resolved's drop-in and `chrony.conf` are written so that a power cut leaves the old
  file or the new one, never an empty one.
- **One judge of a backup's age** (the research of 13 Dec 2026): a machine whose last backup is three days old is
  "bad" on the machine too, as Home and its tile said (the machine said so after seven); one pair of thresholds in
  `facts` for every place.
- **The settings API takes a JSON list for a list and an object for a map** (kiwi2, 13 Dec 2026: `["away"]` for
  `unlock.rings` was kept as one Tang server called `['away']`); a value of the wrong kind is refused, not kept as text.
- **An update of a machine's apps that did not finish is said** (the research of 13 Dec 2026): kiwi-stack 0.9.54
  vendored, which tries a postponed update again in six hours (not a week) and marks the images a full disk's
  one-by-one update missed; the machine's report carries both, and it shows the warning "apps not updated: …" (it
  can be quieted, as other warnings).

## 2.349.0 — unlock from every app, updates that do what they say

- **Restart at provider**: a rented server that hangs is switched off and on at its hosting provider from its ⋮ (and
  the Unreachable banner of one that does not answer), on the page, in Kiwi and in Kiwi Server; before, Help said
  "reboot it in its hosting provider's panel" (the research of 13 Dec 2026). A job of its own, beside any other.
- **kiwi-modules 0.168.0**: backup 1.3.1, a backup server that does not answer is not "nothing stored" (a rebuilt
  machine no longer marks itself restored without restoring, and backs up its empty state on top), and the GHCR
  copies of Docker Hub's images cover a master and the usual parts.
- **Stop for a running job** (the research of 13 Dec 2026: a job has no time limit, and one that hung held every other
  job, the look and the RAM masters' watch until someone went to a console): the job page has *Stop*, controllers
  `POST /api/jobs/ID/stop` (a job that still waits never begins). Its whole process group ends (an ssh it started too), gently, then for good after 10
  seconds; the job reads "stopped" and offers *Retry* for the machines left. Each stop is in the audit log.
- **The unlock kit says which boot systems Kiwi can talk to**: an apply records the dropbear version of each Debian
  or Armbian boot system, and the kit says per machine `dropbear` and `pq` (a hybrid post-quantum key exchange:
  sntrup761x25519 since 2022.83, mlkem768x25519 since 2025.88; Kiwi's SSH takes no other). `GET /api/unlock` lists
  the boot systems without one in `kit.no_pq`.
- **A machine's LUKS password on asking** (the research of 13 Dec 2026: no surface showed it, the one thing that
  opens its disk at its screen when nothing else can): its overview has *LUKS password*, *Show*, on the page, in Kiwi
  and in Kiwi Server; the page and Kiwi ask the control node, which writes each time into the audit log.
- **The unlock kit, the control node's side** (the owner, 13 Dec 2026: the one machine at home, also the control node,
  waited at boot and neither the page nor Kiwi could open it; docs/design/unlock-kit.md): a controller gives its own
  SSH key for the boot systems (`POST /api/unlock/key`; the command `unlock` only, written there at once by the new
  job `boot-keys`, removed with the controller) and fetches its kit (`GET /api/unlock/kit`: an age file only its key
  opens, with each such machine's addresses, boot key and LUKS password; `GET /api/unlock` says its `sum` and which
  machines are `ready`). With it Kiwi can send a waiting machine its LUKS password itself. `kiwi-server unlock
  NETWORK --boot-keys` writes the boot systems' keys from a terminal.
- **Unlock, first part** (the research of 13 Dec 2026, notes/research-2026-12-13/1-unlock.md):
  - *Reboot* and *Power off* ask with one text on every surface, true for the machine and without a command: a disk
    that then waits for its LUKS password is said (the page said "back by itself" for every machine), and for the
    control node's own machine that no page can send it then (`power.words`; the machine list carries `opens`).
  - *Unlock disk* types the machine's LUKS password when no Tang server can open it (its Tang server's machine is
    gone), where the boot system takes it over SSH; before, the button ended in "type it at its console".
  - *Unlock disk* and *Power on* run beside every other job, also beside the update that waits for that very machine.
  - A Fedora CoreOS or uCore machine whose disk opens with its LUKS password only is "by a person" in the NBDE area
    and for the update's reboot guard (it was "not encrypted").
- **Updates do what they say** (the research of 13 Dec 2026, notes/research-2026-12-13/3-updates-jobs.md):
  - *Update* for the ticked machines, and a failed update's *Retry* and *Skip*, update the machines they name (the page
    ran the whole network for each; Kiwi Server ran the ticked ones from the computer, now through the control node).
  - An update in steps that stopped stays stopped: the control node no longer applies the "not touched" machines a
    minute later (kiwi2: damson, after every stop at crumble). Only a machine that was away or asleep waits, and for
    its update.
  - *Update network* takes the machines that are set up (one not installed yet stopped it before it began), and a
    machine that sleeps as it should is skipped without failing it.
  - The control node's own machine, last in the update, is not asked for its services and not rebooted by the job
    while it applies itself (a reboot there cut its own apply and image update); its OS reboot is its own window's.
  - The hand-over after the control node's self-update stays until its update has ended: started again on the newer
    release when the restart came late and cut it, tried again when its start failed, and said in the Audit log when
    the node was not ready in time. Fallback after 20 minutes without a restart (was 10, from the job's end).
  - A job the control node's restart cut says so ("cut by a restart", with how far it came), on its page and in the
    Audit log, and offers *Retry* for the machines left.
  - Kiwi Server's *Update network* runs in steps and through the control node, as the page's.
- **An update reboots the machines that can come back, and only those** (found by the research of 13 Dec 2026): since
  2.347.1 no machine without a Tang server was rebooted by Update network, unencrypted ones too, with "waits for a
  forwarded Tang server" as the reason (the check counted Tang servers against the threshold, true for none). The
  machine is asked for the guards its own maintenance window obeys instead (its disk opens with its LUKS password
  only; its Tang servers answer), which also tells a Fedora CoreOS machine with a LUKS password apart.

## 2.348.0 — the control node updates itself first

- **Update network brings the control node its newer release first** (the owner, 13 Dec 2026: the update stopped at
  crumble on a check that 2.347.2 fixed, because it ran on the control node's 2.347.0 and moves the control node last):
  with a newer release out, the control node updates itself first (*Updating the control node first*), and the control
  node back on the newer release starts the network's update by itself, in the same person's name. No restart within
  ten minutes: the update runs on the release it has. No answer from GitHub: as before. `selfupdate.py`.

## 2.347.2 — a careful update gets past a master

- **The Audit log says a failed task as failed, once** (kiwi2, 13 Dec 2026: one failed Update network showed as two
  entries reading "Updated", "--careful" and "--reboot" among its machines; the owner read it as no update at all):
  a task's start and result are one entry, a failure reads as one ("Update failed") with its reason, options are not
  listed as machines. The page, Kiwi Server and Kiwi show the same.
- **A careful update gets past a master** (kiwi2, 13 Dec 2026: Update network stopped at crumble twice, "pihole.crumble.internal:000,
  wg.crumble.internal:000", while both answered): a master's own sites were asked on its own system, where its names
  lead to 127.0.0.1 and its reverse proxy is not (it lives in the VPN server's network), so they never answered. They
  are asked with the network's sites through its Pi-hole now, after its apply and after its reboot.

## 2.347.1 — updates that leave locked machines alone

- **An update does not reboot a machine that cannot unlock by itself** (kiwi2, 13 Dec 2026: Update network rebooted
  crumble-b, whose disk opens only with its LUKS password over SSH, and it waited at boot until morning): with
  `--reboot`, a machine whose disk opens only when someone unlocks it, that waits for a forwarded Tang server, or whose
  Tang servers do not answer now is not rebooted; the update says so and goes on. Its own maintenance window held back
  already.
- **A boot system with an unknown key is said as such**: a machine waiting at boot whose SSH key there is not on record
  (installed anew, or another machine at its address) is "waiting for unlock … with a boot key not on record", with
  its own banner, not "unreachable"; its LUKS password is still not sent there.
- **The boot key of a machine without rings goes on record at every apply** (crumble-b's was from before its reinstall).
- **The scratch disk switches off an earlier install's LVM first** (crumble's disk still held a Debian's volume group,
  switched on at boot, which kept the disk busy): a volume group on the named disk is deactivated before it is erased.

## 2.347.0 — Defaults, a scratch disk for RAM masters

- **A RAM master's scratch disk** (the owner, 13 Dec 2026: "no space left on crumble", a newer Tor image did not fit
  its 2 GB of RAM): `ram.scratch_disk` (e.g. `/dev/vda`, Settings, RAM) names the server's disk, which is erased at
  every boot and encrypted with a key only RAM holds; the container images go there. Nothing on it survives a reboot,
  secrets and the stack's files stay in RAM. A new live image brings it (`kiwi-server vps install`).
- **Defaults, one name** (the owner, 13 Dec 2026: "Settings" in the menu read like the app's own settings): what every
  machine takes unless it sets its own is *Defaults* everywhere, as the network file calls it (`defaults:`): the menu,
  its page, Machines' ⋮, the help, the form hints ("from Defaults"), the messages and the docs. A machine's own tab
  stays *Settings*.

## 2.346.1 — one judge of what waits

- **One judge of what waits to be applied: the control node** (the owner, 13 Dec 2026: the page said crumble-b
  waits, Kiwi said all is well, Kiwi Server on this computer named another machine). Home's *Not applied yet* is a
  group of the shared place now (the page drew it in a slot of its own, so Kiwi never had it), a row per machine
  with its Apply. On a computer joined to a control node `list` (and Kiwi Server's foot bar) takes what waits from
  the control node (`/api/machines` says it as Home does) instead of this computer's memory of its own applies,
  and that Apply runs there; this computer judges only while the node does not answer.
- **On a phone, a row's buttons go under its text** (the owner, 13 Dec 2026: the page on a phone): a row with a line
  and buttons (Home's problems, services down) keeps the text at full width; *Mute* is a button that looks like one.

## 2.346.0 — logins by person, incident reports, updates that survive Docker Hub

- **Updates go on when Docker Hub is away** (the owner, 13 Dec 2026, after crumble-b's update failed on a minute of
  Docker Hub away): every machine, masters too, asks the network's own copy of Docker Hub's core images first
  (`ghcr.io/derlocke-ng/mirror`, copied daily by kiwi-modules), after the LAN's cache where there is one, and Docker
  Hub last. kiwi-stack 0.9.52/0.9.53 vendored: a registry that does not answer is asked again and the update is
  postponed to the next window instead of failing; a registry may have several mirrors.

- **A company's records kept ten years** (GoBD Rz. 107–111, §147 AO; kiwi-modules 0.167.0): the backup server's
  `keep_yearly` (default 0) and `kiwi-server prune --keep-yearly`; the documents for audits name the years; Compliance's
  archive check is met in part with 10 years (a write-once offsite copy and Paperless's archive role still to come).
- **Incident report** (NIS2 §32 / BSIG 2025, DSGVO Art. 33; proposal 9 of docs/design/compliance.md): Compliance, ⋮,
  *Incident report…*: a period and a language (de, en), and a Markdown file with the deadlines (24 h early warning,
  72 h notifications, final report within a month), the fields the reports ask for, and what the audit log recorded
  then: access (failed logins with their address), machines, changes (failed jobs with why), data.
- **Admins log in with their own account** (docs/design/compliance.md, proposal 2; NIS2 §30 (10), GoBD Rz. 111): under
  Accounts, Single sign-on, *Control page (admins)* gives the control page a client of its own at the network's
  accounts, for the group admins only. The login page then offers *Log in with your account*: the accounts ask for
  the password and the second factor, and the audit log names the person (account:anna). The page's password stays
  and still opens the secret store after a restart. Compliance's *Logins by person* checks it.

## 2.345.0 — Compliance at a glance, jobs that say why, Update for one machine

- **A failed update says why, and what is left** (kiwi2, 13 Dec 2026): an apply's or an update's job shows each machine
  first (done, failed with the reason in a line, skipped, not reached) with **Retry** and **Skip <machine>**; the log
  sits behind it, also as *Errors only* and *Changes* (`/api/jobs/ID/log?text=1&show=errors|changes`). The result and
  its reason are kept on disk (control/jobs, the last 200, no log), so they outlive the control node's restart; the
  audit log names the reason and the machines left. `GET /api/jobs/ID` carries `summary` {steps, stopped, left}.
- **Updating the control node itself:** its job is kept when it starts and says *restarted* afterwards; the page counts
  while the control node is away and reloads when it answers again (`/healthz`).
- **Update for the ticked machines** on Machines, on the page and in Kiwi Server: Update network for just these.

- **Compliance** (the owner, 12 Dec 2026: "a huge selling point in germany … all what is necessary"): a new area under
  Safety, on the page, in Kiwi Server and in Kiwi. Per rule family (DSGVO, GoBD, NIS2, BSI, TR-02102, CRA) how many
  measures hold; each measure checked against the network (encrypted disks and secrets, backups and a copy elsewhere,
  restore tests, how long logs are kept, TLS, post-quantum key exchange, admin access, second factor, erasing a person,
  documents for audits, updates …), what is open first, the rules behind its ⓘ. Facts, never a seal.
  `kiwi-server compliance NETWORK --checks` gives them as JSON (conformity.py).
- **The audit log shows a change** (GoBD Rz. 107–111; proposal 2 of docs/design/compliance.md): each entry names the
  SHA-256 of the line before it and, while the secret store is open, is signed with a key from the network's seed
  (auditchain.py). Compliance checks the chain: a changed or removed line shows; lines dropped for privacy.audit_days
  do not count as a change.
- **The menus as data:** `GET /api/areas` (a controller's token or the page's login) answers the areas in their order,
  the + menu's kinds and a machine's ⋮, so a new area reaches Kiwi without a release of Kiwi.

## 2.344.0 — short words everywhere, hybrid keys by default, a master without wg-easy, an update that goes through

- **Update network no longer stops at a standby master** (kiwi2, 13 Dec 2026: the update failed at crumble-b, and
  crumble and damson were never updated): a careful update asked the standby for its master's sites (pihole, wg),
  which only the active master answers. A standby master is now asked for its containers' health only.

- **Update network in sight** (the owner, 12 Dec 2026, on his phone: "where can I click update?"): Machines keeps
  *Update network…* as a button at every width (it went into the ⋮ under 760 px), and Home's Shortcuts start with
  *Update network*. look.md: an action people look for is never only in a ⋮.
- **Short texts everywhere** (the owner, 12 Dec 2026: "this problem is everywhere"; docs/design/look.md, Words): a
  title is at most 40 characters, the line under it 60, a description 80, an ⓘ 240 (`ui.TEXT_LIMITS`);
  `tests/test_short_texts.py` checks every place Kiwi Server, the page and Kiwi draw, the lists of what can be added and
  done, and the page's own templates. About 140 texts were cut; what did not fit went behind the ⓘ. The Add ways are
  their words: Starter stick, Install media, Debian, Bare. Kiwi checks its own strings against the same numbers.
- **Add, first step** (docs/design/look.md, place 2): the + lists what can be added by what it is (Smartphone, PC or
  laptop · Node, Board, Master, Router · App, Account, Linked network, Controller), each straight to its next step,
  on the page and in Kiwi Server; Account opens New account (its old link went to a form that is gone). Add machine's
  forms keep their explanations behind ⓘ instead of under every field, and show an example address. The page's + menu
  no longer has the machine list's headings showing through it.
- **Hybrid keys are the default** (the owner, 12 Dec 2026: "hybrids as default, yes"): a new secret store gets
  classic and post-quantum keys combined (X25519 with ML-KEM-768) wherever age makes them (1.3 or later); classic stays
  an option (`store_keys: classic`, `secrets init --classic-keys`). The first-run form offers Hybrid first; a first run
  over the API without `store_keys` follows the kind of the controller key it is sent. Kiwi already makes hybrid keys.

- **The VPN server without wg-easy, per master** (docs/design/wireguard-plain.md; the owner, 12 Dec 2026): with
  vpn-server's `wg_easy` off (kiwi-modules 0.166.0) a master runs plain WireGuard. Its peers are the network's data
  (`secrets/wg-easy/<master>.json`, the copy kept so far, unchanged), its wg0.conf is rendered from them and loaded
  without a restart; a device, a phone or a machine gets its place with no API, no tunnel and no password; rotation,
  one-time places, a phone's own key and standbys work the same. wg-easy stays the default until the lab proof.
- **A machine shows its disks** (docs/design/disks.md, step 2): its Overview lists each disk it reported with its model,
  size, connection and what it is (system, data disk, empty, has data); USB sticks are left out. Using an empty disk for
  data comes next.
- **Codes shown once reach Kiwi apart** (Kiwi's question, 12 Dec 2026): an answer with an invite code, a reset link, an
  enrolment code, a controller invite, a phone's QR link or a device's VPN configuration carries it as `shown_once`
  ([{title, text, code, qr, note}]) beside the place, never inside it, so Kiwi shows it in its own dialog and keeps it
  nowhere. A person's computer's LUKS password is no longer in its place for a controller: its Show asks
  `GET /api/hosts/NAME/luks-password` (audited, no-store).
- **Accounts, calmer** (docs/design/look.md; the owner, 12 Dec 2026: "the webui is dogshit … like accounts"): who waits
  for an answer first (sign-up requests, XMPP's among them) and only while someone does; then the accounts; then the
  invite codes that still work (spent and expired ones are gone). New account…, Invite code… and XMPP invite code… are
  pages of their own with Back (`/accounts/new`, `/accounts/invite`); Erase someone deleted before and the sign-up page
  sit under the area's ⋮; single sign-on is folded at the foot with how many services have it. New account's button
  says Create account (it said Save). The page and Kiwi Server draw it the same; a place's `menu` is now drawn as the
  area's ⋮ in the page's header bar.

## 2.343.0 — Kiwi draws every place as the page does; the store opens itself from an encrypted disk

- **Kiwi draws every place as the page does** (the owner, 12 Dec 2026: "it's nothing like the webui at all"): any
  place of the control page, asked with `Accept: application/json` and a controller's token, answers the place the page
  draws (`kiwiserver.ui`'s data); `POST /api/act {do}` says what a button does, as the page does it; the page's forms
  take a controller's token instead of a session. One schema, drawn by the page, Kiwi Server and Kiwi.
- A machine reports its disks with every status: each whole disk with its model, size, connection, the name of it
  that stays (by-id, else by-path) and what it is (system, data disk, empty, has data, USB stick) (`facts.disks_of`, the facts' `drives`;
  docs/design/disks.md, step 1).

- **The control node's secret store opens by itself after a reboot when its own disk is encrypted** (the owner, 12 Dec
  2026: "if it is encrypted, it unlocks itself"): after a login its key stays on that disk (`control/auto.key`, 0600),
  checked to be on dm-crypt (through LVM and btrfs too) each time, and removed if the disk is not encrypted. Otherwise a
  Tang server on another machine or a login opens it, as before. **Lock** holds until the next login or restart.

## 2.342.0 — first contact from the media; an update keeps the store open; NBDE says what a restart does

- **An update no longer closes the control node's secret store** (the owner, 12 Dec 2026: kiwi2's control node was
  locked after 2.341.0, and a locked control node refuses every report): with kiwi-modules 0.165.0 (control 1.3.0) the
  open store lives in the machine's memory (`KIWI_STORE_RAM`, `/dev/shm/kn-control`), not the container's. A restart of
  the container keeps it open; a reboot of the machine closes it.

- **Kiwi opens a closed secret store**: after the control node restarted, a controller's token opened nothing and Kiwi's
  screens stayed empty. `POST /api/store/open {password}` opens it with the page's password and the login's checks, the
  audit log naming the controller; `/api/status` and `/api/home` say `locked`.
- **NBDE says what a restart really does** (the owner, 12 Dec 2026): it said "After a power cut everything comes back
  unlocked", green, for a master in RAM and two machines he unlocks by hand. Each machine now opens by itself, waits
  for a machine that is not up, waits for you (no Tang server, automated unlocking off, or only this controller's), or
  starts empty in memory; the page is green only when everything comes back by itself. "After a restart" everywhere.

- **A new machine reports from its first start** (docs/design/engine.md, "A new machine"): with a control node, its
  install media (CoreOS, Debian, Armbian) carry its machine agent and the agent's key; the first role's unit puts the
  agent in place once, after a role that worked, and removes both. It keeps itself current from then on, with no first
  push over SSH.

- A switchover to a warm standby without the backup app says that nothing backs the app up there afterwards (the
  recovery audit, 9 Dec 2026, G10); `kiwi-server switchover` shows the plan's notes.
- **What cannot be fetched again survives a power cut** (the recovery audit, 9 Dec 2026, G11; the lab's power cut): the
  CA's keys, a rotated LUKS password, the secret store, a move's pins and fleet file, the pieces, the sign-up list and
  the Riseup account are forced to the disk before they take the old file's place (`util.settle`), as the fleet file
  and the store's own writes were already.

## 2.341.0 — recovery you can lean on; machines bind their own Tang servers; Kiwi like the page

- **A machine binds its disk to its Tang servers by itself** (docs/design/engine.md, "Tang servers"; the last step
  that needed the control node's SSH): Tang servers report their keys' thumbprints, a machine's pieces name the Tang
  servers its disk opens with (`kiwi/unlock/tree.json`), and its machine agent (agent 4) binds again when they differ:
  opened with the binding it has, the new one bound, the old one removed; no LUKS password travels. What it cannot
  do (the old Tang servers silent, no room in the header) shows as a problem with Apply, which binds it as before.
- **The control node collects its finished SSH connections** (kiwi-modules 0.164.0, control 1.2.3: `init: true`): its
  process was the container's first and the background SSH connections became zombies, about a thousand a day, until
  the container started no process at all (the lab, 12 Dec 2026: 2042 after three days, at podman's limit of 2048).
- **A power cut no longer leaves a machine agent empty** (the lab, 9 Dec 2026, found on 12 Dec: core1's agent was 0
  bytes after the power cut and it never reported again): the agent's files and systemd units are written to the disk
  before they take the old ones' place (`kiwi_sync`, `kiwi_put`). XFS, CoreOS's root, keeps a rename made before the
  data.

- `POST /api/check`: Kiwi's *Check now*, every machine checked as the page's header bar starts it.

- Recovery, *A controller was lost or stolen*: says what the lost controller still reaches of the backups (the
  recovery audit, 9 Dec 2026, G9). Rotated service secrets give the backup servers new passwords; an offsite copy's
  login only its host changes, so the case names each backup server with an offsite copy and links its settings.
- `POST /api/hosts/{name}/quiet` (`{key}`): Kiwi's *Mute* on a warning, the same as the page's, from one function
  (`quiet_warning`); 400 for a key that cannot be left out, 404 for no such machine.
- **A rebuilt machine that had backups waits for them** (the recovery audit, 9 Dec 2026, G2): the network remembers
  when a backup of a machine succeeded once (`backed_up`, from its status); its backup app gets `had_backups` (kiwi-modules
  0.163.0) and, rebuilt while its backup servers have nothing of it yet, waits ("Rebuilt: waiting" on Backups) instead of
  starting an empty history that the bring-back from the offsite copy would skip. A removed machine is forgotten.

- **Kiwi draws Home, Services and the Machines table as the page does at phone width** (the owner, 12 Dec 2026):
  `GET /api/home` and `GET /api/services` give those places as data in the page's words, from the same functions
  (`ui.home_json`, `ui.services_json`); `GET /api/machine-table` adds each machine's second line and last backup, each
  desktop's kind and state words, and `add`. Home's `map` is the network map's layout at phone width.

- **A CoreOS machine bound to a Tang server after its install opens by itself at boot** (found by the lab's power
  cut, 9 Dec 2026): the network in its initramfs came only with an install that had the binding, so it waited for its
  LUKS password at every boot. Binding it now adds the same kargs (`rd.neednet=1`, its fixed address), written at
  once (`ostree admin finalize-staged`): staged, a power cut threw them away.
- `tests/drills/power-cut-lab.sh`: every lab VM off at once and on again; every machine's parts must come back.

- **The control node's own machine gets the steps after the role too** (found by the new standby drill, 9 Dec 2026):
  its apply hands the role to a detached unit and returned before them, so a warm standby on it was never linked
  (and its runbook, openers and agent were not updated by an apply). They run before that now, the same steps every
  machine gets (`follow_ups`).
- `tests/drills/standby-lab.sh`: a warm standby in the engine's lab: the replica follows a marker, Switch over and back
  (walks `keep-ready.py`, `switch.py`). Passed 10/10.
- **Moving an app to or from the control node's own machine works** (found by the new lab drill, 9 Dec 2026): the
  control node put its own machine last in every job, so a move off it went the other way round; and a move onto it
  restored the data before that machine had finished applying itself. Both fixed.
- **A machine that backs up to a server that does not list it gets its password there**: since 23 Nov such a server
  named it but had no password hash for it, so every backup was refused (401).
- **An apply on the control node uses the SSH host certificate the machine's pieces carry**: the two no longer swap
  certificates at every apply.
- `tests/drills/move-lab.sh`: an app with data moves through the control node and back in the engine's lab
  (walks `move.py`, `form.py NAME+=VALUE` for a list, the new look's forms).

- **An apply over SSH and the machine agent never apply at the same time** (recovery audit, 9 Dec 2026): both take
  one lock on the machine (`/run/kiwi-apply.lock`). An apply waits up to 15 minutes for what the agent applies; the
  agent leaves its pieces and the held restarts for the next minute while an apply runs, and keeps reporting.
- **Recovery has "A machine was stolen"** (recovery audit, 9 Dec 2026): what protects it by itself, and the steps:
  automated unlocking off, its Tang servers' keys rotated, SSH keys and service secrets rotated (what it held while it
  ran counts as known), a new machine under its name. "A controller was lost" now says that the backups' passwords and
  the offsite key are not rotated yet.
- **Kiwi sees a restored network that waits**: `GET /api/machines` carries `restored` (`{at}`) while a restored
  network waits to be published, and `POST /api/restored/publish` publishes it, as Home's banner does.

- **The offsite copy never loses a repository by itself** (kiwi-modules 0.162.0, backup-server 1.2.0; recovery
  audit, 9 Dec 2026): a backup server installed anew erased its offsite copy at 05:30 while `bring-back` brought it
  home. Now nothing is deleted at the other place while it holds a repository the store has not; a repository here
  that is another one than the copy's of that name is left out both ways; `bring-back` gives a repository its name
  only when it is whole, and the nightly copy waits while it runs.

- **Save & apply applies a machine that keeps itself current when the change is one only an apply carries out**:
  its Tang servers (`unlock`), a warm standby (`keep_ready`), the runbook, the SSH port, a Tang server's settings.
  Before, such a machine only fetched its pieces, which do not carry those steps yet: a Tang server changed on the
  page was never bound, and the machine would wait for its LUKS password once the old one went (recovery audit,
  9 Dec 2026). Other changes still reach these machines through their pieces.
- **A control node restored from a network backup waits before the machines follow** (recovery audit, 9 Dec
  2026): a network backup can be older than what the machines run, and the machines followed it at once, so an
  app moved since started again on its old machine, on the data left there. Now nothing reaches the machines (no
  pieces, no rotation step) until **Publish the restored network** on Home's banner.
- **Network backups carry the network's state** (what was set up and applied, names and times): after a restore,
  a move and *This machine is lost* work again (before, every machine counted as "not set up yet" and `move --gone`
  was impossible).
- **The control node makes a network backup by itself once a day**: a change that reaches the machines through
  their pieces made none, and the newest network backup is what a lost control node comes back from.
- **Moves and switchovers go through the control node** (recovery audit, 9 Dec 2026): `move`, `move --gone` and
  `switchover` started on a controller whose network has a control node run there as a job, and Kiwi Server sends
  a move from a lost machine there too (it ran its own before). Done on a controller, the machines that keep
  themselves current followed the control node's older copy and took the app away from its new machine again.
- **`move --gone` needs a quiet machine agent too**: a machine whose agent reported to the control node within the
  last 10 minutes is not taken for lost, whatever one SSH try from here says (a cut between here and there).

- **A new backup client works at once**: kiwi-modules 0.161.0, backup-server 1.1.0. The server's list of clients lies in
  a folder of its own that the server mounts, and is read again when it changes (within 30 seconds), so a machine
  that starts backing up to a server is let in without the server restarting, which the engine held for the
  server's maintenance window. The update restarts each backup server once.

- **The SSH host certificate travels in a machine's pieces** (engine step 2, "the steps that needed SSH"): the
  machine agent's report says the machine's SSH host key; the control node signs it into the machine's pieces
  (kept, so the pieces stay the same until 60 days before it ends, or the key or the machine's names change) and
  the agent puts it into sshd, checked against its own key and by `sshd -t`. A machine installed anew gets a
  certificate for its new key by itself; the control node's own machine gets one too. `apply` still signs one
  over SSH as before.

## 2.340.0 — one look for Kiwi Server and the control page; Rotate keys with the CA and the masters' WireGuard keys; reinstall over the network from a machine's ⋮

- **Swap in the clear is a warning**: a machine whose disk is encrypted but whose swap is not (a swap partition or
  file outside LUKS) says so: "it swaps to a disk in the clear (WHERE): what is in its memory can land there", with
  what helps (swap on the encrypted disk, zram, or no swap). It can be muted (`quiet: [swap-plain]`). A machine whose
  disk is not encrypted says only that.

- **A master's WireGuard key switch waits for Kiwi phones too**: the control node notes each device whose config Kiwi
  fetches (`GET /api/devices/NAME`) and the new keys `vpn_next` told it. The switch in the maintenance window waits
  for every such phone with a tunnel to the master until it has the new key (one not seen for 30 days no longer
  counts); a phone told the new key is no longer listed as a device to update. *Switch now* waits for nobody.

- **Reinstall over the network… in a machine's ⋮** (Kiwi Server and the control page, from `ui.py`): a question that
  names the netboot node, with a *Restart it now* switch and a red *Reinstall*; greyed with the reason when it cannot
  be. Then one line on top of the machine while it waits ("Waits for its reinstall on papaya until 14:20", a quiet
  *Cancel*), when it fetched its installer, or when it did not happen (why, *Reinstall…*). The page's ⋮ of a machine
  is drawn from the model now too. `kiwi-server netboot NETWORK MACHINE --porcelain` says the same as JSON.
- **Reinstall over the network from Kiwi and the page** (the API; the button follows): `GET
  /api/machines/{name}/netboot` says where a machine's reinstall is at (none, waiting, held, fetched, failed, with
  the reason) and whether one can be asked for, with `kiwi-server netboot`'s reason when not; `POST` starts it
  (`restart`, `hours`), `DELETE` cancels it, each a netboot job in the audit log under the controller. `/api/machines`
  carries `netboot` while one is under way. The CLI and the API check the same (`netboot.check`); a machine that
  runs the netboot app itself is refused with that reason, and `--cancel` no longer needs the netboot app to still
  run where it was asked. A machine's History names these jobs ("Started a reinstall over the network",
  "Cancelled a reinstall over the network").
- **Jobs carry `module`** in `GET /api/jobs`, `GET /api/jobs/{job}` and `/api/activity`: what the job is about where
  its action needs one (a reinstall over the network: `cancel` when it cancels one), so Kiwi tells the two apart.
- **Rotating the CA and a master's WireGuard key** (docs/design/rotate-ca-vpn.md; a first version, tried in the lab):
  - `kiwi-server rotate NETWORK ca [--key-type KIND]`: a new CA beside the old one, which signs a cross certificate
    for it; every machine's certificate is issued again by the new CA with the same key. Both CAs are trusted
    (`kiwiCA.pem` holds the new one, then the old one) until `--finish`; `--undo` makes the old one sign again.
    Machines take both with their pieces, desktops with their profile (agent 19 also checks the control node with
    the profile's CA), controllers with every pull (`control/ca.pem`).
  - `tls.ca_key`: the kind of key a new CA gets (`rsa4096`, the default; `ecdsa-p384`, `ecdsa-p256`; `ed25519`,
    which no browser takes). The machines' own certificate keys stay RSA-4096.
  - `kiwi-server rotate NETWORK wireguard MASTER [--switch | --finish | --back | --cancel]` (`vpn-key` is the same):
    the master's new WireGuard key is announced to every machine (`kiwi/wireguard-next` in its pieces) and desktop
    (`vpn_next` in its profile), then the master's VPN server and its standby masters take it and every WireGuard
    config the network keeps names it. A machine agent or desktop agent whose tunnel to that master stays silent for
    150 s takes the other key itself. Devices with only a WireGuard app need their new WireGuard config; the
    command and the control page name them.
  - **Rotate keys** in Kiwi Server and on the control page, from one definition (`ui.rotate_keys`): SSH keys,
    service secrets, Tang keys, the CA certificate (*Rotate…* keeps its kind of key, ⋮ for the others; *Finish now*,
    ⋮ *Undo…*) and the masters' WireGuard keys (*Announce new key…*, *Switch now…*, *Finish now…*, ⋮ *Cancel…* and
    *Back to the old key…*), each with who it waits for. Kiwi Server's is a dialog (`rotate NETWORK --porcelain`:
    the control node's word, else the network's folder); Controllers' *Rotate keys* row also shows a CA or WireGuard
    rotation under way.
  - `GET /api/devices/{name}` carries `vpn_next` while a master's WireGuard key is being rotated: the Kiwi app follows
    the switch as the agents do.
  - **Finish waits for everyone.** Finishing is refused while a machine or desktop is behind: a machine agent older
    than agent 2, one that has not reported the new CA or the new key, a standby master not switched; the message
    and the row name them. The agents say what they have in their reports (machine agent 3, Kiwi Agent's agent 20:
    the CA's fingerprints, the master keys their tunnels name, a master's own VPN server key). For the CA it also waits
    for the restarts held for a machine's maintenance window: an app that reads the CA or the proxy's certificate only
    at its start (Vault, Paperless, Immich, the backup client, Kanidm) has the old one until then. Once nothing waits,
    the control node finishes by itself after a day (an audit line and a notification); the row says when, beside
    **Finish now**. `--skip MACHINE` leaves one out on the command line.
  - **The switch comes in the master's maintenance window**: the control node switches once every machine and
    desktop with a tunnel to the master has the new key (at once when the master has no window). **Switch now**
    stays. After **Back to the old key** it does not switch again by itself.
- **A new certificate is served at once, nginx reloads** (kiwi-stack 0.9.51): the reverse proxy's certificates and
  keys are written in place and nginx reloads, without a restart and without waiting for the maintenance window.

## 2.339.1 — invites bind the network's CA by 128 bits; no stale restarts after an apply

- **Controller invites bind the network's CA by 128 bits** (security fix): an invite ended with 8 hex digits of
  the SHA-256 of the network's CA (32 bits). Whoever answers in the control node's place on the Wi-Fi where a
  controller joins (its router, its DNS) could make a CA that matches them in minutes on a GPU, and so take the
  invite's code and join the network as a controller with it. An invite now ends with 32 hex digits, and Join as
  controller compares all of them. **An invite made before this update (8 digits) is refused** with "from an
  older kiwi-server": invites that are out when the control node is updated cannot be used, make new ones. The
  fingerprint the status page, `ca_mark` in `/api/registry` and Linked networks show is 32 digits as well. A
  desktop's join code and link (Kiwi Agent) proved the CA in full already. Kiwi (Android) takes 32-digit invites
  as it is; it needs its own update to refuse 8-digit ones, and to read the longer `ca_mark` (a Kiwi from before
  compares 8 digits of its own with it and calls the network not trusted). `docs/design/phone-vpn.md` names a
  limit of Auto-connect: a hostile router that relays port 443 to a reachable endpoint of the network passes the
  site check.

- **A desktop's page and a machine's Audit log tab on the model** too: `ui.desktop_place` (its hero, ⋮ with Remove…
  last, Overview with Update OS and Apply profile, Settings as one form read back by `ui.desktop_changes` on both sides,
  Jobs from `kiwi-server control orders --porcelain`); a machine's Audit log tab on the page is the Audit log's place.
- **The UX review's findings, once in the model for both**: a problem's and a readiness gap's buttons do what helps
  (`facts.ACTIONS` and recovery's `do`: Back up now, Restart, Log, Prune now…, Apply, Check now, Unlock disk, the right
  settings section) instead of naming a place; problem rows with bordered buttons apart from the chevron, *Unreachable*
  said once, the VPN question only in Kiwi Server; *Add smartphone or PC…* everywhere, *Add desktop…* and Add machine's
  Desktop the same flow at its desktop step; Add machine's primary button in its header bar and Enter in a dialog's
  entry rows presses its primary button; a machine's banner with its one next step (Unlock disk, Wake, Check now),
  each action once, Preview off with its reason while it does not answer; NBDE offers Unlock disk beside a machine that
  waits; a back button on Kiwi Server's sub-pages; Backups as one list with one ⓘ; a phone's last step ends with Done
  and Add another; Remove… last in every ⋮, after a line; Machines' bar at the foot when something is ticked; empty
  states that say what to do; Find's kinds *action* and *app*, the desktop states Reporting · Away · Not enrolled;
  long explanations behind the ⓘ.
- **Lost controller is no longer a group on Controllers** (the owner, 9 Dec 2026: it made the network look as if it
  would break by itself): a controller's ⋮ has *Lost or stolen…*, and Recovery and Find lead to *Rotate keys* as
  before; Controllers shows a *Rotate keys* row only while a rotation still waits for machines. The page's switches
  and dialogs look as Kiwi Server's (26 px switch, AdwAlertDialog's background and heading).
- **The control page at a phone's width as Kiwi Server at its narrowest** (the UX review's finding 14): under 760 px
  the header bar's first button (and the bottom bar's More) opens the sidebar over the page, with Find, ☰, +, the
  areas, the machines by state and the secret store; menus, a group's ⓘ and the Preferences come up as sheets from the
  foot, a question as a bottom sheet; at least 44 px to tap; tables leave out the columns Kiwi Server leaves out and
  give way instead of reaching past the screen (Devices' names no longer run into their addresses); *Update network…*
  goes into the ⋮ beside it, as in Kiwi Server's narrow window; Settings' sections are a list that opens a section,
  its back button (or the browser's) returns; Save at the foot stays in its place until something was changed; a
  machine's tabs fit. From 760 to 860 px the sidebar stays beside the page, as in Kiwi Server. Adding a phone as
  controller says live whether it has scanned its QR code yet. Pictures, and a check that nothing reaches past 390 px:
  `tests/drills/phone-width-shots.sh`.
- **Kiwi Server's settings look as the page's** (the owner, 9 Dec 2026): a small info mark instead of the "?", no pencil
  beside a value (it is typed in place), *set here* where a machine sets a value itself, and a Clevis binding's Tang
  servers as switches in sight on both sides.

- **One definition of a place, drawn by Kiwi Server and by the control page** (the owner, 8 Dec 2026: "it still
  differs a lot", then "like i prefer the gtk gui"). `lib/kiwiserver/ui.py` says a place once: its groups, rows,
  buttons, tiles, tables and header, in Kiwi Server's words and order, with Find (Ctrl+K), the main menu and the
  sidebar's foot. Kiwi Server draws them with libadwaita's widgets (`KIWI_UI=classic` draws the old code); the
  control page draws them with `KIWI_UI=shared` (or `?look=shared`) as HTML in libadwaita's own measures (its 1.10
  stylesheet), with Kiwi Server's sidebar, Find in the same place with the same results, and Help in the main menu.
  On the model so far: Home, a machine's Overview, **Controllers** as approved in #576 (Add controller… in the
  heading, descriptions behind the ⓘ, *this controller* as a tag, invites with ⋮ Revoke…; the same groups in the
  same order on both sides; Lost controller is its own page on the control page) and **Machines** (Kiwi Server's
  table: the counts as filters, the filter, the bar for the ticked ones, a fold per site; the standby master's row
  now in Kiwi Server too, *Settings for every machine* in the ⋮ on both), **Services** and **Backups** by machine,
  **Recovery** (the readiness checks with Kiwi Server's icons, each scenario a row that opens, a button for each step),
  **NBDE** (the power cut once on top, each machine with its switch, the Tang servers it is bound to inside its row)
  and **Devices** (the devices on the VPN and the desktops as tables: group, VPN address, traffic; state, OS, VPN,
  disk, OS updates; under ⋮ what to do; Kiwi Server gains the page's columns, counts per group and filter, the page
  Kiwi Server's Add desktop…), the **Audit log** (its filters as linked buttons, a group a day) and **Module sources**
  (each source with Update, its repository and Remove under ⋮; the form to add one), and **Settings**, for every
  machine and a machine's Settings tab (Kiwi Server's sections beside the one looked at: Machine with its next
  install folded, Role, LAN, OS updates … Advanced, then Add or remove… and a section per app; on the page all of
  them in one form whose Save and Save and apply stay at the foot, Enter is Save, and Apply is offered after a save
  that changed something; *Only what it sets itself* on both; a setting sent back unchanged changes nothing). Home keeps the page's first
  line (how the network is), its Devices tile and its Shortcuts on both sides, and Kiwi Server now lists the services
  that do not answer (Services down; `/api/status` carries them as `silent`). **Accounts** (the numbers, sign-up
  requests with Accept and Deny…, invite codes with a form to make one, each account opening to Admin, Desktop login
  and the game page, Reset link, Erase everywhere… and Delete… under ⋮; single sign-on; XMPP's sign-up), **Access
  rules** (each group with what it reaches now, opening to a switch per machine and service; the onion services; a
  new group with its initial access; one form and one Save on both, read back the same way: `ui.access_changes`,
  `access.change_argv`) and **Linked networks** (how to link one, then each linked network's settings in one form;
  with none, a page that says so and offers *Link a network…*) are on the model, and a machine's **Services** tab
  (its services, then its containers with ⋮ Restart, Stop…, Start, Log, and the kiwi-server units) and **Backups**
  tab (its backups, then Warm standby: Move…, Switch over). The page's former look stays for a while: `?look=classic`
  for one page, `KIWI_UI=classic` for all of it; the shared look is the page's default now. The page draws Kiwi Server's icons by the names Kiwi Server asks its icon theme for, from Papirus (bundled in
  lib/kiwiserver/icons, GPL-3.0, its notice there).

- **The inside of the control page looks like Kiwi Server's** (the owner, 8 Dec 2026: the page as an app, not a
  website). Lists are libadwaita's boxed lists: rows of the same height with a line between them, what a row is or
  does on the left with one grey line under it, its buttons on the right. A machine's *Actions*, its problems, Home's
  notices and *Problems*, Controllers, NBDE, Backups, Recovery, the audit logs, Module sources and the restore
  points are such rows; a group of settings is a list with a setting per row (its name on the left, its field on the
  right) and the rarer groups are rows that open, in one list. Long explanations went behind an ⓘ beside the words
  they explain. The numbers on Home, a machine, Services and Accounts are compact tiles: the number big, its words
  small under it, without the bars. A machine's tabs are a view switcher in the middle with a drawing each, in Kiwi
  Server's order (Overview, Services, Settings, Backups, Audit log); its settings show the same tabs, a desktop's
  page its three. Colours, fonts, corners and buttons are libadwaita's, light and dark (Adwaita Sans where the
  computer has it, the accent blue unless the network sets its own colour). The Devices and Desktops tables stay
  tables, as the Machines table (ui.md). Nothing was taken away, every question before an action stays, and the
  words are the same; it works without JavaScript and on a phone.

- **The control page has Kiwi Server's header bar** (the owner, 8 Dec 2026: "the webui should look and work like an
  app and not like a website: '<- Home' looks like from a website"). Every page has one bar at the top: the back
  button (to the place above, as an icon with its name as tooltip) and *Check now* on the left, the place's name and
  one line in the middle (*checked 18:06*, a machine's full name, *managed desktop*), the place's ⋮ on the right. The
  "← Home", "← Machines", "← Devices" … links and the headings that said the bar's name again are gone; each back
  link's place is the back button's, and an area of the menu needs none, as in Kiwi Server. Back goes the way one
  came when one came from the place above, Alt+Left goes back, Escape closes a menu and the arrow keys go through
  it. A machine's page and its settings light up Machines in the menu, as in Kiwi Server. A machine's and a
  desktop's ⋮ sit at the bar's right end. Pages change without a flash where the browser can (view transitions),
  the menu keeps where it was scrolled to, and a long page no longer shifts the content sideways. Without JavaScript
  every part works as a plain page.
- **No held restarts after an apply**: a machine's page named restarts "in its maintenance window" from its report
  of before an apply, which had restarted them (the lab, 9 Dec 2026: ctl after it applied itself, a part it no
  longer had among them). A report older than the machine's last apply says nothing of held restarts any more, and
  the control node's own machine reports at once when it has applied itself, as other machines already do.

## 2.339.0 — one Add for phones and computers; one word per thing; Apply only when something waits; reinstall over the network

- **Reinstall over the network** (`kiwi-server netboot`, docs/design/local-first.md, 2): the `netboot` app of a
  node (kiwi-modules) installs a machine of its site at its next network boot (PXE), with the installer its
  install media carry, made by the same functions: Fedora CoreOS's live PXE system with the options of `iso
  customize` (`iso.customize_args`, shared now), Debian's netboot installer with its preseed and files.
  - **Secure Boot can stay on**: UEFI machines start through their distribution's signed shim and GRUB, BIOS
    machines through iPXE.
  - **The machine's own file over HTTPS only**: the loaders fetch public files over HTTP (the kernel, the initrd
    and a small initrd with the network's CA and where the file is); Ignition (`config.merge`, with the file's
    checksum) or Debian's installer (`url=`) fetches the machine's own file over HTTPS from the netboot node and
    checks its certificate, which kiwi-server issues for the node's LAN address at render (`netboot.address`,
    `tls_fullchain`, `tls_privkey`; names certificates take IP addresses now). The node keeps it in RAM and gives
    it once, to its MAC only, for a day at most.
  - **Machines pull**: with a control node (this folder joined to it) `--yes` is a job there (`netboot`): the
    control node makes the installer and keeps it in RAM, the netboot node's machine agent learns of it with the
    answer to its report (signed), fetches it from `GET /api/netboot/MAC` (signed request, sealed and signed
    answer) and hands it to the app; when the machine took it, the control node drops it and writes it in the
    audit log. Without a control node kiwi-server hands it over over SSH, as before.
  - **BootNext**: a running UEFI machine gets a one-time boot from its network boot entry (efibootmgr), so its disk
    stays first; `--restart` restarts it at once (with a control node: once the netboot node holds the installer).
  - Pi-hole as the LAN's DHCP server on the netboot node answers the network boot itself (kiwi-modules).
  `--out FILE` writes it for a node by hand, `--cancel` takes it off, without a machine it lists what waits. Tried on
  virtual machines (`tests/drills/netboot-vm.sh`, `netboot-pull.sh`, `netboot-pihole.sh`): CoreOS and an encrypted
  Debian with Secure Boot on, CoreOS with BIOS through the control node, a CoreOS reinstall by BootNext with its
  disk first, CoreOS through Pi-hole's DHCP. kiwi-modules 0.160.0 (the `netboot` app) is vendored.
  After a review (8 Dec):
  - A netboot node needs an encrypted disk bound to Tang servers (the owner's rules: secrets enforced, encryption
    for all): the control node hands installers only to such a machine that runs the `netboot` app, by the network
    and by its last report; `--yes` refuses others, and `validate` says it for the `netboot` app on a plain machine,
    also one accepted as it is for itself.
  - A machine waits 24 hours at most: `--hours`, the control node's job and the node's app refuse more, NaN and
    infinity.
  - A cancel no longer fails in silence: the machine agent keeps its note of an installer until the app dropped it
    (again with the next report), and a node is told to drop one it holds that the control node does not name.
    A new installer whose fetch fails takes the old one with it.
  - The control node lets an installer go once the netboot node holds it; what waits where is on its disk (no
    secret), so a restart loses nothing in silence: one lost before the netboot node fetched it is said in the
    audit log, one held there stays. Past its time it goes by the control node's timer. `--restart` waits for the
    netboot node's word (its first download takes minutes), up to 30 minutes, and ends at once when it could not
    take the installer.
  - Fedora CoreOS's live PXE files are checked against Fedora's signatures (`coreos-installer download -f pxe`, as
    for the ISO), then against the stream's checksums the netboot node checks its copies against.
  - The installer brings up the card the machine started from (`BOOTIF=`). `--mac` refuses another machine's MAC
    address. Over SSH the netboot app is reached with podman or docker.
  After a re-review (8 Dec):
  - **A machine's facts read the disk that holds /var/lib** (as the netboot node's check does), not the first LUKS
    device found: a plain system disk beside an encrypted data disk said "bound", and the secrets bundle went to it.
    The facts script changes on every machine with its next apply.
  - **Swap**: a netboot node whose swap is on a plain disk (a partition or a file) gets no installer, with the
    reason; zram, encrypted swap or none is fine (its facts and the SSH check say which). Where the system takes it
    (Fedora CoreOS, uCore, Debian 13), the app's RAM is `noswap` (kiwi-modules).
  - A node that could not take an installer (no TLS certificate, say) no longer fetches and decrypts it every
    minute for a day: the control node names it no more, drops its copy and says why on the machine's page (its
    history) and the node's; a new request starts again. A control node that did not answer, or an app that is
    starting, is tried again with the next report.
  - The control node's sweep no longer takes an installer the job is still queueing (its record comes a moment
    later) and says "lost" only for one queued before the control node started.
- **More of the page for Kiwi (the Android app), as JSON on the page's own functions.** `GET /api/store` says what
  *Rekey to hybrid* would do (`can`, `why`, `join_again`; the controller asking keeps its access). A machine's
  *History* and the *Audit log* with their filters: `GET /api/machines/{name}/history?show=` (`own_answered`: false
  when the machine did not answer) and `GET /api/timeline?show=`; `/api/activity` stays. Controllers' forms:
  `POST /api/control/password` (the control page's password, the form's checks), `GET`/`POST /api/sshca` and
  `POST /api/sshca/sign` (`{certificate, days}`), and `POST /api/store/lock` (*Close the secret store now*). A
  change needs a controller's token and is written in the audit log under that controller; a read takes the page's
  login too. Passwords go into no log, audit line or answer.
- **Rekey to hybrid no longer says the Kiwi app cannot join again.** Since kiwi-app 0.1.113 it makes a key of the
  secret store's kind, a hybrid one included, and joins again with a controller invite like any controller; the
  page, Kiwi Server and docs/security.md say so.
- **Kiwi (the Android app) can remove a desktop and link a network by its link file**, on the page's own functions:
  `DELETE /api/desktops/{name}` is a desktop's *Remove…*; `POST /api/federation/invite` gives this network's link
  file as *Download link file* does, and `POST /api/federation/accept` takes the other network's as *Link network*
  does. A network linked already answers 409 unless `again: true` takes its link file again. Removing and taking
  are written in the audit log under the controller. Also: linking a network again (its link file taken again, or
  `kiwi-server link A B`) made it the exit of every group where it had been the exit of some groups only (*Only
  these VPN groups*); those groups stay now. An error about a pasted link file no longer names the file it was put
  in for the command, and the page no longer says to hand on a file of this network that was gone already
  (*Download link file* gives it).
- **Settings say one name per thing** (page and Kiwi Server, the word list of 8 Dec 2026). The section *Disk
  unlock* is *NBDE*: *Clevis binding*, *Switch Tang server*, *Automated unlocking*, *Unlock window (minutes)*,
  *Threshold*, *Tang URLs*, *SSH in the initramfs*, *Tang servers for the secret store*, *Leash (minutes)*; *Open a
  disk that waits at boot* is *Remote unlock*. Elsewhere *Host name*, *Operating system*, *Muted warnings*, *Suspend
  from*, *Install over VPN*, *App naming*, *Warm standby*, *Preset*, *Its apps*; the sections *Local admin user*
  (*Console password*), *LAN* (*Static IP address*, *Default gateway*, *Network interface*, *…its MAC address*,
  *Static address pool*), *OS updates* (*Automatic OS updates*, *Maintenance window days*, *start*, *length*) and
  *Notifications* (*Incidents also to*); *OS image*, Debian's *LUKS password*, *Units to enable*. No help text names
  a command any more: each says which button does it (*Unlock disk*, *Power on*, *Unlock window*). Kiwi Server's
  Wake-on-LAN button is *Power on*, as on the page. Only words changed: every setting and its key are as they were.
- **The message of the day reaches the machine.** `motd` was written only by the install: a change was saved,
  did not count as a change and never reached the machine. The role script now writes `/etc/motd` from it at
  every apply, so a change counts and applies. Not set: the file is left as it is, unless it still holds the
  message the network wrote last, which is then taken back. A machine with a message counts as changed once
  after this release.
- **Documents for audits: the machines and their apps.** The lists are `06-machines-and-apps.md` and
  `06-maschinen-und-apps.md` (before: `…-and-parts`, `…-und-teile`); the German documents say *App* and
  *Tang-Server*, both glossaries *App* and *Tang server*. A folder written before keeps its old file beside the
  new one: nothing on disk is renamed.
- The control page's *Services* says plainly what *Settings* and *Admin page* are; a yes/no setting's "As for
  every machine" says *yes* or *no*, not *True* or *False*.

- **A service is called by its module's title, read from the module** (the word list of 8 Dec 2026). The status
  page, the start pages, the Machines table, Kiwi Server's lists, the messages, `kiwi-server status`, the list
  of where a person's data is (Erase) and the English compliance documents no longer keep their own copy of the
  titles: they read module.yaml, so they cannot drift again. Kept here, by module name, is only what module.yaml
  does not hold: what a service is for in a few words, the two sites of the downloads app, the control page, and
  a short name for Kiwi Server's narrow list of settings. Words that change: *Accounts* → *Accounts (Kanidm)*,
  *Hub* → *Hub (kiwi-framework)*, *Nostr relay* → *Nostr relay (strfry)*, *Backup server* → *Backup server
  (restic)*, *Photos* → *Photos (Immich)*, *XMPP (public)* → *XMPP*, *Ai* → *Local AI (llama.cpp)*; in Erase
  *Nextcloud* → *Files (Nextcloud)* and the like; in the compliance documents *Control page* → *Control node
  (kiwi-server)*. Kiwi Server's list of settings: *VPN client*, *Control node*, *Onion services*, *Local AI*,
  *Game servers*, *Package and image cache*, *Tor SOCKS proxy*, and *Backup* / *Backup server* / *Tang server* /
  *Virtual IP* where the new titles gave *restic* twice, *NBDE* and *VRRP*.
- **The background service on a desktop is the machine agent** (word list, row 13): the desktop's page and Kiwi
  Server say *Machine agent: version N* and "the machine agent takes the job with its next report"; *Kiwi Agent*
  is only the app on the desktop. The page's checkbox for a desktop's VPN says *On the VPN*, as Kiwi Server does.
- **The docs say plainly what happens on the VPN** (the owner, 8 Dec 2026: "VPN peer" in a sentence is
  "complete non sense"): "puts it on the VPN", "is on the VPN already", "a one-time VPN key", "its WireGuard
  key". "Peer" stays only where a page explains WireGuard's own config and in the word list.

- **Popup menus on the control page and in the Kiwi Server app** (the owner, 8 Dec 2026: "maybe use a nice popup
  menu and then ppl can choose what to add"). The + beside the network's name opens one menu of what to add, each
  entry a drawing, a name and one line, the same list in the same order on both: *Smartphone or PC*, *Machine*,
  *App* (which machine, then the apps in its settings), *Account*, *Linked network*, *Controller*; each opens the
  flow that was there. A machine's rarer actions (*Reboot…*, *Power off…*, *Measure the MTU*, *Apply again…*,
  *Rebuild…*, *Remove…*) moved under its ⋮; *Check now*, *Preview*, *Settings*, and *Apply* while something waits
  stay in sight. Device, desktop and controller rows have one ⋮ instead of a row of buttons, and so has a desktop's
  own page. Nothing was taken away and every question before an action stays.
- **Controllers is one list, on the page and in Kiwi Server** (the owner, 8 Dec 2026: "Add Controllers looks ass,
  same for In sync"): the controllers, each with its note and a ⋮ with *Remove…* (never this controller, the control
  node's own key or the recovery key), *Add controller…* in the heading line, the controller invites not used yet
  under *Invites* with ⋮ *Revoke…*, and the kind of the keys under it. Kiwi Server lists them through the control node
  (`kiwi-server control controllers NETWORK [--remove NAME]`, GET and DELETE `/api/controllers`); its *Network data*
  says where the network data is kept (*Change…*) and has *Sync now* and *Compare…* in its header, in place of the
  groups *Add controller* and *In sync*. The page folds the steps of *Lost controller*; a step under way stays open.
  Then in libadwaita's way, on both: each group's header holds its title, its ⓘ and its buttons; each controller row
  says what it is (Kiwi Server on a computer, the Kiwi app on a phone, the control node, the recovery key; the control
  node notes it at the join, `client` in `POST /api/controller/join`), *this controller* is a tag; *Controller
  invites*, *Controller keys* (*Rekey to hybrid…*), *Kept on*, *Sync* and *SSH CA* (*Create…*) are rows.
- **No "from the command line" in the Kiwi Server app**: a machine whose name does not resolve gets *Apply over IP
  address…* (`apply --ssh`), and a secret store that does not open offers *Open with recovery key…*
  (`secrets unlock --identity -`, a new form of `--identity` that reads the key from stdin, so it is never written
  to a file). The control page offers *Apply over IP address* too; it had the recovery key already (*A new password
  with the recovery key*).

- **A master keeps its route of the mesh when its VPN server restarts** (kiwi-stack 0.9.50, kiwi-modules 0.159.0).
  On a master the proxy and DNS live in the VPN server's network namespace; a restart of the VPN server alone (by
  an apply, by hand, after a crash, by an update of its image) took the host's route of the mesh with it, and the
  master reached no machine of the mesh and could not report to the control node until the next start of the whole
  stack (lab, 8 Dec 2026: three hours on gate). The route is set again after an apply's restarts, after held
  restarts, and by the VPN server's own unit after each of its starts (`kiwi-stack mesh-route`; on a node the VPN
  client's unit). Also: a restart noted for a part taken off the machine since is dropped; before, the control
  node's proxy restarted at every apply. Tried in the lab on gate: the VPN server restarted by hand and killed, the
  route stayed and its reports to the control node went on.
- **Apply of the control node's own machine is not done three more times.** It applies itself detached and says
  so instead of *applied*, so the control node kept it among the applies that wait and applied it again after
  the next three looks (each restarting its proxy), then wrote "gave up applying … by itself" into the audit log.
  Found in the lab on 8 Dec 2026.
- **Add machine and install media from Kiwi** (the Android app): the control page's *Add machine* as JSON, on the
  page's own functions. `GET /api/machines/add` gives every kind and install method with the fields of its form;
  `POST /api/machines/add` does what that form does (a node with install media, the starter stick with its setup
  code, a running Debian machine or board with its login's password, a bare machine, a board's disk image, a master
  at netcup or elsewhere, a standby master, a desktop, a router), with `{error, wrong: {field: why}}` and 409 for a
  taken name. Beside it `POST /api/machines/take-in`, `POST /api/machines/adopt` and `POST /api/routers`; a password
  goes only to its job's input. A login at the hosting provider for a running network: `POST
  /api/hosters/{provider}/login` and its state with the account's servers. Install media for a controller: `GET
  /api/machines/{name}/media` and `/api/desktops/{name}/media` stream the file with its SHA-256 and `Range` (a phone
  goes on where a download broke off), each download in the audit log; `?info=1` says whether they are there or
  being made; `POST` makes or removes them. A desktop's install settings: `GET` and `PUT
  /api/desktops/{name}/install`. `/api/steps` and `/api/machines` say each machine's install media; a `desk-build`
  sent to `POST /api/jobs` is made with its enrolment code, as the desktop's page makes it.
- **"Changes not applied yet" names only what is.** A machine is listed when what the network says for it
  (its settings and files, its data disks, its post script, what other machines give it) is another than at its
  last apply. A newer kiwi-server alone (its library, kiwi-stack, the role's steps, the control page's image of this
  release) is no longer a change: those machines are `newer_release` in `list --porcelain` and `/api/machines`, and
  Home and Kiwi Server's overview say so in one quiet line with *Update network*, which brings it to them. Before,
  every release with a new library listed every machine, and the control node's own machine was listed after every
  network update. A machine last applied by an older release counts as before until its next apply.
- **Certificates are renewed in the last third of their life when that is shorter than the usual window.** A Riseup
  certificate (ten days before it runs out) or a host certificate (`tls.cert_days` of 30 or fewer) that lived fewer
  days than that was fetched or issued anew by every render, and its machine had changes not applied yet, always.
  A render that renews a certificate notes it (`renewed` in the network's state), and the control node applies a
  machine whose certificate was renewed after its last apply: before, the machine kept the old one until it ran
  out (the control node's six-hour check found the new one not due, and Riseup dates its certificates back).
- **The Kiwi Server app asks for Apply only when something is not applied** (the owner, 8 Dec 2026: "why always
  apply?"). A machine's view has one Apply, in its Actions: suggested, with the line *Changes not applied yet* under
  its name, only when it is in the listing's changed machines, its own settings were saved after its last apply, or it runs
  and was never set up; a machine that keeps itself current never gets them. Otherwise its Actions and its menu
  offer a plain *Apply again…* ("only needed after a repair"); the Machines bar's Apply is suggested only for ticked
  machines with changes, and the window's foot offers Apply for changed machines everywhere but on a machine's own
  view. No Apply in the header any more. Toasts after a save say what is not applied yet instead of telling to apply.
- **The Kiwi Server app says one name per thing** (the word list of 8 Dec 2026): what runs on a machine is an
  *app*; *controller* for a computer that manages the network (*Add controller*, *Join as controller…*,
  *Lost controller*), *desktop* for a person's computer (*Add desktop…*, *Enrolment code*, *Update OS*), plain
  words for being on the VPN (*On the VPN*, *puts it on the VPN*, never "its place on the VPN"), *Full tunnel* /
  *Split tunnel* for the traffic and the kill switch, *Tang server* and *automated unlocking* for rings and
  auto-unlock, *LUKS password*, *secret store* (*Open*, *Close*, *Idle timeout*,
  *Rekey to hybrid…*), *Back up now*, *Restore*, *Rotate*, *Mute*, *Acknowledge*, *Reboot*, *Power off*, *Adopt*,
  *Audit log*, *Network map*, *Problems*, *Open fleet file…*, *Restore network…* and the states *OK*, *Warning*,
  *Critical*, *Suspended*. Only words changed: every button, command and setting is where it was, and no text
  shows a shell command any more. Its settings' base fields come from the control page's (form.py), one copy of
  their words; the single sign-on rows are named by their module's title.
- **The control page says one name per thing** (the word list of 8 Dec 2026): NBDE, Tang server, LUKS
  password, secret store, network backup, Back up / Restore / snapshot, Full tunnel / Split tunnel, Group,
  controller (*Join as controller*, controller invite), desktop (enrolment code), app for what runs on a
  machine, the state words OK / Warning / Critical / Unreachable / Pending, Audit log, Network map, the
  Kiwi app first. Explanations sit behind an ⓘ. A machine's page offers *Apply* as its first button only
  when a change waits; otherwise *Apply again* stays at the end of its Actions. The API answers under the
  new names too (`/api/machines/NAME/…`, `/api/machines/report`, `/api/desktops`, `/api/desktops/report`,
  `/api/desktops/enrol/CODE`, `/api/controller/join`, `/api/adopt`, `/api/store/rekey`, `/api/bundle/KIND`);
  the old routes keep working. The Machines filter takes `app:` beside `part:`, and the old state words.
- **The words of the command line and the messages follow the word list** (docs/design/decisions.md, 8 December
  2026): one name per thing, the industry's where there is one. In the help, every message, the problems and hints
  the control page shows, and the Recovery report: *network* (not fleet; the fleet file stays the file), *machine*
  (not host), *controller* (not "this computer"; Controllers, Add controller, Join as controller, controller
  invite, controller key), *desktop* and *enrolment*, *device* (a sentence says it is on the VPN, never "its place on the VPN" or
  "VPN peer"), *app* (not part), *container*, *NBDE* with *Tang server*, *Clevis binding*, *automated unlocking* and *LUKS password* (not
  ring, auto-unlock or disk key), *secret store* that is opened and closed, *hybrid keys* (not combined),
  *network backup*, *network data*, *snapshot*, *offsite copy*, *warm standby* and *replica*, *switchover*,
  *runbook*, *linked network* and *link file* (not partner and card), *onion service*, *XMPP*, *maintenance
  window*, *status check*, *default gateway*, *static IP address*, *virtual IP*, *hosting provider*, *full tunnel /
  split tunnel*, and the states OK, Warning, Critical, Unreachable, Pending, Waiting for unlock, Suspended. Our own
  apps are named: Kiwi, Kiwi Server, Kiwi Agent. New names for commands and options, the old ones keep working:
  `device add|remove|qr` (`enroll`, `qr`), `desktop` (`client`), `adopt --code` (`take-in`), `container`
  (`service`), `preview` (`plan`), `warm-standby` (`standby`), `switchover` (`switch`), `renumber` (`move --mesh`),
  `runbook` (`gone`), `link` (`federate`), `nbde` (`unlock` without a machine), `ram-watch` (`watch`),
  `secrets open|close|rekey --hybrid` (`unlock`, `lock`, `move-pq`), `control events` (`control watch`), and
  `--reuse-peer`, `--os`, `--default-gateway`, `--skip`, `--hybrid-keys`, `--luks-password-file`,
  `--backup-passphrase-file`, `--from-machine`, `--ssh` (restore), `--address` (next), `--time`, `--action`,
  `--force` (onion), `--lan-address`, `--self-contained`, `--vpn-subnet`. The help names the new ones and lists
  what it left out before (`add … standby`, `control diff|ring|activity|run|events|ack|order|orders`,
  `desktop policy`). Network backups are signed since 2.170.0: the restore no longer says otherwise. Fleet-file
  keys, module names, API routes and JSON fields are unchanged.
- **kiwi-modules 0.158.0 vendored** (with 0.157.0). The apps and their settings have the names of the word list:
  *DNS server (Pi-hole)*, *VPN server (wg-easy)*, *Tang server (NBDE)*, *Control node (kiwi-server)*, *Host name*,
  *Data directory* and so on; the logins carry the same names. Of the master itself a VPN group now reaches only
  the names (DNS) and ping, Tor's SOCKS port when it may use the Internet, XMPP when it has every app or every
  node, the admin pages with its admin switch, and what is named for it (`all`, the master's name, `gate:22`).
  Before, it reached every port the master listens on at its VPN address, SSH and Tor too (docs/network.md, Who
  may reach what).
- **What a linked network shares, in the Kiwi app and on the status page**: `GET /api/registry` (and
  `/api/v1/registry`) has `linked`, one entry per linked network: `network`, `domain`, `ca` (its CA's certificate
  when your devices may import it, else `null`) and `services` with the fields of the network's own. The names are
  those its DNS tells the master for this network; `ok` and `uptime` are `null`, as this network does not check
  them. The status page shows them under *Shared by* the network's name.
- **Home's next steps for the Kiwi app**: `GET /api/steps` gives *Still to set up* as JSON, one step per card, with
  the card's sentences as plain text and each button as the job `POST /api/jobs` takes (`only`, and `at` where the
  card asks for the machine's address), or as a page to open. The page's questions before installing at a hoster and
  before the page moves come along as `confirm`. `?machine=NAME` gives one machine's card, and on a machine that is
  set up the steps of its first install again. A controller's key or the page's login; it only reads
  (docs/control.md).
- **Start a network from the Kiwi app** (docs/control.md, From the Kiwi app; docs/design/starter.md). A machine
  that waits for its first run answers `GET /api/setup` with the page's questions (`steps`, `found`, `free`,
  `this_machine`, `code_state`) and `POST /api/setup` `{code, answers, password, controller: {name, key}, hoster}`
  with `{recovery_key, token, network: {domain, control_url, ca}, error}`. The page and the API share one code path; the
  phone's controller key becomes the secret store's first controller, so the phone manages the network at once.
  The store's keys are classic unless the answers choose hybrid keys (`store_keys: combined`), and a controller key
  of the other kind is refused before anything is made. Wrong answers give 400 with `wrong: {field: why}`; wrong
  setup codes count with the page's, and the fifth gives 429 with `locked_until`. The recovery key is sent with
  `Cache-Control: no-store` and never logged.
- **The hosting provider's sign-in for the app**: `POST /api/setup/hoster` `{code, hoster}` gives `{handle, url,
  user_code}`, and `GET /api/setup/hoster/{handle}` gives `{state, servers: [{id, name, address}]}`, the same
  sign-in as the page's *Sign in and pick it*. The page's own sign-in now also knows the code netcup shows.
- **The starter's QR code carries the page certificate's whole fingerprint**: `https://ADDR/#fp=<43 characters>`, the
  SHA-256's 32 bytes in base64url without padding, so the Kiwi app trusts exactly that certificate. The fingerprint
  is now worked out from the certificate file the page serves (a test compares it with the certificate a connection
  gets). The QR code stays at version 4, and the address, the fingerprint and the setup code come after it, right
  above the login prompt: all of it fits on a console of 80 x 24, and no line wraps.
- **The first run keeps its recovery key and is alone** (review of the above): once the network is made,
  `POST /api/setup` always answers 200 with `recovery_key`; a token or network details that fail are `null`, and
  `error` says to log in on the control page with the password. `GET /api/setup/hoster/{handle}` gives 409 after
  the first run and while the machine is adopted, as the other setup routes and the docs say. When another
  network's control node adopts the machine (`/api/join-me`), that is marked under the lock before its SSH step: a
  first run or a restore from a copy that starts meanwhile is refused, one under way finishes first, and an
  adoption that fails clears the mark.
- **A new network has its CA certificate at once**: the first-run setup makes the network's CA as the first apply
  would (same folder, days and name constraints), so `GET /api/ca` answers right away. Without openssl the first
  apply makes it, as before.
- **One *Add a phone or computer*, on the control page, in the app and in the API** (docs/control.md, Add a
  phone or computer). It asks first what the new thing is: a *Smartphone*, or a *PC or laptop* (*Desktop*,
  *Managed desktop*, *Only its VPN*), then only what that kind needs. Home's tile, the Devices page's button,
  the app's Devices area and its search lead there; the earlier forms are its steps, and Controllers'
  *Add controller* stays.
- **A phone that is a controller gets one QR code** (docs/design/phone-vpn.md, One QR code), and the same
  as a `kiwi://` link (*Open in Kiwi app*): the invite, its name and group, and a one-time VPN config
  (`NAME-join`, only the network) so the Kiwi app reaches the control node from anywhere. The one-time place
  is in a group of its own, `kiwi-join`, that reaches only the control page (made, and applied on the masters
  and the control node's machine, when the first code needs it; no code until each of them is known to have its
  rules). It is noted before it is made, ends with the invite, two minutes after the phone made its own place or
  an hour after the join, and each master and standby ends it by itself as well, also while the control node is
  locked: a timer there waits for the VPN server, puts a key nobody holds in place at once, then deletes the place
  through wg-easy's API (keys given meanwhile given again), and tries again when that fails; an apply sets the
  timer again, or ends the place when its end has passed. Its note stays until every master took it off; one that
  is left over is a problem on Home and Devices. A device name ending in `-join` is reserved for these places. The
  Kiwi app's side is not built yet.
- **Controller** is the checkbox's word (with an info mark: it may manage the network), and **Add controller**
  the Controllers page's button. It is ticked by itself only on a phone in a group that opens the admin pages,
  never without groups; only such a group may have it, and when the page cannot read what a group reaches it
  makes no controller. The app's controllers are made by the control node too.
- **Invites:** several can be out at once. Controllers, *Invites out* lists them (for whom, by whom, until when;
  never a code) with *Withdraw*, in the app too, and `GET`/`DELETE /api/invites`; `kiwi-server control invites
  <fleet> [--withdraw ID]`. A wrong code costs its sender a wait (2, 4, 8 … seconds, up to fifteen minutes)
  and voids nobody's invite; before, three wrong codes from anyone voided the invite.
- **`GET /api/add` and `POST /api/add`** for the Android app and the desktop app; **`kiwi-server control add
  <fleet> phone|vpn|desktop|managed <name> [--group G] [--manage] [--traffic everything|network]`** asks the
  control node for the same.
- **The words of a device's group and traffic.** The field is *Group*, and each group says what it may reach
  in the words of Access rules ("admins: everything, admin pages", "exits: nothing of the network, only the
  Internet through the VPN"), with an info mark. What goes through a device's VPN is *Traffic through the
  VPN*: *Everything* or *Only the network*, on the forms, in the Devices table, on *Change* and in the app. A
  desktop starts at *Only the network*, as before; a phone and a computer with only its VPN at *Everything*.
- **Kiwi first where a phone scans a QR code**: "Open Kiwi on the phone: More → VPN (or VPN on its start
  screen), Scan a device's QR code", the WireGuard app only for a phone or computer without Kiwi, and one
  line on Android's own *Always-on VPN* and *Block connections without VPN* (Kiwi keeps its VPN on itself;
  blocking means no network at all while the VPN is down).
- **No browser keeps a page with a private key, an invite or a join code**: they are sent with
  `Cache-Control: no-store`.
- The documentation uses the word list; docs/words.md.
- The tests of the rekey to hybrid keys (tests/test_storemove.py) order their steps by events, not by sleeps and short
  timeouts: two failed now and then under load (locking while a rekey is under way; a control node slower than the
  controller's patience).

## 2.338.1 — the Unlock page's auto-unlock buttons work; the Android app manages computers, firmware and parts

- **Move a part and keep it ready from the Android app.** `GET /api/hosts/{name}/move` gives the machine's parts,
  the machines a part can go to and what another machine keeps ready of it; with `part` and `to` it gives the plan
  as the Move page shows it (`steps`, `notes`, `stops`), nothing done. `POST /api/hosts/{name}/keep-ready` `{part, to}`
  does what the page's *Keep it ready* does, audited under the computer asking. The page and the API use the same
  functions; an answer holds no secret and nothing of the plan the page does not show.
- **`GET /api/controllers` also gives `rotation`**, as the Computers page shows it (machines still on the old keys or
  secrets, when each was last replaced, the unlock rings): the app's "A computer was lost or stolen" says what is
  under way and offers *Leave out*.
- **Firmware updates from the Android app**: `GET /api/hosts/{name}/firmware` gives the page's offer (the updates,
  what restarts the machine, the two questions), and `POST /api/jobs` passes `at` for `firmware` and `firmware-now`,
  so the app installs exactly the updates it showed.
- **The computers that manage the network, for the Android app** (the app's "A computer was lost or stolen"):
  `GET /api/controllers` lists them as the Computers page does (names, no keys, which one is asking), and
  `DELETE /api/controllers/{name}` removes one as the page's *Remove*, audited under the asking computer. It never
  removes the computer asking, this node's own key or the recovery key.
- **The Unlock page's *Auto-unlock on/off* and *For N min* work.** Since 2.308.0 the page sent the ring's name, but
  the step that starts the job dropped it, so each press failed with "which ring?". The app's `POST /api/jobs` passes
  it now too (`module` for `ring-on`, `ring-off`, `ring-window`). A test presses the buttons.

## 2.338.0 — firmware updates from the page; move a store to combined keys, if you choose; the app sees sites

- **A classic secret store can move to combined keys, if you choose** (docs/security.md, Move a store to
  combined keys). The store's kind is shown as plain information: on the control page's Controllers ("Keys:
  classic", or "combined (classic + post-quantum)") and in the app's Locking. Beside a classic one, **Move to
  combined keys…** explains what happens, shows a new recovery key, and moves only after its last 8 characters
  are typed back with the control password (and this computer's key password, if it has one). Every way in gets
  a new combined key in one step: the new recovery key, the key of the computer that moves it, and the control
  password's (the same password, a new salt). The copy key comes from the new recovery key. Every other
  computer joins again with an invite; a key of the other kind left in its keyring is replaced when it does.
  Everything is made and checked before a file is replaced, a failure on the way puts the old files back, and
  the store as it was stays beside it (`*.classic`) until **Delete it**. A computer joined to a control node
  has the node do it (`POST /api/store/move`), sending only the recovery key's public half and copy key.
  `kiwi-server secrets move-pq FLEET [--delete-old]`; refused, with what to do, where no age 1.3 is at hand.
  - **Never half done.** The new files are written and checked beside the old ones first, the list of the old
    ones before anything is replaced, and a journal (`secrets.move.json`, no secret in it) says how far it got: a
    move cut off by a crash or a power cut is finished at the next open once its files were being replaced, and
    undone before; an undo cut off is undone further. A key of before is put back and read back before its copy
    goes, else both stay. Locking the store (by hand, unused, the screen) waits for a move under way.
  - **An answer that does not come decides nothing.** A computer that asks its control node keeps its old key
    beside the new one and notes the request's id until the node says how it ended; a timeout or an error on the
    node's side is asked about by that id (an id the node does not know is cancelled for good, so a late request
    changes nothing; given-up ids are kept on disk, and only the computer itself may ask). Without an answer the app
    says so and keeps both keys; the next sync settles it, or *Ask the control node again*. The node starts no move
    while a task runs there longer than 15 seconds: busy, nothing changed. Whatever fails on the node after the
    move (the audit's line on a full disk), the store says it is done.
  - **From the newest copy.** A move on a computer that syncs through a folder or with the control node over SSH
    takes what is newer there first, and refuses when it cannot; as its last step it sends the new store there, and
    only then drops the key of before (a push that fails keeps it, says so, and the next push sends it). The control
    node then locks and opens with its password at the next login.
  - A computer whose key is in a file (`--identity FILE`, no keyring) gets the new key added to that file, in its
    mode, through a link to the file it names; the old key's line stays for other tools that use the file.
  - Until the folder or the control node has the moved store, its copy is read with the key of before, so a copy
    another computer changed meanwhile is merged as before. A password-protected key settles a pending move at
    the next unlock.
  - The store as it was stays where the move ran: on the control node for a joined computer, which the app says
    and deletes there (*Locking*, *Delete the store from before the move…*). The page that shows the new recovery
    key is not cached, and the key is dropped from memory when its quarter of an hour is up.
- **Sites for the Android app**: the app shows a network of many machines at several sites as the
  Machines and Devices pages do, from the same functions. `GET /api/machines` gives each machine
  `where`, the site the page shows it at, and `moved`, whether it reports from another site than its
  settings say. `GET /api/clients` gives each desktop `where` (a site, or `elsewhere`). `GET /api/devices`
  gives `rows`, the Devices page's row of each device, without a key or a config. The new
  `GET /api/machine-table?q=TEXT` is the Machines table itself, filtered as on the page. Every field
  that was there stays as it was. A test checks that none of these answers holds a key or a config.
  The page and the desktop app take "moved here" from the same place as the API now.
- **What a machine's backups hold, for the Android app**: `GET /api/hosts/{name}/snapshots` gives
  `{host, parts, missed}`, the snapshots by part as *Bring something back* shows them. It answers a
  controller's token or the page's login, refuses a name that is not a machine's, and says so when the
  backup machines give no answer. The app brings one part back to a chosen time with the restore job,
  which takes `module` and `at` already.
- **A phone's own WireGuard key** (docs/design/phone-vpn.md): `POST /api/devices` takes `public_key`,
  the key the phone made, and `kiwi-server enroll FLEET NAME --public-key KEY` does the same. wg-easy 7
  has no call for a public key alone, so the key goes into its state file, as the second master's copy
  of a key does, with no private key beside it, on every master in use. The config that comes back has
  an empty `PrivateKey =` line for the phone to fill in, and no QR code. A key another client has is
  refused before anything is made; a client whose key could not be written is taken off again. The
  page and the app show no QR code and no file for such a device, only "NAME made its own key; its
  config is on the phone."
- **A key given to wg-easy without a restart.** The phone's own key, and the key the first master made
  that the second master gets (two masters), go into wg-easy's state file and onto the running VPN
  server the way wg-easy 7 changes it itself (`wg0.conf`, then `wg syncconf` in its container). No other
  peer notices; before, the VPN server was started again and every peer was gone for seconds. Only
  when the live change fails is it started again, and `enroll` says so. wg-easy reads the file only
  when it starts; until then a change through its API writes the old keys back from memory, so
  `enroll` reads the file before each such change and gives those keys back right after.
- The parity notes list what kiwi-app 0.1.75 uses (`notes/REVIEW-page-parity.md`).
- **Install firmware updates from a machine's page and the app** (the owner, 8 Dec 2026). A machine with
  fwupd, the firmware updater, says which updates fwupd offers, asked at most every six hours in a unit of its
  own. Where the system does not fetch fwupd's list itself (`fwupd-refresh.timer` off, as on uCore), the
  machine fetches the list once a day first; firmware itself is downloaded only when it is installed. While an
  update is offered, *What you can do* has **Install firmware updates**, and **Install and restart now** when
  one needs a restart; each asks first with the updates and what will restart the machine (its update window,
  only when its rings answer, or not by itself when its disk waits for its key). The job (`kiwi-server firmware
  FLEET MACHINE --yes --only …`) asks fwupd again and installs exactly what was shown, device by device, or
  nothing when the list changed since. The machine restarts only when an installed update needs it. The
  Secure Boot warning about Microsoft's 2023 certificate carries the button while fwupd offers the signature
  database's update. A firmware that refuses the write (Permission denied) is said in words, with what to do
  in its setup ([Firmware updates](docs/machines.md#firmware-updates)).
- **The restart in the update window** is one script on Debian, Armbian and uCore. It waits while fwupd writes
  a firmware update (fwupd's lock that blocks a shutdown, and no other), until the window's end by the clock;
  then it leaves the restart to the next window, and the machine's page says who held it back. It never
  restarts after the window's end, and asks the rings that open its disk again right before it restarts.
  uCore's also restarts for `/run/reboot-required`, as Debian's does. A machine set up before gets it with its
  first firmware install.

## 2.337.2 — combined keys for a secret store are an option, not the default

- **Combined keys for a secret store are an option, not the default.** 2.337.0 made every new store's keys
  post-quantum when age allowed it. A new store is classic (X25519) again; combined keys (classic and
  post-quantum together, X25519 with ML-KEM-768) are a choice when it is made: the first run's advanced
  settings on the page and in the app, or `secrets init --combined-keys`. Stores made with combined keys
  keep them.

## 2.337.1 — a control node moves to the mesh part as the warning says

- **kiwi-modules 0.156.0 vendored**: a machine moved from vpn-client to the mesh part loses the old route
  into the VPN client's container, which kept it out of reach through the first master (lab, 8 Dec 2026).
- **kiwi-modules 0.155.0 vendored**: a node on the mesh part takes its address from its first master's config,
  as vpn-client did. A control node moved to the mesh part, as the warning of 2.337.0 says, no longer
  fails validate for a missing `vpn_ip` (lab, 8 Dec 2026).

## 2.337.0 — data protection and audits; post-quantum secret stores; the exit per group

- **No command in a problem's hint.** Three hints the page and the app show named commands to type: the
  Secure Boot certificate (`sudo fwupdmgr …`, seen on core1's page in the lab, 8 Dec 2026), failed units and a
  service that keeps stopping (`kiwi-server service FLEET MACHINE NAME logs`). They name the place instead;
  a test keeps every hint free of commands.
- **kiwi-modules 0.154.0 vendored**: a part whose copy holds no bytes (a Pastebin nobody used yet) gets
  *untested* from the weekly restore test, with the reason, not *failed* (lab, 8 Dec 2026).
- **Two masters: a warning for a control node on one of them only** (docs/design/two-masters.md). In the lab the
  control node ran vpn-client, so it had a place on the first master only; a desktop whose tunnel to that master
  did not start could not reach it for a corrected profile. With two masters in use, a machine with the control
  part and vpn-client but no mesh part now gets a warning that names it and the master, says that desktops,
  phones and people's browsers lose the control page when that master is gone, and says to give it the mesh
  part instead of vpn-client. It is read from the parts as resolved (a part that needs vpn-client brings it).
  Shown by `validate`, in the listing (the app shows it on the machine's Settings) and as a gap on Recovery
  (page, app, `kiwi-server recovery`); with the mesh part, Recovery says it has a place on both. Nothing is
  refused.
- **New secret stores are post-quantum** (step 6 of docs/design/engine.md). A store made with age 1.3 or
  later (`secrets init`, `init`, the control node's first run) uses age's combined keys, ML-KEM-768 with
  X25519, for every way to open it: the recovery key, each computer's key, and the control node's password,
  which makes a combined key from the same scrypt output. With an older age the store's keys stay classic,
  and `secrets init` says so once. A store keeps its kind: a key added later (join, a new recovery key, a new
  password) is made of the store's kind, and a key of the other kind is refused before anything changes. A
  computer whose own age is older (Ubuntu 26.04 ships 1.2.1) runs age 1.3 from kiwi-server's toolchain
  image, or from the control node's image, when podman or docker has one: no network, no log, nothing
  pulled, the keys only on its stdin and stdout. Without either it says so and names `kiwi-server toolchain
  build` (the app: the button in Help); the toolchain image now carries age. A copy brought back on such a
  computer says the same instead of "that key does not open this copy". Existing classic stores work
  unchanged; moving one is not built (engine.md says what it would take). The app and the copies take
  post-quantum recovery keys and key lists; `secrets status` names the keys' kind. **Update every computer
  and the control node's image before you make a new store**: an older release makes classic keys for a
  post-quantum store, and age refuses them. A new recovery key there leaves a wrong copy-signing key
  behind, a new control password removes the old one and fails to add the new one, and an older node
  image answers "wrong password". A store carries no minimum version that older releases check, so this
  note is the only guard. The tests run once more in the control image in CI (age 1.3.1), where a
  skipped post-quantum test fails.
- **A desktop's agent no longer logs "agent.want: No such file or directory" every minute** (the shell's
  message for a file that is only there while a newer agent waits). It reaches desktops with the next agent.
- **Every node stays every node when Access rules are saved.** A new network's guests reach `nodes`
  (every node, also ones added later). Saving Access rules on the page or in the app wrote today's node
  names in its place, so a node added later was out of the guests' reach (lab, 8 Dec 2026). The word now
  stays in the field for what the ticks do not show, and stays in the fleet while every node is ticked;
  with one unticked, the ticked ones are saved by name.
- **A job waits to take a copy pushed over SSH, and never runs on the old one.** The first fix (#524) took the pushed
  copy at a job's start only when nothing held the control node; right after a login its look did, and the
  lab's apply rendered the machine from the old copy again. The job now waits for the lock (5 minutes at
  most) and takes the copy first; if it cannot, it does nothing and says so.
- **Erase a person everywhere** (GDPR Art. 17; proposal 8 of docs/design/compliance.md). *Erase
  everywhere…* at an account, on the Accounts page and in the app: each part on each machine is asked
  what it keeps of the account's name (Nextcloud, Paperless, Immich, Forgejo, Jabber, the sign-up
  pages), the list shows it with a tick each, says that it cannot be undone and how long the backups
  keep it, and a task erases the ticked parts and then the account. Paperless, and Nextcloud with a
  company setting, are kept unless ticked (a duty to keep documents, Art. 17(3)(b)); so is a part's own
  user of the same name, a request at Jabber's sign-up page, and each Jabber name on its own row; a
  Forgejo user who owns organisations alone is kept, the organisations named (erasing purges them). A
  part that fails or does not answer keeps the account; two users that fit are said, never guessed. The
  audit log names the account and the parts, nothing more. *Erase someone deleted before* finds what
  *Delete* left. `kiwi-server accounts FLEET where NAME`, `accounts FLEET erase NAME --yes [--only
  PART@MACHINE,…]`, `POST /api/accounts/where`, `POST /api/accounts {op: erase}`. Not tried on a real machine yet;
  *Download their data* (Art. 15/20) is not built. *Delete* stays as it was.

- **Errors with names** (the review of 1 Dec 2026, item 7). The app and the control page told errors apart
  by searching their sentences, and a reworded message broke a feature without a failing test. An error they
  act on now has a name beside its sentence (`util.NamedError`, e.g. `store-locked`, `changed-both-sides`,
  `host-key-changed`), and so do the few outcomes the app acts on (`set-up-in-a-minute`, `sign-in-page`).
  With `KIWI_NAMES=1`, which the app sets, kiwi-server adds a line `kiwi-error: NAME` (or `kiwi-note: NAME`)
  on stderr; the app decides by it and does not show it. In a terminal nothing changes. The sentence still
  counts beside the name (an older kiwi-server gives none), so every earlier decision stays. The resident
  agent gives the name lines only to an app that asks for them. `tests/test_names.py` makes every name the
  app and the page use happen.
- **A TLS profile after BSI TR-02102-2** (kiwi-modules, with its next release; `docs/security.md`, TLS):
  `reverse-proxy.tls_profile: bsi` takes AES-GCM only, the curves the guideline lists after P-256 and P-384
  combined with ML-KEM, and RSA-PSS or ECDSA signatures, for every site of the machine. The default
  `standard` stays as it was. The TLS servers that keep their own settings (Jabber, Kanidm, Portainer's
  own port, the starter's page) are listed there.
- **Two masters: the exit per group** (docs/design/two-masters.md). A VPN group names the master its
  Internet goes through (`vpn-server.groups.NAME.exit`, `kiwi-server access FLEET GROUP --exit MASTER`);
  without it, the network's first master. A phone's one config lists that master first (its address
  there first too); a desktop's first connection is to it, and its agent moves the Internet to the other
  master as before. Changing the exit rewrites the configs of the group's phones here, without asking a
  master; nothing is applied. On the page and in the app: *Internet through* per group in Access rules,
  shown only with two masters in use. `access` works with two masters: the first master's groups, a new
  one in the network's own range, all written into the defaults (moved there from the first master's own
  block), so both have them; `validate` warns about groups on one master alone and refuses an exit that is
  no master in use. Agent 18 says the address of the master that carries its Internet (`exit_via`), since
  `a` is its group's exit now; the page and the app name that master, the Devices table a computer's by its
  group's exit (`list --porcelain`: `exits`). A new first connection takes the Internet at once. `enroll
  --existing` puts a new place on the other master into the device's group; `--address` lands at the same
  place in each master's range. Not tried on machines yet.
- **kiwi-modules 0.153.0 vendored**: the reverse proxy's TLS profile after BSI TR-02102-2 (`tls_profile: bsi`),
  Nextcloud for a company (`cloud.company`), restore tests that run by themselves (`backup.restore_test`), how
  long logs with addresses are kept (`privacy:` days for dns, reverse-proxy and fail2ban), and a security
  policy, SBOM and image scan in kiwi-modules. fail2ban's start file also removes copies of its log beyond
  the image's seven, so fail2ban restarts once on the next apply.
- **Documents for audits** (proposal 3 of docs/design/compliance.md).
  `kiwi-server compliance FLEET [--lang de|en] [--out DIR | --zip FILE]` writes drafts from the fleet
  file, in German (the default) or English: the technical and organisational measures (GDPR Art. 32),
  the record of processing (Art. 30) with the hoster, the exit provider, the DNS resolver and the
  offsite place, the crypto concept with notes on BSI TR-02102, the backup concept with the restore
  steps by the page's buttons, an outline of a Verfahrensdokumentation (GoBD) and the machines with
  their parts. Each file says it is a draft and marks its blanks. No password, key, token, e-mail
  address or IP address goes in, and every document is compared with the network's secret values
  (the store's included) and checked for addresses before it is written; a machine whose parts do
  not resolve stops them. A network without a secret store, an OpenVPN exit, no master and people's
  computers are each described as they are. On the control page: Settings for every machine, *Documents for audits*,
  *Download* (a zip, made on the control node); in the app the same place, *Save the documents…*.
- **A job works with the copy just pushed.** A copy pushed to the control node over SSH was taken only at
  its next minute's look: an apply started in between rendered the machine from the old one (lab: a part
  just added was missing). A job's start takes it first, when nothing else holds the control node.
- **A copy kept over SSH can settle a file changed on both sides.** `control pull` said "push --keep …" and
  `push` said "pull first", and on this path neither took `--keep` (nor `push` the `--identity` key): the two
  messages sent a person in a circle. Both take them now.
- **A security policy, an SBOM with every release, and a weekly image scan** (proposal 10 of
  docs/design/compliance.md, the basics of the EU Cyber Resilience Act). `SECURITY.md` says how to report a
  vulnerability privately, how fast the answer and the fix come, that only the newest release gets fixes, and
  how fixes are announced. `.github/workflows/sbom.yml` attaches two CycloneDX SBOMs to each release, made by
  Syft: one of the tree (with the kiwi-modules, kiwi-stack and kiwi-template releases it carries) and one of
  the control image. `.github/workflows/image-scan.yml` scans the control image with Trivy every Monday and
  after a release; it only reports, to the run's summary and the Security tab. docs/security.md has a
  section on all three. New actions are pinned to commits.
- **fail2ban sees wrong Nextcloud logins** (kiwi-modules 0.152.2): the cloud part's jail read a log that
  Nextcloud AIO does not write; it follows `/var/www/html/data/nextcloud.log` now.
- **Two masters on the control page and in the app** (docs/design/two-masters.md). With two masters in use:
  Home has a card *Masters*, each with its range and whether it answers now (from the last look), and who
  carries the network while one does not answer; the Machines table shows each master's range beside its
  name; a machine's Details its address on each master (`list --porcelain`: `masters`, and `places` per
  machine, read from `NAME.conf` and `NAME@MASTER.conf`); Devices each device's address on each master and
  the master that carries its Internet (its config's first peer); a desktop the master its agent says
  carries its Internet now. The agent (17) reports it (`exit a|b`). With one master nothing changes. A second
  master's VPN address in the listing is its own now (it was the first master's). The app no longer lists a
  device's second-master config (`NAME@MASTER.conf`) as a device of its own. The made-up network of the
  previews has a second master with `KIWI_PREVIEW_TWO=1` (or `failover`: the first does not answer).
- **How long logs that name people are kept: `privacy:`** (proposal 1 of `docs/design/compliance.md`;
  docs/security.md, How long logs are kept). Three keys in the defaults, the first two also per machine:
  `logs_days` (each machine's journal, through a journald drop-in written by the role, which also starts
  a new journal file every day; nginx's log files; what fail2ban remembers of banned addresses),
  `dns_days` (Pi-hole's query log and its list of devices) and `audit_days` (the control node's audit
  log: older lines dropped when a line is written; the fleet is read for it at most once an hour, set or
  not; a full disk leaves the line written and no temporary file). Not set, every log is kept as before;
  days taken away again leave no copies behind (kiwi-modules deletes them). The docs say what fail2ban's
  purge keeps: the days plus three times an address's last ban. A new network from `init` or the first
  run gets 7, 7 and 365; the commented example too. The
  page and the app show them under Settings → Privacy. The parts' days need kiwi-modules with
  `dns.query_days`, `reverse-proxy.logs_days` and `fail2ban.logs_days` (kiwi-modules#236);
  kiwi-server fills them in where the module has them and the machine does not set them itself.
  Days are 1 to 3650; `audit_days` on one machine is refused.
- **Recovery says when each machine last tested a restore** (proposal 4 of docs/design/compliance.md;
  GDPR Art. 32(1)(d), BSI CON.3). With the backup part's new `restore_test: weekly` (kiwi-modules, next
  release; the default `off` changes nothing) a machine restores one part's newest backup a week into a
  scratch folder, checks it and deletes it ([Restore tests](docs/backups.md#restore-tests)). The machine
  reports each part's last result while its test's timer is set up, for the parts it still has
  (`backup_test` in its facts, counts and fixed words, no file names), whether the timer is set up, and
  a turn the test missed for a backup that ran. The report has a line per machine with backups:
  "restore last tested 3 days ago, ok (vault from lychee: …)"; a gap when a part's last test failed or
  the newest is older than two weeks (saying so when tests kept giving way to backups); a question mark
  when the test is off, not applied yet, or a part had no room to be tested. A failed test is a warning
  in the machine's status, with Recovery and Backups as its buttons. The control page and the app show
  the report's lines as they are.

## 2.336.0 — two masters in use; desktops installed from the page; buttons instead of commands

- **A board's encrypted image is built by the network itself** (the owner, 7 Dec 2026: every image built
  in). `armbian.builder: control` builds on the control node's machine, a machine's name on that
  machine, as root and with Docker or Podman; an SSH name as before. The framework's checkout is made
  inside the build container, as the folder's owner (CoreOS has no git). Tried: the preparation on the
  existing sh3 builder; a whole build on a machine of the fleet not yet.
- **The app's devices: Change, and no command.** Each phone or laptop under Devices says what goes through
  its VPN and has *Change*, as on the control page; a split config's hint names *Add a computer* instead of
  an `nmcli` line.
- **A desktop's Internet goes through the master that answers** (agent 16; docs/design/two-masters.md).
  A desktop that sends everything through the VPN, with two masters: its second connection can carry the
  Internet but does not; every minute the agent asks each master through its own connection, moves the
  Internet to the second when the first does not answer, and back when it does. Both connections carry
  one fwmark (the packets of one to its master never go into the other's tunnel), and each master's range
  is in its config, so the first master can be asked again while the other has the Internet. Lab: A's
  VPN server stopped, desk1's Internet through B 96 s later; A started, back through A after 10 s.
- **A desktop on two masters keeps a config per master.** Since #505 `enroll` joined a computer's two
  configs into one, as for a phone: its first connection got both peers. Only a plain device is joined now.
- **A master's VPN server is heard again at once after a restart** (kiwi-modules 0.152.1): an unanswered
  UDP flow is forgotten after 3 s. Tries made while the container was stopped were tracked without the
  forward and, renewed every 5 s, never expired.
- **Drills:** `two-masters-lab.sh desk-exit`, `engine-lab.sh walk FILE` (a check of the lab's control page
  as a person clicks it, run in its container) with `tests/drills/walks/`.
- **Buttons where the page and the app still showed commands.** Recovery's cases: every step is a
  button (the page's, or in the app), "In a terminal" is gone, and its hints name buttons. A part
  from a dead machine: *… is dead* in Move a part, on the page and in the app (`move --gone`).
  *Disks it has*, next to a machine's Data disks: its disks, and *Use it as a data disk* for a
  filesystem that is not mounted. A control node that lost its copy: the app offers *Send this
  computer's copy* when a sync is refused (`control push --by-ssh --force`, new). *Disconnect* in
  the app's Connect this computer.
- **No commands on the control page where a button or the app does it.** Forgot the password: the
  kiwi-server app's *The control node*; a split device's names: *Add a computer*; a network from a
  copy: the app's *Restore a network from a copy*; a linked network's card: their control page; a
  hidden service for a site not seen to work through Tor: a checkbox under *Sites not seen to work
  through Tor* (admin pages are not offered); module sources and disk unlock: their pages. Still
  shown, as they have no button yet: the push onto a damaged control node and the runbook's
  "In a terminal".
- **What goes through a device's VPN can be changed** after it was added: *Change* in the Devices
  table (everything, or only the network), and `PUT /api/devices/{name}`. The masters give the
  config again; the page shows the new QR code. `GET /api/devices/{name}` gives a device's config
  and a sum that changes with it: for the Kiwi app, which is to carry the phone's VPN itself
  ([design](docs/design/phone-vpn.md)).
- **Two masters, both in use** (docs/design/two-masters.md): the fleet takes several masters, each
  with its own mesh range (`master.mesh_subnet`; ranges that overlap are refused). A second master's
  VPN server settings are put in its own range. `enroll` gives every machine and device a place on
  each (`NAME.conf`, `NAME@MASTER.conf`). The new `mesh` part (kiwi-modules 0.150.0) gives a node the
  machine's own kernel WireGuard interface per master, instead of the VPN client's tunnel; each
  master's Pi-hole answers in its own range; a desktop gets a second connection (agent 14). In the
  lab a site on a node was reached by name through either master while the other was off.
- **A phone on two masters: one config.** A device (a phone, a laptop, a router) has one WireGuard
  interface, so `enroll` gives the second master's wg-easy the key the first one made (its state
  file, the VPN server started again: its peers are back within seconds, the first master carries
  the network meanwhile). `secrets/devices/NAME.conf`, which the page shows as text and QR code, then
  holds both masters: an address in each range at the range's size (what goes to a range leaves
  from the address there), both DNS servers, a peer each; the Internet, for a device that sends
  everything, through the first. WG Tunnel and the WireGuard app take it as it is. A device added
  before: `enroll NAME --existing`. In the lab a site was reached by name with either master off.
- **A master started again has its nodes back at once** (kiwi-modules 0.151.0): the `mesh` part sends
  a packet to each master every 10 s. Keepalives alone do not make WireGuard shake hands anew, so a
  node behind a NAT came back to a restarted master only at its next key renewal: 86 s in the lab,
  21 s now.
- **A fixed address gets the router as its name server** when the fleet file names none (a machine
  taken over with a fixed address resolved no name).

- **Backups: game servers pause, the download station is kept, databases are dumped** (the owner's
  answers of 7 Dec 2026). A game server is paused while its worlds are read, so a world is never
  copied half saved; the snapshots from before, made with the servers running, still restore. The
  download station keeps Transmission's and JDownloader's settings, torrents and lists, and its
  downloads with the new `downloader.backup_downloads` (off by default: they can be a lot), never
  what is still being downloaded. Nextcloud, Immich, Paperless, Firefox Sync and BTCPay are dumped
  with `pg_dumpall` just before each backup, into `kiwi/backup/dumps/<part>/` (root's alone), and
  the dump is kept with the database's files: the way back onto a newer PostgreSQL major version
  ([Backups](docs/backups.md#a-newer-postgresql)). A module's `backup: before:` runs such commands;
  one that fails makes the run fail, and the files are stored all the same. Not yet in kiwi-modules.
- **How a desktop is installed, on its page.** *Settings*, *How it is installed*: its system,
  keyboard, time zone, language, the disk it goes on, who keeps its LUKS password, its network (DHCP or
  a fixed address), a Wi-Fi it joins and the IT department's SSH key. *Install media* makes them from
  these, in the app too.
- **The network keeps a desktop's LUKS password, by default.** One password, 16 lowercase letters
  and digits that are the same on every keyboard layout, on the desktop's *Overview*. The stick
  encrypts with it and the agent binds the rings with it. Phoenix is bound at the install and opens by
  the rings from its first start; Bluefin and Silverblue ask for the password once, at their first
  start. "Its person sets the LUKS password at the install" stays as the other choice.
- **Managed computers: people of the network's accounts log in** (tried for the first time in a
  virtual machine, 7 Dec 2026, which found three faults): Kanidm's lookups replaced only the first
  `sss` of each line, which stands in authselect's unused with-tlog branch; the account checks
  refused every network account (`pam_unix` required) and would have let in one outside the allowed
  groups (`pam_permit` last), now as Kanidm's book has them (`pam_deny` last); and SELinux kept
  logins from reaching Kanidm's client, now a small rule allows it. Older computers repair
  themselves with their next profile.
- **Desktops: a disk policy that stays put, a newer agent asked for until it runs, a named master.**
  A ring signs its advertisement anew each time it is asked, so every profile was another and a
  desktop bound its disk anew every five minutes. A newer agent whose fetch failed once was not
  asked for again. A desktop whose master is a name could lose its VPN when the connection was made
  anew with the tunnel down: the master's address now goes into the connection and is followed.
  A renewed agent applies its profile once more. Agent 12.
- **A named master with a standby: nodes follow the switch.** With a master reached by name the
  VPN client reads the resolved config; the switch to the standby wrote the other one and the client
  stayed on the master's address. kiwi-stack 0.9.48 and kiwi-modules 0.148.0, vendored.
- **Update everything goes in steps.** The control page's *Update everything* runs
  `apply --update --careful --reboot`: one machine after the other, the least important first and
  the masters and the control node last. A machine whose system's update waits for a restart is
  restarted, and the next one waits until it is back with its disk opened by its rings, the rings
  it serves answering and its sites and services well. The first that is not well stops it, and
  the message names the machines not touched. `--reboot` is new for `apply --careful`.

- **A computer joins with a code, not a command.** The control page and the app show a person's
  computer its join code, like `control.papaya.home/7K2QX-M0PD9-RTA4H-PCW3N-B5E8G`, with a Copy
  button; Kiwi Agent 0.4.0 takes it in one line (any case, with or without the dashes). No shell
  command is shown anywhere on the page. The control page proves itself with the code: it sends
  the network's CA with an HMAC that only the page and the holder of the code can make, and the
  computer asks for it with a sum of the code, never the code. `client invite --code` prints it.
- **A desktop's install media from its page.** Its menu has *Install media*: its system (Bluefin,
  Bluefin-DX, Silverblue, Phoenix) and its keyboard, *Make them*; the control node makes the
  stick's file, and the page offers *Fetch the install media*. kiwi-server fetches Fedora's
  network installer itself, once, into its cache, checked against the checksum on Fedora's own
  server: `client iso` no longer needs `--base`.
- **A machine's own system follows by itself too.** Its pieces now carry its whole role: the role
  script, which reads every file from the pieces' folder and holds no file itself, kiwi-stack and
  its library, and what installs the agent. A change to the machine's own system (its time zone,
  users, firewall, update policy, from its settings or the network's defaults) runs its role from
  the pieces; a change to a part alone runs only its stack, as before. The agent puts itself in
  place with every release. The control node notes what a machine runs, so it is no longer listed
  as changed. *Try again* on the page has a machine try pieces that failed three times once more.
  Tried in the lab on Debian, Fedora CoreOS (LUKS) and Armbian: a new default time zone reached all
  three without anyone applying, their restarts held for the update window.

- **What waits for a machine's update window is named by its part.** The page said `kn-nginx
  restarts in its update window`; it now says `reverse-proxy`, the part's module name, as every
  list of a machine's parts does. The control node keeps which part each container is of with
  the machine's checksums.

- **A restore no longer empties a folder the snapshot does not hold.** restic's restore removes
  what lies in a folder of the snapshot and is not in it. A folder a part has had only since its
  last backup (a shared folder added to Nextcloud that evening, say) was mounted beside the
  others, and a restore of that part emptied it. Now only the folders and volumes the snapshot
  holds are put back; the rest is left as it is, and the restore says so (backup module, from
  kiwi-modules).
- **A moved part keeps what the secret store keeps for it by hand.** A move or a switch carried
  the part's generated secrets, but not a password kept in the store by hand (`secrets keep`,
  Vaultwarden's admin token) nor its sign-in with the network's accounts (`accounts connect`):
  the part came up on the new machine without them. Both go with it now, and the plan says so.
- **Restore all brings the machine's parts back.** `backups FLEET MACHINE --restore` without a
  part (the app's *Restore all*, the page's restore of a whole machine) asked for every part with
  snapshots, a part that had moved away and `vpn-server` among them, and kiwi-stack refused the
  whole restore. It now asks for the parts the machine runs and names the ones it leaves out.
- **More of a part's data is in its backup.** The sign-up pages' invite codes and the requests
  waiting (accounts and Jabber), and SFTP's own folder on a machine without a download station
  (`<stack folder>/sftp`), were not backed up. They are now (kiwi-modules).

## 2.335.0 — machines keep themselves current; Add a machine as one flow; no secret onto a plain disk

- **Machines keep themselves current.** Until now every change waited for someone to apply it,
  machine by machine. Now the control node keeps for each machine what it should run, as a
  bundle without secrets and a secrets bundle sealed with the machine's own key, and the
  machine's agent fetches what changed, checks it and applies it with kiwi-stack, within a
  minute or two. What needs no restart happens at once, and so does a change a person made to
  that machine's own settings. What restarts a part as an effect of something elsewhere (another
  machine's change, a certificate issued anew) waits for the machine's update window, or for
  *Now* on its page. A failed apply leaves the machine on what it ran, and it says so. The page
  shows how each machine stands; such a machine is no longer under *Changes not applied yet*.
  It takes a control node that is logged in and machines applied once with this release. The
  machine's own system, its rings and its SSH certificate still come with an apply. Design and
  what is open: [docs/design/engine.md](docs/design/engine.md). Tried on Debian, Fedora CoreOS
  and Armbian virtual machines (`tests/drills/engine-lab.sh`, `lab-vm.sh`).
- **A machine follows a master that is named.** A node's VPN client took only an address for its
  master: with a name (a dynamic DNS name) it ended at once. A machine now resolves the name
  itself before its VPN client starts and every minute after, and connects anew when the name
  points elsewhere (kiwi-stack 0.9.47, kiwi-modules 0.146.0). In the lab, nodes were back on the
  VPN within a minute of their master moving to another address.
- **With `KIWI_SSH_JUMP` a machine's ports are asked through the jump host**, so machines in a
  network this computer reaches only through it are found at their addresses.
- **A new secret store takes a control node's password again on age 1.4.** age 1.4 makes
  post-quantum keys unless told otherwise, and it does not encrypt for post-quantum and classic
  keys at once. A store made on a computer with age 1.4 got post-quantum keys; the control node's
  password makes a classic one, so `serve --set-password` ended in "incompatible recipients", and
  the list of who can open the store was left changed while the store itself was not. Every key
  kiwi-server makes is a classic one now, and a key age refuses leaves the list as it was.
  Post-quantum keys for the store come once every way to open it can be one.
- **No password or key goes to a machine whose disk is not encrypted.** A machine's secrets rest
  in files on its disk, and on a plain disk whoever takes it reads them. `apply` now asks the
  machine what its disk is before it sends the role script, and refuses a plain one; taking over
  a running machine asks with its first login and leaves a plain one untouched; install media
  with the whole role (`--offline`) are not made for a machine written without an encrypted
  disk. A person can accept a plain disk for one machine: leave out its warning *The disk is not
  encrypted* (`quiet: [disk-plain]`), on the page, in the app, or with the new tick in *Add a
  machine* for a machine that runs Debian already and for a board's image
  (`add --accept-plain-disk`). Machines that run unencrypted today need that once, or their next
  apply is refused. The owner's decision of 7 December 2026: "encrypted disk, enforced".
- **A role script is gone after an apply, however the run ended.** It holds the machine's
  passwords and keys, and one that failed used to stay on the machine for the next boot's try.
  An apply does not need that: the next one sends it anew. The script install media put on a
  machine still stays after a failed first start; it is that machine's only copy.
- **Add a machine is one flow, on the control page and in the app, and the control node does
  every way of it.** It asks what it is (a machine at home, a rented server, a board, a desktop, a
  router), how it gets its system, and what it does with its name. *What it does* lists every part
  the network has, grouped as in Settings, ticked from a preset. The ways: the starter stick's
  take-in; install media made here, then the machine's page with each next step as a button; a
  machine that runs Debian (or a board's Armbian) already, taken over with its login's password
  given once and kept nowhere; a bare machine; the master at netcup or elsewhere, and a second
  rented server that stands by for it; a board's Armbian image made here; an OpenWrt router onto
  the VPN, its script run on it with its root password given once; a desktop. None of them ends
  in a command to type. The three loose forms at the bottom of Machines are gone into it.
  Underneath: `adopt --password-stdin` (ssh through the launcher as askpass, `sudo -S`; a machine
  gets its place on the VPN first), `openwrt --router NAME --apply USER@ADDR --password-stdin`,
  `add FLEET node NAME --home [--modules] [--take-over USER@ADDR --password-stdin] [--target armbian
  --board B]`, `add FLEET standby NAME --address A`; a job of the control node takes a secret on its
  stdin and keeps it nowhere.
- **The OpenWrt router script works on a router that never had it.** Tried on an OpenWrt 25 router
  in an isolated lab network: it stopped right after installing WireGuard, because removing an entry
  that was not there yet failed the script; the WireGuard interface stayed down, because the network
  only reloaded and did not yet know the protocol just installed; and the network's names came back
  empty on the LAN, because the router's rebind protection dropped their private addresses (its
  allowed domain was written in a form OpenWrt does not read). All three are fixed: the LAN behind
  the router now resolves and reaches the master's names. A refused login is reported as such
  instead of counting as done, and the router's or a machine's password is never asked through the
  desktop's own password dialog.
- **Taking over a machine that runs Debian works in one go.** Tried on a Debian 13 machine behind
  that router: adopt checked the network's file before the machine had its place on the VPN, and
  stopped at the VPN config it was about to fetch; it now gets its place first. A machine behind
  another router no longer gets the prefix of the home network's machines (/16 for a /24): their
  prefix is used only for an address inside their network.
- **Pointing at something in the picture of the network steps back everything else, the same way
  each time**, in the app and on the control page. The sites' frames never stepped back, a linked
  network's machines did even when the master was pointed at, and pointing at one of them lit
  everything its network reaches here. Now: what belongs to what you point at stays, frames too;
  one of a linked network's machines shows its own way here. One rule (`picture.related`) the app
  draws with; the page says the same.
- **A store open in one session is open in every other.** A process with another
  `XDG_RUNTIME_DIR` than the one that opened the store (a service, `su -`, another session)
  looked for it in its own folder: every command warned that changes in `secrets/` were not
  saved, and `secrets lock` ended in "No such file or directory". The store's folder in RAM is
  now where its link points; lock removes that folder, unlock opens it in this session.
- **A standby is reached only at its own address, never at its master's.** A standby carries its
  master's name (it takes it over when switched), its master's public address and mesh address.
  kiwi-server tried those to reach it, so while the master ran, a standby that was off was
  "reached" on the master: an apply of the standby crumble-b ran its disk-key script on the master
  crumble and stopped there only because crumble has no encrypted disk; had it gone on, the
  standby's role would have been applied to the master. Now a standby is reached at its endpoint
  or its fixed address only, and one without either is refused with a word.
- **The standing decisions on one page** (`docs/design/decisions.md`): what is decided, since
  when, and the page that explains each. Three of them are now written where they belong too: a
  Debian machine at home is written encrypted (security), only a managed computer is restricted
  (clients), the page and the app offer the same (ui).
- **The control node's reason is said.** `client list`, `control orders`, `status` through the
  control node and the fleet's pull said only "the control node did not say (400)" when the
  control node had answered why, for example "the fleet is locked: log in" after an update. They
  say its reason now.

## 2.334.0 — sites from where machines report; desktops handled like machines, their kill switch, rings and settings; parts by their module names

- **A desktop's kill switch and its disk's rings are set on its page** (app and control page).
  The kill switch is the network's on a managed desktop only: the mode it runs with (`full`,
  `network` or `off`; `full` when not said), which its people cannot change. On a person's own
  computer it is theirs: every mode, starting as it was added. `killswitch_modes`, which limited
  a person's own computer, is no longer read. The rings that open its disk at boot are the
  network's, the tang module's default ring included. One check for app and page; saved into the
  network's file, *Apply its profile* brings it to the computer.
- **A computer that pushed the fleet over SSH logs in to the control node again.** The first
  push remembered the computer as the store's `desktop` way whatever key it held; a computer that
  holds another way's key (it joined as `lime`, say) then got "that key does not open
  .challenge.age" at every later command. It is now remembered as the way whose key it holds, and
  one that holds none stays with SSH, which it is told.
- **A machine's page names its parts and logs shortly.** Its *Details* show the parts as chips
  with the module names, as the Machines table does (the title when you point at one), in the
  app and on the control page; what the machine printed is under *Logs*. Other headings say it
  plainly too: a job's *Log*, a desktop's *Orders*, *Problems, last 7 days*.
- **A network with a synced folder reaches its first control node.** `kiwi-server control push
  FLEET --ssh ADMIN@ADDRESS` went to the synced folder whatever it was told, so such a network
  could not hand itself to a new control node. With `--ssh` (or `--to`) it goes to the node.
- **Where a machine stands is known without a control node too.** The sums of a machine's router
  need the agent's salt, which a machine has only where the network has a control node. A machine
  without it now says its router's card as it is when kiwi-server looks at it over SSH; kiwi-server
  sums it with the network's salt on its side and keeps only the sum. Tried on kiwi2: damson at
  home and this computer give the same place, crumble at its hoster another.
- **The Parts column says each part's module name**, in the app and on the control page alike,
  each a small chip, as many as the width takes, then "+N": git, cloud, reverse-proxy, gateway, dns. The app said the products' names (Forgejo, Nextcloud,
  nginx) where the page said the modules', because the page fell back to them. What runs, what
  `part:` filters by and what the command line says are the module names; pointing at the column
  shows each part's title. The settings keep the titles.
- **A node is called Node.** The Machines table, a machine's page and the settings said "Home
  server (node)" where the master is "Master"; with a role of its own, "Node (gateway)" and
  "Node (cloud)".
- **Desktops are handled like machines.** In the Machines table (app and control page) a desktop
  is ticked like a machine, and the ticked ones get *Update* and *Apply profile*. Each has a page
  of its own: *Overview*, *Settings* (*A managed desktop*, saved into the network's file),
  *History* (the updates and profiles it was told), and its menu: *Install media…* in the app
  (`client iso`), *Join command…*, *Remove…*. *Add a machine* in the app has *A desktop…*, whose
  form can make a managed one. Its VPN group, kill switch and unlock are shown, not changed there yet.
- **Sites are worked out from where machines report from.** Each machine's and each desktop's
  agent reports the router it sees, summed with the network's salt (nothing leaves the network
  that says which router). What sees the same router stands at the same place; what has a
  gateway node as its router stands where that node stands; a place is called what most of its
  machines have as `network.site`. The Machines table (app and control page) lists a machine
  where it reports from, marked *moved here* when its settings name another site, and each
  site's people's computers under its machines (*Desktop*, *Managed desktop*); a desktop at a
  place no machine stands at is under *elsewhere*. Only the view follows this so far:
  wake-on-LAN, unlock on the LAN and the runbook's `site:` keep the written site.
- **A fixed address asks for the router's address when nobody knows it.** A machine added or
  taken in with a fixed address takes the router from the machines the network has, or from this
  computer's own home network. Where neither knows it (the control page, in a network of a master
  only), the machine was written without a gateway and the network no longer validated. *Add a
  machine* and *Take in a machine* on the control page, *Take in a waiting machine* in the app
  and `kiwi-server take-in --gateway` now ask for it there, and say what is missing before a
  waiting machine is told anything.
- **A part with a setting of its own can be switched off.** Tick Pastebin, give it a title,
  untick it again: the control page refused that ("module paste is not enabled here; add it to
  modules:") on every enrolled machine, and in a network the first run made nobody could switch
  Tor off on the master. The part's settings now wait in the file and come back when it is on
  again (kiwi-modules 0.145.0). `kiwi-server validate` says which parts' settings wait.
- **The VPN server's start script quotes a partner's values** (kiwi-modules 0.145.0): its address,
  link key and mesh stood in the commands as they were written. With the card check of 2.333.0
  nothing but an address gets there; now it would not matter if something did. A master whose
  partner is seen under another mesh, or that reaches the mesh from an address of its own, gets a
  start script with two reworded comment lines: its VPN server restarts once at its next apply.
- **A card's field with a line break at its end is refused too.** The check of 2.333.0 let a
  name, a master's name, a link key or a name ending through when a line break followed it. It
  could break the link or the render of the master, and run nothing.

## 2.333.0 — the app in the control page's structure; a partner's card is checked; the first steps tried without machines

- **The app, after an audit of the rebuilt window against the old one** (every action of the old
  app looked up in the new one: none is gone; these were worse off, dead or misleading):
  - *Needs attention* ▸ **Recovery** and **Disk unlock** did nothing (also before the rebuild: the
    window was asked for an action under a name it does not have). They open their areas, and a
    backup problem has its **Backups** button in the app too.
  - **Ctrl+S** said "Saved" and left a changed access rule or linked network unsaved. It saves all
    of them. *Save* and *Discard* in the bar stay usable while a job runs.
  - **A button pressed while a job runs** did nothing and said nothing. It says which job is still
    running.
  - **Preview** ended in "Done" with nothing to read: its answer is the output, which now opens.
    It is offered for a machine that is not set up again, and Find knows *Logins of …*,
    *Snapshots of …* and *Move a part of …*.
  - **In a narrow window every page was cut on the right**, buttons included: all pages were as
    wide as the widest one (Machines). Each is as wide as itself; the walk measures every page
    against the 480 px the app asks for.
  - **SSH certificates** were left out of Controllers while the secrets were locked, and the window
    waited for the command at every visit. The section is always there (locked: with *Unlock the
    secrets*), is asked beside the window and follows the lock.
  - **+** on top of the sidebar adds a machine with one click from any place, as before.
  - *Open its settings* opens the settings (it opened the tab shown last). Module sources says
    what Add, Update and Remove did. The control page is no longer listed as "This page".
  - Words: a machine's backup is *Save now* in the app as on the page, the network's own *Save
    it now*; the hint for an old backup named the wrong one of the two ("Save it now") and now
    says "Save now at this machine". "the defaults" in three help texts (page and app) is
    *Settings for every machine*.
- **The app: people's computers**, under Devices as on the page: each with what the control node
  last heard of it (on or away, system, VPN, disk, updates), *Join command…* (the one-time
  command, or the link for Kiwi Agent), *Remove*, and *Add a computer…* (a name, a place on the
  VPN, its group). A computer's row opens to *Update now* and *Apply its profile* (orders through
  the control node), *Join command* and *Remove*. It was the one everyday task the app did not
  have. Tried with a network nobody has installed yet (a computer into the file and out again)
  and with made-up reports; not with a control node.
- **The app: Home's numbers are buttons** (machines online, services running, to look at, the
  oldest backup): a click goes where the number comes from, the Machines table filtered for the
  machines meant. **Discard** of changed settings can be taken back for a few seconds (*Undo* in
  its message); one click dropped everything not saved. **Snapshots** names a part by what it is
  ("Files (Nextcloud)"), not by its technical name.
- **The app, people's computers, after a review of the new code:** a place on the VPN that could
  not be taken away is said (the command only warns); a name that exists is refused before
  anything runs; while a computer is added or removed the app does not save over the network's
  file, and settings changed meanwhile are kept; the join command's step also comes when the sync
  read the file again; with the secrets locked the rows say so and are asked again when they open.
  The same network read again keeps what is known until the new answers come (Devices lost *Who
  is it for?* that way). Refresh on Controllers asks for the SSH certificates again. Access rules
  saved from another place leaves one there.
- **The app, Access rules: each group folds** to its name and what it reaches now ("Now: every
  app."), and opens to its switches; what was open stays open. With five groups and networks the
  page ran to five windows of switches. With one or two, they stand open as before.
- **The app, after a third review** (of the fixes above): a refused *Add a computer* left its
  button on "Adding…"; Home's numbers lead to the machines they count (one that waits for its key
  is not "not reachable"); a machine removed and added again under its name is new again; *Leave
  it out* and the saves of Access rules and Module sources respect each other; Discard's *Undo*
  ends with the next save; an unlock's answer and a set-up that follows in a minute survive the
  network's file being read again.
- **The app, after a last narrow check:** an order to a computer that is off says "no answer from
  its agent in three minutes", not the line the command printed at its start; Module sources,
  with settings changed meanwhile, says what it did where one looks, sends the file on and keeps
  `module_sources` before `hosts`; Access rules and Module sources leave another network alone
  that was opened while they ran.
- **Short names for parts where a list is narrow.** The Machines table's *Parts* column (app and
  control page) and a machine's list of its parts in the app's settings said "Files (Nextcloud),
  Passwords (Vaultwarden), …" and showed one part and the start of the next. They now say the
  product's name (Nextcloud, Vaultwarden, Pi-hole, Portainer, nginx, Tang) or a short word (VPN,
  Gateway, Control); the full title is the hint, and stays where there is room (a part's own
  page, *Add or remove*, Services).
- **The drill for the steps after the first run has a fifth part, `slips`**
  (`tests/drills/first-steps.py slips`): each section of the defaults and of a machine left empty
  or written as one value, and a role nobody knows; `validate`, `list` and `status` must answer in
  words.
- **A drill for the fleet file's text** (`tests/drills/fleet-file-layouts.py`): machines added to and
  taken out of 1,600 layouts of a file; each time the rest must stay as it was, and each emptied
  file takes a machine again. And 18 files written in unusual ways: each is written right or
  refused with the file untouched.
- **The app, after a sixth check:** a failed build of the tools for install media no longer starts
  the media job again (the offer came back in a loop); Module sources, with settings changed
  meanwhile, says what it did also to whoever stayed on the page where the setting was typed, in
  the line that says it.
- **The app, two stalls of the first run** (from the review's walk through it): the wizard's last page
  asks whether the recovery key was written down before it goes on, as the terminal and *Protect*
  do; and when making install media fails because butane, coreos-installer and xorriso are not
  there, the app offers to build them and then makes the media (the job ended with "run:
  kiwi-server toolchain build" in an output nobody had open).
- **The app, after a fourth review** (of the settings filter, the access groups and the orders): a
  setting typed a moment ago counts for *Only what it sets itself*; the filter keeps *Add or
  remove…* for a machine with a list of parts of its own, as the page's does, and no longer
  disturbs that section's own search; a jump to a setting (Find, *Open its settings*) shows it
  with the filter off; a machine that sets nothing leaves the choice alone for the next one. An
  order's message is what came of it, not a note the command wrote beside it. Messages are plain
  text (a line with `<fleet>` in it came up empty). Module sources keeps settings changed while
  its command ran. Several of the app's commands may write the file at once, and the app saves
  again only when all are done (a command that never comes back holds it for a quarter of an
  hour at most). A master's standby stays known when the file is read again.
- **The app: *Only what papaya sets itself*** at the foot of a machine's settings, as on the page:
  the settings the machine sets, the others hidden with the sections that then hold nothing. A
  value it does not set reads "Every machine: off" in a chooser ("Inherit (off)" before) and
  "every machine: UTC" beside a field.
- **The app: the sidebar's counts by state are buttons** that lead to those machines, and stand in
  two columns in a large network (nine states in one column covered the last areas). A value a
  machine does not set itself is marked "every machine: …" in its settings, in the page's words
  ("inherited: …" before). The large made-up network (`KIWI_PREVIEW_MANY=1`, 80 machines) reaches
  the app's preview too.
- **The Machines table's Parts column starts with what tells most** (page and app): the parts
  nearly every machine has (VPN connection, Web addresses, Backups) come last. Every row began
  with "VPN connection, Web a…", cut there.
- **The app, Access rules: a machine's row says what its group gives it.** With *Every app* on, each
  machine's row said "nothing" (it named only what was switched on for that machine alone). It says
  "its pages, with Every app" or "all of it, with Everything on the VPN" now, and follows the
  switches as they are flipped.
- **The app: a machine that is asleep** (its window, or one that runs only on demand and is
  off) has a word and a dot of its own. The app had none: its look at every machine stopped
  with an error on the first such machine, and the sidebar and the Overview stayed on
  "Checking…" (seen with lemonaide switched off). A state a newer kiwi-server may add later
  goes by its own name instead of stopping the look. A machine that is asleep is not counted
  as missing ("6 of 6 online · 1 asleep").
- **The app: *Activity…*** with nothing to show (every network without a control node, or a
  filter with no entry) was a blank dialog; it says "Nothing here" now.
- **A test starts the app** (`tests/test_app_starts.py`, `tests/drills/app-walk.py`): the
  made-up network, every machine's page and settings, the menus, Preferences, every dialog,
  the setup wizard. No test had ever started it; both errors above were found the first time
  a script did (the review of 1 Dec 2026). CI runs it in a Fedora
  container; `tools/private-session.sh` works where there is no `/run/user/$UID`.
- **The app's walks run on a Wayland compositor without a screen** (`mutter --headless`) when
  there is one, in the same private session. GTK's Broadway stays for a person who wants to click
  the preview in a browser, and as the fallback: its daemon crashed in about one walk in three
  once the pages grew (in its `decode_nodes`; twelve core dumps in half an hour). Pictures from
  `app-shots.py` are 1280 by 860 now instead of Broadway's 1024 by 768.
- **The app's *Getting started* does what `kiwi-server next` does** (as the page's *Set it up*
  does). It ran `apply` for the first set-up, which has no step for a machine that was
  installed encrypted and waits at its first start for the one-time key of its media: found by
  reading the code (the review of 1 Dec 2026), not tried on a machine yet. Now: a master at a
  hoster kiwi-server installs at is installed there from the list (*Install it at netcup…*; the
  guide spoke of a USB stick for every machine); *Set it up* gives a waiting machine its key
  first and sets it up a minute later by itself; a machine whose address the router gives is
  asked for as before and reached with `kiwi-server next FLEET HOST --at ADDRESS` (an
  address, or its name on the home network). *Set it up* and its follow-up run `next` with
  `--set-up`: the machine's key and its set-up only (both further down). Without it `next --yes` installs a rented
  server anew when it does not answer at that moment, which is right for *Install it at …* and
  wrong for a button that says *Set it up*. A hoster's sign-in page opens in the browser instead
  of its link standing unread in the output.
- **The app is also walked with a network nobody has installed yet** (`KIWI_PREVIEW=fresh
  tests/drills/app-preview.sh WALK`): made by `init --answers`, every command the real one, the
  whole of it without any network (bwrap). The made-up network has no machine that is not set up,
  and a fresh start begins exactly there. `tests/test_app_starts.py` runs both walks, CI too (its
  `app` job is a privileged container for it: bwrap makes the empty network namespace there).
- **The made-up network answers for Accounts and Access rules** (`tests/drills/madeup.py`): people,
  who asked for an account, invite codes; three groups of the VPN with their devices and the linked
  network, drawn by the real `access.view()`. Both pages showed "could not be read" in the app's
  preview and pictures; the walk now fails when they show no content.
- **The app: one bar for changes**, at the window's foot from any place: what is changed and not
  saved (*Save*, *Discard*), and which machines have changes that are saved and not applied
  (*Apply*). It replaces the Save icon that appeared top left and the reminder on the Overview;
  *Discard* is new. Access rules and Linked networks save through it too: a change there shows in
  the bar ("Access rules: changes are not saved yet"), stays while one looks elsewhere, and after
  *Save* the page stays where it was. Their own Save buttons and the messages that vanished
  ("Saved — apply the master and the nodes") are gone: the bar says which machines to apply.
- **The app: Find (Ctrl+K).** One field on top of the sidebar for a machine or one of its tabs, an
  area, a part on a machine, a service to open, a setting (it leads to the section that holds it)
  or something to do ("update everything", "restart papaya", "back up lime", "add a phone"). The
  app had four shortcuts and no way to type where one wants to go.
- **The app: a machine's settings are two lists, and parts are added in one place.** The list beside
  the settings was: Machine, an entry named after the role ("kiwi-node") that held a switch for
  each of the 33 modules, three lines of text each, then "Modules", then "System". Now: *This
  machine* (Machine, Role, Network, Updates, Disk unlock, Advanced) and *Its parts*, which starts
  with *Add or remove…*: every part the role can run, by what it is for, with its whole
  description and a field that finds one ("backup", "photos").
- **The app: a machine's page has the control page's five tabs.** It was one column four windows
  long, with *Restart* at its very end. On top now stands who the machine is and how it is: its
  state, what kind of machine it is and what it is for the others, and a line that tells its story
  ("Applied 5 h ago. Last backup 5 h ago. All 21 services run."). Under it: **Overview** (what
  needs attention, four numbers, *What you can do* with a sentence each: Check now, Preview, Apply,
  Restart, Switch off; the details folded), **Services**, **Settings**, **Backups** (with its parts
  on other machines) and **History**, which is the machine's own and no longer needs a control
  node. Nothing was taken out.
- **The app has a place for every area of the network.** Its sidebar was the list of machines;
  everything else sat in two submenus (14 entries), in Preferences (10 buttons) and at the end of
  a machine's page. The sidebar now names the fifteen areas of the control page's menu, in its
  order and under its words (one list for both: `lib/kiwiserver/areas.py`, with the page's line
  drawings), and each is a page of the window: Home, Machines, Services, Devices, Accounts, Access
  rules, Linked networks, Backups, Recovery, Disk unlock, Controllers, Activity, Settings, Module
  sources, Help. Nothing was taken out; what moved:
  - **Machines** are a table, the page's (`machtable`): the masters on top, a group per site, the
    counts as filters, the filter's words (`state:down site:home part:dns`), ticks with *Check*,
    *Preview* and *Apply*, *Add a machine*, *Update everything…*. A machine opens from its row; the
    sidebar's foot counts the machines by their state. Home no longer repeats them as cards.
  - **The menu** keeps opening, starting, joining and restoring a network, the recent ones, *Sync
    now*, *Preferences*, *Help* and *About* (10 entries, from 23).
  - **A machine's menu** has *Install media*, *Look inside*, *This machine was lost or replaced…*
    and *Remove…*; *Preview* is a button beside *Apply*.
  - **Preferences** keeps what is about the app. Sharing, locking and a lost computer are under
    *Controllers*, with SSH certificates; the build tools under *Help*; *Render every machine* and
    *Make install media for every machine…* on *Machines*.
  - **Devices** lists the devices first, then *Add a phone or laptop*.
  - **One word per thing** in the app's texts: machine (not host), network (not fleet; the file is
    still the fleet file), part for a module on a machine (module stays for *Module sources*),
    install media (not ISO), control node (not home server). The settings' help texts say the same
    on the page.
  `tests/drills/app-shots.py` draws every place of the app into pictures, without a screen.
- **The app, small things from the review:** help of a base setting and of *SSH certificates*
  opens a docs page that exists (`docs/fleet.md`, `docs/security.md#ssh`); six texts name the
  place a thing is in today (Preferences, Sharing; the page's *Controllers*); a first step that
  fails keeps who it is about ("riseup: its API does not answer (Network is unreachable)", not
  "its API does not answer (<urlopen error …>)"); 39 GTK warnings per settings page are gone;
  two functions nothing called are removed. `install.sh` says when libadwaita is older than
  the 1.6 the app needs.
- **The control page's look** no longer waits for a machine that is off: without a fresh
  report of its agent a machine is asked only where one of its addresses answers, a
  connection to a machine switched off under it ends within half a minute (SSH keepalives),
  and a login of the look has 90 seconds.
- **The control page's *Set it up* never installs.** It ran `kiwi-server next --yes` for every
  step, and `--yes` is the only guard before a hoster's server is erased: pressing *Set it up* for
  a rented server that was installed a moment ago and did not answer yet installed it again,
  without a question (*Install it at …* asks). New: `kiwi-server next FLEET HOST --set-up`, the
  machine's disk key and its set-up only; it makes no install media and installs nothing, and
  says "does not answer yet" instead. The page's *Set it up* runs it; the control node's API takes
  `{"only": true}` with the action `setup`. *Install it at …* and *Give it its place on the VPN*
  are as they were. Found by a review on 1 Dec 2026, by reading; no server was lost.
- **`kiwi-server next FLEET HOST --at ADDRESS`**: where a machine at home answers whose address
  the router gives (an address, or its name on the home network). A machine installed encrypted
  that waits at its first start gets the one-time key of its media at that address first. The
  page's *Set it up* for such a machine ran `apply --ssh`, which has no such step.
- **The app: a new phone or laptop is offered the group without the admin pages.** The form took
  the first group by alphabet, in a new network "devices", which reaches everything and the admin
  pages: the listing's default group never reached the form (since 2.159.0, which made it). Whoever
  added a device in the app without looking at *Who is it for?* gave it that group; Access rules
  shows where each device is. The control page was not affected.
- **The app follows the control node again after a sync that brought something.** The first such
  sync left the app waiting for its own end: from then on it no longer fetched when the control
  node said something had changed, until it was started anew.
- **The app's preview and its test walk no longer look at the computer's own network.** What the
  preview does not make up went to the checkout's `kiwi-server` as it was, and the walk opens the
  setup wizard, whose questions ping each address at home they might suggest: every run of
  `tests/test_app_starts.py` on a desktop pinged eighteen addresses of that home network. Those
  commands now run in a network namespace with nothing in it (bwrap, or `unshare`); where neither
  can make one, the preview refuses and the test is skipped, except in CI. `tools/gui-preview.py`
  asks the questions the same way. The app itself looks at the network as well (whether this
  computer is on the VPN: it opens port 443 of the network's first services by name), and the
  made-up network's names were `sorbet.home`, `papaya.home` …: names of real machines where the
  previews are run. A walk and the pictures now run wholly inside such a namespace, the app too,
  and the made-up network's domain is `.example`.
- **Machines come and go in a network that has a person's computer.** `client add` writes
  `clients:` at the end of the file, and adding a machine wanted `hosts:` to be the last section:
  from the first person's computer on, `kiwi-server add`, *Take in a waiting machine* and *Add a
  machine* in the app and on the page ended with "hosts: is not the fleet file's last section"
  (since 2.329.0). The machine's whole block now goes to the end of `hosts:`, wherever that is,
  and only when the file then says what it said before plus the machine. Taking the last machine
  out of such a file cut `clients:` off with it; it stays. A machine written on one line
  (`lime: { role: node }`) can be taken out as well: it was refused, or, as the file's last line,
  ended in an error. Tried on 1,600 layouts of a file: every machine added (both ways) and taken
  out again leaves the rest as it was.
- **A machine is added only to a file that then reads as before plus that machine.** With `hosts:`
  as the file's last section the new block was put at the end unchecked: where someone had written
  the machines on one line (`hosts: { lime: { … } }`) or indented their names by four, the file no
  longer read afterwards (since 2.47.0). Both are now refused in words, with the block to put in by
  hand, and nothing is written. And after the last machine was taken out (which leaves
  `hosts: {}`), no machine could be added any more: it now takes one. Taking a machine out says so
  when its name is written in a way the text is not found by (in quotes), instead of "there is no
  host called …".
- **`kiwi-server mtu --write` reads the file back before it writes.** It puts `wg_mtu:` into a
  machine's block as one line at six spaces; where the block's settings are indented further, the
  file no longer read. It now refuses there ("not laid out so that one line can change"), as it
  did for a block written on one line.
- **Three answers the first run offers made a network that did not validate.** A machine at home
  on *Debian 13* with a fixed address got the network's ring and no encrypted disk to bind it to
  ("unlock.rings is set but debian.encrypt is off"), in the first run and in *Add a machine*: it
  is now written as the master is, encrypted, with SSH in its initramfs, so `kiwi-server next`
  gives it its one-time key at its first start. A fixed address with the router's address left
  empty was written without a gateway ("static needs gateway"): the questions now say so, at the
  router's address and at the machine's. And without a master, a machine could by chance not be
  called what a master would have been called ("Two machines are called trifle").
- **Adding a machine with a fixed address to a network whose machines name no router** (one with
  only its master so far): the block was written without a gateway and did not validate. The
  router of this computer's own home network is now taken when the address is in it. Where this
  computer knows none (a control node's container), the block is written as before.
- **A new network's master holds no key to the home.** Since 2.169.0 the first run gave the
  master a ring (`away`) that opens the first machine at home after a power cut. A master is
  usually a rented server. The first run now writes that ring only when its answers ask for it
  (`master_ring: true` with `init --answers`); the questions do not offer it. Without it the first
  machine at home opens with its key (at its screen, or `kiwi-server unlock`), and the others open
  with the ring that machine serves, as before. Networks that have the ring keep it.
- **A Debian machine at home is always written encrypted**, as the master is (`debian.encrypt`,
  SSH in its initramfs for its first key). One that gets its address from the router, or is the
  first machine at home, was written without encryption.
- **A partner's card is looked at before it is taken.** A card comes from someone else. Its
  name, its master's address, its link key, its mesh, its name ending, its DNS address and its
  groups were taken as written, and they go into the master's VPN server and into the network's
  DNS. Each now has to be what its name says and nothing more: a name of letters, digits, dots,
  dashes and underscores; an address or a host name; a WireGuard key; a private network of a /16 or
  smaller; a name ending; one private address; private networks. Anything else is refused ("not
  taken: …") and nothing is written. The partners already in `federation.yaml` (taken earlier, or
  written by hand) are read as before, unless a field holds a character that is not its own (a
  space, a quote, a semicolon in an address): that is said when the file is read. A card with its
  key or mesh in another form ended in a Python error before. Whoever took a card from someone
  they do not know should look at that partner's entry in `federation.yaml`.
- **Slips in a fleet file kept by hand are said in words.** A typo in a machine's role
  (`role: nodes`), or `role:` left empty: `validate` said so, and `list`, which the app and the
  control page read, ended in a Python error (KeyError). A section left empty (`network:` or
  `unlock:` with its lines deleted or commented out) or written as one value (`unlock: away`,
  `node: cloud`) ended `validate`, `list` and `status` in one (AttributeError). An empty section
  now counts as not written; any other kind is said with its place, as in "hosts.plum.unlock holds
  its settings on lines under it (a mapping); it is written as the value "away"". A value of the
  wrong kind deeper inside (a number where a list of rings belongs) can still end in a Python
  error.
- **An *Address range* that is no range is said in words.** The setting takes any text; one
  without a dash, or with an end that is no address, ended every command in a Python error, and
  the control page showed "ValueError: not enough values to unpack" for it.
- **A drill for the first run's answers** (`tests/drills/first-run-answers.py`): 600 sets of
  answers, most as the questions offer them, about half with something wrong on purpose. Each
  makes a network that lists and validates or is refused in words, and the check the app and the
  page ask while someone types agrees with what `init` then does.
- **A drill for the steps after the first run** (`tests/drills/first-steps.py`), on networks those
  answers make: machines added and taken out (uCore, Debian, a starter's system), a master for a
  network that had none, people's computers; every field of the settings form sent back with
  other values, the way the control page saves; `kiwi-server access` with generated commands; and
  the master's set-up script rendered. Each step must leave a network that validates or be
  refused in words. It found the address range above.

## 2.332.0 — people's computers: install media, managed computers, the kill switch's policy

- **`kiwi-server client iso FLEET NAME --base INSTALLER.iso`** makes install media from Fedora's
  installer: it installs Silverblue, Bluefin, Bluefin-DX or Phoenix Desktop (`phoenix`,
  `phoenix-dx`: Bluefin with clevis in its boot system) straight from its registry onto an
  encrypted disk, powers off when done, and the computer joins the network at its first start
  with a one-time code on the stick (14 days, `--days`). Signed images are switched to their
  signed origin at the end of the install. `--admin-key` adds the IT department's own way in
  (a local admin by key only, sudo, SSH). Drilled on sh3: Bluefin and Phoenix install in 11
  minutes, open with the passphrase, join; Phoenix's disk then opens by the network's ring
  alone, nobody at its prompt (30 s).
- **Managed computers** (`client add NAME --managed`, `kind: managed`): logins with the
  network's accounts (Kanidm's own client, layered), sudo for the network's admins, the
  Accounts page's *Computers* column (who may log in, who is admin), their apps from Flathub
  (`apps`), only the network's admins install software (`lock_software`), GNOME's settings and
  locks (`desktop_settings`, `desktop_locks`). Tested against stand-ins, not on a VM yet.
- **The kill switch's policy**: with kiwi-killswitch 0.3.0 on a computer, the agent writes
  `/etc/kiwi-killswitch/network.json` from the profile: the modes `full` (everything through the
  VPN, or through one of the network's gateways on its LAN) and `network` (only the network; the
  Internet the computer's own way), every name at the network's DNS in both; the gateways with
  every MAC of a moving address; `killswitch_modes` / `killswitch_mode` in the client's block. A
  managed computer is fixed to `full`. The person's own VPNs stay theirs (kiwi-killswitch's
  `own`). Machines report their MAC for it.
- **Every name at the network's DNS** (its blocklist) while a computer's VPN is up, full or not
  (it was only the network's names unless full).
- **The join link** for Kiwi Agent (kiwi-agent, in the catalog): the code and the CA's sum;
  `client invite --link`; `GET /api/client/ca`.
- **The agent's bind** layers nothing where clevis is already in the image (Phoenix): the older
  agent failed there with rpm-ostree's "No packages in transaction".
- `client list --porcelain` stays JSON when this computer is off the VPN (the note about the
  control node's home address went to stdout).
- kiwi-modules 0.144.0: the Kanidm groups `computers` and `admins`, `accounts.sh desktop`.

## 2.331.0 — the app on a person's computer, and its disk opened by the rings

- **Kiwi Network** (`kiwi-desktop`), a small app on a client computer, installed with kiwi-server's
  app: whether the network hears from the computer, its VPN connection with a switch, its disk,
  its updates; *Join a network…* (paste the command from the page), *Bind…*, *Update now*,
  *Leave…*, as root through polkit. It reads `/run/kiwi-client/status`, which the agent writes
  every minute without a secret in it. Tried under Broadway with a made-up status.
- **A computer's disk** (`unlock:` in its block under `clients:`, as a machine's: `rings`,
  `threshold`, `switch`) opens by the network's rings. The person binds it once at the
  computer (`sudo kiwi-client-agent bind`, or *Bind…* in the app: clevis and its boot-system
  part go on, the boot system gets the network, the passphrase is asked); from then on the
  agent keeps the binding as the network says without the passphrase, and unbinds it when
  `unlock:` goes. `kiwi-server client policy FLEET NAME` shows the policy.
- **`sudo kiwi-client-agent leave`** takes away what the agent put on the computer: its VPN
  connection (only the one it made), the network's CA, the disk's binding, the agent.
  `client remove` no longer needs `--ssh` for that.
- **The agent renews itself**: its profile names the newest agent; a newer one is fetched,
  checked against its signature and installed. An agent of 2.330 cannot: its computer's *Join
  command* on the Devices page (now always there) puts the new one on it.
- Not drilled on a machine yet: the binding of a real disk, the renewal, the app's root actions.
  Tested against stand-ins (clevis, nmcli, the trust store, pkexec, curl).

## 2.330.1 — three fixes from the first rollout and drill of 2.330.0

- **`apply --careful`**: a site of the network that does not answer through a master before its
  apply (a machine that is off) no longer stops the apply after it; the master's line names it.
  With lemonaide switched off, the rollout of 2.330.0 stopped after sorbet for that alone.
- **The join command** of a computer fails, and says why, when its code is used up or too old;
  before, it did nothing and ended well.
- **`client invite`** prints the command alone on standard output, the hint on standard error,
  so `$(kiwi-server client invite …)` gives the command.
- The client drill (`tests/drills/client-agent-vm.sh`) passed on the Debian desktop VM against
  2.330.0 except for these: the join, the profile (the CA in the system's trust, the
  `kiwi-home` connection carrying the mesh and not the Internet) and an order.

## 2.330.0 — people's computers joined, kept and updated by the network

- **Clients** (docs/machines.md, "People's computers"): *Add a computer* on the Devices page
  (or `kiwi-server client add NAME --vpn`, `client invite`) shows one command to run on the
  computer. It works once, within a day, carries the network's CA, and puts the agent on it;
  kiwi-server need not be on that computer. The agent now also applies the computer's
  profile, signed with its key: the network's CA in the system's trust store, and its place on
  the VPN as a NetworkManager connection (`kiwi-<domain>`) that comes up by itself, with only
  the network's names asked there (or everything through the VPN, `--full`). It takes two
  orders, *Update now* (rpm-ostree or apt) and *Apply its profile*: buttons on the Devices
  page, or `kiwi-server control order FLEET NAME update|profile`. The page lists the computers
  that report, with the machine of the network whose hardware each one runs on (machines now
  report the same salted sum of their board's id; a board without an id of its own has none).
  The control page takes all of it under `/api/client/` from every VPN group and from home
  (kiwi-modules 0.143.0). Drill: `tests/drills/client-agent-vm.sh` on the Debian desktop VM; its
  report part passed twice before this release, the join, the profile and the orders need a
  control node of this release and run after it.
- `client list` works (2.329.0 lacked an import); `client remove` takes the computer off the
  VPN too, and the last one takes the `clients:` block along.
- **The lean AI**: `ai load` says whether the model went onto the graphics card, partly, or to
  the processor (llama.cpp's log), and what helps (`ai.card_free_mb`, a smaller model). The
  fleet's model is found when llama.cpp lists its quant by the end of the name (`UD-Q4_K_S` as
  `Q4_K_S`; kiwi-modules 0.142.0).

## 2.329.0 — people's computers report to the network

- **Clients** (docs/design/clients.md, the first step): a person's computer (a desktop, a
  laptop, a pentest system on a portable SSD) is listed in the fleet file (`clients:`), and an
  agent on it tells the control node once a minute how it is: which box it runs on (a sum of
  the board's id, salted for this network: the same SSD on two machines is one client on two
  boxes), its system, its VPN links, whether its disk is encrypted and bound to rings, its
  pending updates. Signed with a key of its own from the seed; a client's report can never pass
  for a machine's. `kiwi-server client add|install|list|remove`, `POST /api/client-report`,
  `GET /api/clients`; the control page's proxy takes the reports from every VPN group
  (kiwi-modules 0.141.0). It takes no orders yet and changes nothing on the computer.
- **`remove`** sets a machine's disk keys aside in the store (`secrets/luks/removed/<day>/`), as
  it does its kept passwords: before, they stayed under its name, and a new machine of that
  name would have found them.
- The fleet file can get a new block at its top level in place (`fleettext.put`), with its
  comments kept.

## 2.328.0 — a new site no longer restarts Pi-hole

- **DNS**: the fleet's names reach Pi-hole as a hosts file it reads again by itself
  (kiwi-modules 0.140.0): a new or removed site rewrites the file, and the running Pi-hole
  answers for the new name within a second. Before, the names were one of Pi-hole's variables,
  and each such change restarted Pi-hole on every DNS machine of the network at once: on 28 Nov
  the rollout that took mulberry's names away restarted four of them. kiwi-stack 0.9.46 knows
  files a part reads by itself (a module's `live` output) and restarts nothing for them;
  `kiwi-server plan` marks them "read again while running". The first apply with this release
  restarts each Pi-hole once, for its new settings; the old variable's names go with it.
  Drilled: `tests/drills/dns-names-live.sh` (a name added and taken away on lime; Pi-hole
  answered and forgot it, from the same start through both applies; no DNS miss on the moving
  address or on lime while its first apply restarted Pi-hole).

## 2.327.1 — a careful apply waits for the network after a master

- **`apply --careful`**: after a master it also asks every site of the network, from the
  master's Pi-hole as `kiwi-server check` does, until all answer (two minutes at most). Its VPN
  server may have restarted, and the nodes' tunnels take a moment to come back: on 28 Nov the
  check right after a rollout found nine sites gone for that moment. The master's line says
  "the network's N sites answer through it"; when they do not, the apply stops there and names
  them.

## 2.327.0 — the moving address stays when both gateways see the same fault

- **The moving address (vip)** no longer disappears when both machines of a pair fail the same
  check at once. A failed check (the Pi-hole answers no name; the master does not answer
  through the machine) used to put the machine into a fault state, and when the master's VPN
  server restarted (28 Nov 2026, an apply), both gateways lost their route to it in the same
  second: for 17 seconds nobody held 192.168.2.69, and the home had neither DNS nor its
  gateway, though both Pi-holes answered. Now a failed check lowers the machine's priority: a
  single failing machine still hands the address to the other, and when both fail, the holder
  keeps it (kiwi-modules 0.139.0, keepalived image 2.3-kiwi3; the image's pair test shows both
  cases with the old and the new image). The vip container restarts once with the apply; the
  address moves to the other machine for that moment.
- **The lean AI** says where each model went in its log (on the card, or on the processor), and
  `ai.card_free_mb` (default 1024, llama.cpp's own) sets how much of the card it leaves to other
  programs: on a card another program holds, a model went to the processor without a word
  (kiwi-modules 0.138.0; tried on lemonaide beside Studio).

## 2.326.1 — an order's answer at once; two small fixes

- A machine's agent sends what came of an order at once, in a report of its own, instead of
  with the next minute's: an order took 107 s from asking to its answer on a test machine.
- **`kiwi-server check`** counted a machine without the VPN that did not answer at all as
  passed (since 2.325.0): it now says "not reached" and fails.
- **`kiwi-server remove`** sets the machine's kept secrets aside in the store
  (`removed/<day>/…` in `secrets/pins.json`) instead of leaving them under its name: a machine
  added later under that name would have taken them over. They are not deleted: the machine
  removed may still run with them.

## 2.326.0 — a machine's agent takes orders

- **Orders for a machine's agent** (docs/control.md): restart, start or stop one of the
  machine's own services, or run its update now, given through the control node
  (`kiwi-server control order FLEET MACHINE restart kn-vault`, `… MACHINE update`; `control
  orders` lists them; `POST /api/orders` for the apps). The agent gets the order with the
  answer to its next report, within a minute, signed with the machine's own key; it runs an
  order once, refuses one older than fifteen minutes, one for a service outside its stack and
  anything that is not one of those four, and says what came of it with its next report. The
  order and its answer are in the Activity. No SSH is needed for it, and no apply goes this
  way. The step after the reports in docs/design/scale.md ("The agent"), and the way the client
  agent for desktops will take what the network pushes. An agent of an older release, or an
  older control node, works on as before.
- `tests/drills/agent-orders.sh FLEET MACHINE SERVICE` proves it end to end.

## 2.325.0 — an apply no longer takes a running machine's names away

- A machine whose settings this kiwi-server cannot read (most often a setting a newer release
  saved) was left out of the names every other machine carries, with a warning only. An apply
  of any other machine, `apply --changed` among them, would then have given the name servers
  and the master a list without that machine's names, and its sites would have been gone from
  the network. Now such an apply stops before anything is touched, names the machine and says
  why; for an unknown setting or module it says to update kiwi-server. A machine that was never
  applied has no names yet and stops nothing. (docs/machines.md, "Running machines")

## 2.324.0 — the disk's key is asked again only when something changed

- Each apply of an encrypted machine asked whether the disk's key on record still opens its
  disk, and on uCore whether its key for the console is there: each question goes through the
  key derivation, which takes seconds on purpose (1.8 s on a virtual machine, 3.7 s on a Rock
  Pi). Once the key opened a disk, the device and a sum of the disk's LUKS header are kept in
  `secrets/luks/<machine>.opens` (a sum of the key, never the key). While the key and the
  header are the same the answer is the same; a new key, a new binding or any other change of
  the header writes the header anew, and the key is asked again. An apply that changes nothing:
  16.4 s became 13.1 s on a uCore machine, 23.5 s became 21.6 s on a Rock Pi E.

## 2.323.0 — firewalld is asked over D-Bus

- The firewall steps of an apply asked firewalld up to seven times with `firewall-cmd`, which
  starts Python each time: 0.7 s per question on a small machine. They ask over D-Bus now
  (`busctl`, a hundredth of a second) and use `firewall-cmd` only where that does not answer and
  for what has to be added (kiwi-stack 0.9.45). On a uCore machine the role of an apply that
  changes nothing: 9.9 s became 7.1 s. `tests/drills/firewall-reload.sh` passed with it.

## 2.322.0 — a Debian machine no longer fetches its package lists with every apply

- Every apply of a Debian machine fetched the package lists again (`apt-get update`), with
  nothing to install: 18 of an apply's 43 seconds on a Rock Pi E. Now once a day; a first
  apply and any install of a missing package fetch them as before (kiwi-stack 0.9.44). An
  apply that changes nothing on the Rock Pi E: 67 s on 2.320.0, 43 s on 2.321.0, 24 s now.

## 2.321.0 — an apply that changes nothing is a third faster again

- An apply made systemd read all its units again seventeen times, changed or not: once for
  every `systemctl enable`, `disable` and `daemon-reload` on its way. One such reload takes a
  quarter of a second on a small virtual machine, 0.8 s on a server with many units and a
  second and a half on a Rock Pi. Now a unit is written only when it differs, enabled only when
  it is not yet, and systemd reads its units again only when one was written or removed
  (kiwi-stack 0.9.43 for the role; `unitsh.py` for kiwi-server's own units: the agent, the
  rings' answer, the leash, the opener, the runbook, asleep). An apply that changes nothing:
  17 reloads became none; 67 s became 43 s on a Rock Pi E, 29 s became 21 s and 14 s became
  10 s on two virtual machines. Drilled before the release: an upgrade from 2.306.0, the
  pre-flights, a setting change, the runbook's units, a module added and removed, a hard
  power cut.
- `tests/drills/games-sleep.py` says who woke a server that would not sleep.

## 2.320.0 — the log says who woke a sleeping game server

- **games**: when a sleeping server wakes, the sleep service's log on the machine names where
  the knock came from: an address at home or on the VPN, or "outside the home, through the
  master" for what the master hands on (`journalctl -u kn-games-sleep`). A public server on a
  well-known port is knocked on by the Internet's scanners all day and hardly sleeps (medlar's
  public Minecraft server did not stay asleep for five minutes); until now the log only said
  "a player knocked". (kiwi-modules 0.136.0)
- **Three quieter logs**, found by reading the machines' own logs of a day (kiwi-modules
  0.137.0). Transmission asked for a forwarded port every eight seconds inside the VPN
  client's network, where no router answers: twenty thousand log lines a day on the machine
  that runs it; switched off. A machine's report to the control node went through a file on
  the disk each time, with a warning: it stays in memory now. A Tang ring's health check asks
  every five minutes, not every minute: tang writes each request into the log as an error
  line. Transmission, the control node's reverse proxy and the rings restart once.
- Words put right: the entry of 2.318.0 said the nodes' tunnels were set up anew on 27 Nov
  because the master's way out was away. The master's own log shows the home's address
  changing at that time: the provider renumbered the home's Internet line. The entry is
  corrected (kiwi-modules 0.136.1 corrects its own). The change itself stands as it is.

## 2.319.0 — the accounts are asked before an apply, too

- **accounts**: before an apply writes a machine's stack, Kanidm tests the config it would get
  (its own `kanidmd configtest`, in a throwaway container on the machine, as nginx does since
  2.317.0). A config it refuses stops the apply with Kanidm's own words, and nothing on the
  machine has changed. A Kanidm that does not start means no sign-in at any service that uses
  the accounts. (kiwi-modules 0.135.0, kiwi-stack 0.9.42: a `preflight` command written as
  `exec PROGRAM ARGS` runs the program itself, for an image without a shell.)
  `PART=accounts tests/drills/preflight.sh FLEET MACHINE` proves it.
- **`kiwi-server check`**: the sites of a machine without the VPN (`vpn: false`) are asked on
  that machine itself. From the master they could not be reached and counted as failed, which
  said nothing about them.

## 2.318.0 — the parts say whether they work

- **A node's tunnel to its master stays up when its check of the Internet fails.** The VPN
  client's own check asks names on the Internet through the tunnel, and when that failed it
  set the tunnel up anew every six seconds. Each time everything on the mesh was cut for that
  machine, and nothing was gained: it is the same server and the same keys. Seen on 27 Nov
  2026, when the provider renumbered the home's Internet line at 03:01: six machines set their
  tunnels up anew 76 times each; the line was back at 03:09, the mesh only at 03:14, and the
  master's backup of that night failed at its first try. (Corrected in 2.320.0: this entry
  first named the master's way out as the cause of that night.) The same happens when only the
  master's way out is away and the mesh itself is fine. Now the tunnel stays. Tried with the
  way to the Internet cut inside the tunnel: before, 23 restarts in a minute and the mesh
  broke off; now none, 230 of 230 pings to the master answered (kiwi-modules 0.134.0;
  `tests/drills/tunnel-steady.sh MACHINE` proves it). Every node's VPN client restarts once
  with this apply.
- **Health checks** for the reverse proxy, Pi-hole, the vault, fail2ban, the backup store, the
  VPN server, the control page and the public pages, every Tang ring, git, paste, the
  authenticator, Immich, Paperless, the caches, Transmission, the databases of Firefox Sync
  and BTCPay, Jabber, the hub, OpenCloud, the accounts (Kanidm), the sign-up pages, Firefox
  Sync and Minecraft servers (kiwi-modules 0.128.0 to 0.133.0). Podman does not take over the
  check an image brings: on the machines of one network 88 of 107 containers had none, and the
  status, the page and the runbook saw "running" and no more. Now a service that runs but does
  not do its job is named ("kn-vault reports unhealthy"). Nothing acts on it by itself. These
  containers restart once with the apply that brings the checks.
- **A careful apply** (`--careful`) also stops when a service of the machine it just applied
  reports unhealthy.
- The end of every apply, and `kiwi-stack verify` and `status` on a machine, name a service
  that runs and fails its own check ("unhealthy (it runs, and its own check fails): kn-vault").
  That alone fails no apply (kiwi-stack 0.9.41).
- **games**: the catalog's Minecraft (Java) has a folder for a server pack
  (`kn-games-files/<server>/modpacks`, in the container `/modpacks`), for a modded server and
  for taking one over from an older setup. `tests/drills/minecraft-takeover.sh` rehearses that:
  an old-style NeoForge server with a pack and a marked world, its two folders moved, the
  server in the fleet file; the world, the loader and the pack are the ones from before.
  Minecraft servers restart once with the apply that brings this.
  `tests/drills/enshrouded-takeover.sh` does the same for an Enshrouded server: its world moved
  to where the module keeps it, the game's 8 GB taken along; the new server finds the old
  world and downloads nothing. `tests/drills/abiotic-takeover.sh` and
  `tests/drills/satisfactory-takeover.sh` do it for those two games.
- **games**: a catalog game may name `health`; Minecraft and Satisfactory servers have their
  own check. Satisfactory's game now lies in `kn-games-files/<server>/gamefiles`, outside the
  folder that is backed up (it was in every backup). A Satisfactory server that exists
  downloads the game once more at its next start, or move
  `kn-games/<server>/config/gamefiles` there before the apply.
- The public pages' own `/healthz` answered with an error 500 since the pages got a container
  of their own; nothing asked it until the health check did.
- docs/modules.md says how to write a health check and who reads it.

## 2.317.0 — the reverse proxy is asked before an apply writes anything

- Before an apply writes a machine's stack, nginx tests the config it would get, in a throwaway
  container on the machine (its image, its mounts, the new files from a copy, no network). If
  nginx refuses it, the apply stops there with nginx's own words; the machine's files and
  containers are the ones from before and its sites go on answering. Until now such a config
  was found when nginx did not start again, with every site of the machine gone (a control
  node, 15 Nov 2026). Not asked when nothing of the proxy changes, so an apply that leaves it
  alone costs nothing; asked, it takes under half a second. (kiwi-stack 0.9.40, kiwi-modules
  0.127.0; docs/machines.md, "Running machines")
- **module.yaml `preflight`**: any module can have its service asked this way
  (docs/modules.md).
- `tests/drills/preflight.sh FLEET MACHINE` proves it with a broken nginx template: passed on a
  plain proxy and on one with public names.

## 2.316.1 — no false alarm in an apply, `ssh` to a master by its name

- An apply since 2.315.0 could print "error: the role stopped … in ks_unit_claims" for every
  host-side unit that names no script (eight lines on a master), while the role went on and
  ended well. Nothing failed and no machine was left with a failure mark; the lines are gone
  (kiwi-stack 0.9.39).
- **`kiwi-server ssh-config`**: a master's own name now leads to its address on the Internet.
  On the mesh its name is its VPN server's address, where no ssh answers, so `ssh sorbet` was
  refused while `ssh sorbet-public` worked. Run `kiwi-server ssh-config FLEET --write` again.

## 2.316.0 — a careful apply

- **`kiwi-server apply … --careful`**: one machine after the other, the least important first
  (leaves, then names and rings, then the masters; of a pair with a moving address the one that
  waits before the one that holds it). After each machine its sites are asked on the machine
  until they answer; the first machine that fails, or whose sites do not answer, stops the
  apply and the rest is not touched. A machine that does not answer at all is left out. For a
  change nobody tried yet: `kiwi-server apply fleet.yaml --changed --careful`.
  (docs/machines.md, "Running machines")

## 2.315.0 — a setting restarts only what is its own

- **A part's script on the machine runs again when its own files changed** (kiwi-stack 0.9.38),
  not for any change in the stack as in 2.314.0: a vault's setting restarts the vault's
  container and nothing else; the accounts' password length runs the accounts' script and
  leaves a gateway's routes alone. On quince a one-setting apply takes 18 seconds.
- **Fewer calls after the role.** Each ring is asked once per run, in one call for its key and
  its offer (it was twice per machine and ring). On CoreOS the boot system's SSH set-up leaves
  at once when it was set up with the same script and keys before: five seconds less per apply.
- A full apply that changes nothing, measured on quince: 177 seconds on 27 November before the
  accounts' wait was found, 28 now.

## 2.314.0 — a quicker apply

Measured on papaya (34 containers, a gateway, 15 open ports) with an apply that changes
nothing: the role went from 70 to 38 seconds (kiwi-stack 0.9.37).

- **A part's own script on the machine runs again only with a reason**: something of the stack
  changed, a container restarted, or it is not running as it should. Before, every full apply
  restarted them all: a gateway lost its routes for a moment and a backup started. An apply
  where only the stack changed now runs them when something changed; it left them before, so a
  setting such a script applies (shared folders, a sign-in set-up) waited for the next full
  apply.
- firewalld is asked once which ports are open (12 seconds less with 15 ports), a file that is
  there already as it should be is not written again, and systemd reads its units again only
  for a unit that changed.
- **`KIWI_APPLY_TIMES=1`** also prints each step of the role on the machine with its time, and
  the names of the files that changed. (docs/machines.md, "Running machines")
- `tests/drills/upgrade-rehearsal.sh FLEET MACHINE OLD_TAG [CHECK...]`: a throwaway machine is
  applied with an older release, then with the one under test, and its services are asked
  after each.

## 2.313.0 — two minutes less per apply where the accounts are; the role's log is root's alone

- **An apply of the machine with the accounts took two minutes too long** (kiwi-modules 0.126.2).
  The accounts' setup, run with every apply, waited for Kanidm with a command Kanidm 1.12 no
  longer has, so the wait never ended early. On quince a full apply that changed nothing went
  from 177 to 43 seconds.
- **The role's log is root's alone, and never a trace into it** (kiwi-stack 0.9.36).
  `/var/log/kiwi-server-role.log` was readable by every user of the machine; it is 0600 now. A
  role script run under `bash -x` switches the trace off: the script carries the host's secrets,
  and a trace would write them into that log. That happened on 27 Nov 2026 on a test machine,
  during a timing trace; the log was cleaned the same hour.
- **Talk forgets a name the Nextcloud no longer has** (kiwi-modules 0.126.1): after a change of
  the Nextcloud's name, or data taken over from another installation, the old signalling, STUN
  and TURN servers are taken out after every start.
- A setting or module this release does not know now says that an update is the likely cure,
  with the release's number: such a fleet was usually saved by a newer kiwi-server.

## 2.312.0 — a new site no longer restarts the machine's containers

- **A new name restarts nothing** (kiwi-stack 0.9.35). A new site gave every container of the
  machine one more name, and each of them restarted for it: adding a vault to a machine
  restarted the eleven containers of its Nextcloud. The running containers now take the name as
  they run; only the reverse proxy restarts. `kiwi-server plan` says so: "restarts kn-nginx;
  11 containers take new names as they run". Tried on a uCore machine, adding a site and taking
  it away again. (docs/machines.md, "Running machines")
- **A faster apply on an encrypted Debian or Armbian machine.** While a one-time disk key for a
  later install waited, every apply tried three keys on the disk, seconds each by design: 7 s
  of a 20 s apply that changed nothing. The disk's answer is now kept with the disk's id and
  asked again only after a new install or with another key.
- Taking over a v1 installation's data is rehearsed and written down (notes/migration.md):
  Nextcloud AIO with and without server-side encryption, and Vaultwarden, on a throwaway machine
  with stand-ins. `tests/drills/v1-standin.sh` makes the stand-in; `tests/drills/vault-client.py`
  is a small Bitwarden client that makes an account with an item and later checks both.

## 2.311.0 — the local AI: one Top-K for every request

- **`ai.top_k`** (kiwi-modules 0.126.0) fixes Studio's Top-K for every request, whatever the page
  or a program asks. Studio runs a model it has no preset for without a limit, and that holds
  the card back. On lemonaide with `top_k: 20` a request without Top-K writes 127 tokens per
  second instead of 91 with the quant that fits the card whole, and 47.4 instead of 44.8 with
  `UD-Q4_K_S`. 0, the default, fixes nothing.

## 2.310.1 — a build of an Armbian image no longer takes the builder's /dev/kvm

- **`armbian.builder`**: the build container has the builder's `/dev`, and packages set up inside
  it gave `/dev/kvm`, `/dev/vhost-net` and `/dev/vhost-vsock` to a group that exists only in the
  container. On the builder no virtual machine could be started any more; running ones went on
  (sh3, from 22 to 27 Nov 2026). Who owns each device node is now noted before the container
  works and put back after, also when a build fails. A builder that was hit: on it,
  `docker exec kiwi-armbian-build chgrp "$(getent group kvm | cut -d: -f3)" /dev/kvm /dev/vhost-net /dev/vhost-vsock`,
  or a restart of the machine.
- `kiwi-server ai connect` (without `--apply`) writes its hint to stderr: its output is a file
  OpenCode reads.

## 2.310.0 — the local AI: load a model, set up OpenCode

- **`kiwi-server ai models`** lists the models a machine's AI has and which one is loaded.
  **`ai load FLEET MACHINE [MODEL] [--quant Q] [--context N]`** loads one: after a start Studio
  has none loaded and answers no chat. A model that is loaded as asked stays; without a name it
  is the one loaded last.
- **`ai connect --apply`** loads the model and sets up every OpenCode on this computer: the
  model's context, timeouts of an hour, `top_k`, the network's CA. The rest of `opencode.json`
  is kept and the old file is copied beside it. OpenCode reads the key from
  `~/.config/kiwi/<machine>-ai.key`, a copy outside the secret store, because it starts while
  the store is locked. Without `--apply` the settings are only printed, as before.
- **`ai bench`** loads each model it measures and puts back the one that was loaded, also when
  a model fails to load. It records the reading speed too.
- On a machine with llama.cpp alone (`engine: llama`) the same commands work: the fleet names
  the models and their context, and `ai load` loads one ahead of its first request.
- Tried on lemonaide (RX 9070 XT, 27 Nov 2026): Tiel-Coder 35B `UD-Q4_K_S` loaded at 262144
  tokens in 41 s; it writes 47 tokens per second and reads 1429; `UD-Q2_K_XL` writes 117. The
  commands on a llama.cpp machine are tested against a stand-in only.
  (docs/roles.md, "A local AI")

## 2.309.0 — a lean local AI

- **`ai.engine: llama`**: the `ai` module runs llama.cpp's server alone in place of Unsloth
  Studio, for a machine with a small graphics chip or none: the same API and a small chat page,
  from an image under 1 GB. `gpu: vulkan` (the chip inside a processor, any with a Vulkan
  driver) or `none`; `models` by their names on Hugging Face, one in memory at a time, out of
  the memory after `idle_minutes` without a request (kiwi-modules 0.125.0; docs/roles.md,
  "A local AI").
- Its API key is made from the fleet's seed: `kiwi-server ai connect` and `ai bench` use it,
  `logins` shows it, `ai key` has nothing to take and says so.
- `kiwi-server ai` no longer answers "does not run the ai module" for a machine that does: it
  looked before the machine's modules were known.
- Measured on a Ryzen 7 PRO 5750G: a 4B model writes 17 tokens per second on its graphics chip,
  an 8B one 9.5. Tried with the processor alone on a Debian node and with Vulkan on a
  Radeon RX 9070 XT (uCore, Podman, SELinux). Not tried: `gpu: nvidia`.
- `tests/drills/ai-lean.sh FLEET MACHINE [ADDRESS]` checks a machine's lean AI: its page, the
  key, the models, an answer, and that a model leaves the memory when idle and comes back.

## 2.308.2 — an apply no longer cuts the containers' DNS

- On a Podman machine with firewalld (uCore), every apply reloaded firewalld to open the
  machine's ports. The reload dropped the containers' network from firewalld's trusted sources,
  the containers could no longer resolve each other, and two minutes later the reverse proxy
  answered **502 for every site** until the machine was restarted. Machines with the gateway
  part were spared (it already kept that source); lemonaide was hit on 27 Nov 2026. Ports are
  opened without a reload now, and the containers' network stays trusted across any reload; an
  apply repairs a machine that was hit (kiwi-stack 0.9.34).
- `tests/drills/firewall-reload.sh FLEET MACHINE URL` proves it on a machine: an apply, a reload
  by hand, the site fetched 200 seconds after each.

## 2.308.1 — no new CA on disk while the store is locked

- With the secret store locked, a command made a **new CA, its private key included**, in a
  plain `secrets/ca` folder beside `secrets.age`, and the store could not be opened any more
  ("exists and is not the store's link"). Making the CA, the writer lock and a disk's key now
  refuse to create the store's folder on disk, as writing a file has since 2.306.4: such a
  command stops with "the secret store is locked". (23 Nov 2026, after an update and a start of
  the app with the store locked; the stray CA was a new one, shredded; the real one was safe.)

## 2.308.0 — switched rings: auto-unlock by stopping a ring

- **A machine's own ring** (`unlock.switch`, docs/design/unlock.md): its disk is unlocked by its
  rings **and** its own ring. Disk unlock's switch (page, app) and `kiwi-server ring FLEET RING
  off|on` stop or start that ring at once, also while the machine is off; **For N minutes**
  (`ring … window`) runs it that long, and the ring stops again by itself (a timer on its
  machine). A machine waiting at boot unlocks within seconds: no SSH, no key typed. The owner,
  23 Nov 2026: "just stop the tang servers". Drilled on quince: it waited at boot with its ring
  stopped, and unlocked 21 s after the window opened.
- `tang.stopped` (kiwi-modules 0.124.0) keeps a stopped ring stopped across restarts and applies.
- The leash watches a machine's usual rings, not its own ring that is stopped on purpose.

## 2.307.2 — Disk unlock in plain words

- **Disk unlock** (app, page, `kiwi-server unlock FLEET`) says who unlocks each machine, by the
  machines' names: "Unlocked by papaya, lychee or medlar", "Unlocked by you (auto-unlock off)",
  "Not encrypted". What a power cut does is said once, on top, not on every machine; a warning
  only where a machine would wait. The rings are behind a fold. The owner, 23 Nov 2026: "by
  itself, with 1 of… what is this trying to tell me?"
- A machine with auto-unlock off still counts as encrypted for openers (2.307.0 left it out).

## 2.307.1 — opens by itself for a while

- With auto-unlock off, **Opens by itself for N minutes** (the page's and the app's Disk unlock;
  `kiwi-server unlock FLEET HOST --window`): if the machine waits at boot within those minutes
  (`unlock.window`, 5 by default), the control node's watchdog types its key. Outside them it
  leaves the machine waiting; before, it opened any waiting machine it could. Needs `unlock.ssh`.

## 2.307.0 — auto-unlock on and off per machine

- **Disk unlock, per machine** (docs/design/unlock.md): `unlock.opens: by-a-person` switches
  auto-unlock off. Its rings stay named but are unbound at the next apply, and it waits for its
  key or **Unlock**; switched on again, they are bound again. A switch per machine on the control
  page's Disk unlock and in the app's (saved, then that machine is applied), and in its settings.
- Secure Boot's hint names the BIOS route when the firmware refuses fwupd's db update (its KEK
  holds no Microsoft key, as on an ASUS board).

## 2.306.4 — one History; backups and Secure Boot said plainly

- **One History** (the app and the control page alike): a machine's History was three lists, its
  own journal, the control node's tasks and its log, and one apply showed up in all three. Now it
  is one list, each thing once, by day, newest first, with who did it, and **Changes**, **Backups**
  and **Problems** to narrow it down. The network's Activity is the same list for all machines. A
  failed update or backup says why: the last error it wrote.
- **A backup server takes every machine that backs up to it**: its `clients` list and every
  machine whose `backup.servers` names it. rockpi backed up to lychee, which did not list it, and
  was refused every night without a word.
- **Secure Boot's missing 2023 certificate** is its own warning with the way out (fwupd's Secure
  Boot database update, or a firmware update), not a bare failed `bootloader-update.service`.
- A machine's starts are read as exact times where its journal can (no time zone to guess).

## 2.306.3 — the local AI's login is listed

- `kiwi-server logins`, the control page and the app list Studio's login (user `unsloth`)
  on a machine with the ai module (kiwi-modules 0.123.4).

## 2.306.2 — a lean gateway; the cache serves no empty layers

- **The local AI starts** (kiwi-modules 0.123.3): the Studio image for AMD cards, Studio started
  without a Cloudflare tunnel and with its tools off (`ai.tools: true` allows them), no JupyterLab.
  First machine: lemonaide, an RX 9070 XT.
- **A gateway has no downloads and no SFTP** any more (the `node-gw` role and the `gateway`
  preset): `downloader` and `sftp` are modules to add where wanted; the setup wizard no longer
  asks where downloads go. Machines with their own module list keep theirs.
- **The LAN cache** (kiwi-modules 0.123.1, 0.123.2): a layer that several images share and that expired
  was served empty, and a new machine could not pull nginx. The mirrors now fetch it again.
- **The secret store stays open while a command runs**, and nothing writes a plain `secrets/` folder
  beside `secrets.age` when it is locked: an apply that pulled a big image for longer than the idle
  lock wrote two files (host keys, MAC addresses) into a new folder on disk.

## 2.306.1 — the local AI passes validate

- `validate` (and the control node) filled in `ai.allow` only at a render, so a machine with the ai
  module failed its check ("nobody may reach it"). The first such machine: lemonaide, the owner's
  workstation as an on-demand server.

## 2.306.0 — a local AI; boards set up without hand work

- **The local AI** (kiwi-modules 0.123.0, docs/roles.md "A local AI"): the `ai` module runs Unsloth
  Studio on a machine with a graphics card (AMD or NVIDIA), its page and its OpenAI-compatible API
  at `ai.<hostname>` for the LAN and/or the VPN only (`ai.listen`). `kiwi-server ai key` keeps its
  API key in the store, `ai connect` writes opencode's provider block, `ai bench` times each model
  and checks a few known answers, kept to compare. `on_demand: true`: a machine that is off unless
  someone starts it is no problem when it is off.
- **Boards built by kiwi-server** come up at their fixed address on the port `network.interface`
  names, in their boot system and their system; root takes the fleet's key and Armbian's
  first-login questions are skipped, so `adopt` needs no password; the volume grows before the
  role (the image's 2 GB root did not hold the role's images). `adopt` offers no agent keys
  before a board's password, and checks only its own sudoers file (Armbian's own failed the
  whole check). The app has a picker of the network's rings and says what a bare machine needs.

## 2.305.0 — what a machine remembers, and its own units

The owner, 23 Nov 2026: failed update units that could not be restarted or read, a History that
was nearly empty, a refresh that reset the view.

- **`kiwi-server history FLEET MACHINE`**: what the machine's own journal says of the last days:
  every apply (each now writes a line: which kiwi-server, from which computer), the nightly
  updates, what its runbook did, its backups and starts. The app's History and the page's History
  tab show it as "On the machine", next to the control node's log.
- **kiwi's own units as services**: `kiwi-server service` takes `kiwi-stack-update`,
  `kiwi-runbook`, `kiwi-role`, … too (start runs one again, logs shows it). The app and the page
  list them, folded away unless one failed. The failed update units of 22 Nov were the bug
  2.300.0 fixed; they ran again on medlar, lychee, papaya and sorbet.
- **The app keeps the view on a refresh**: open sections stay open, the scroll stays.
- **Encrypted boards built by kiwi-server** (2.303.0) get kiwi-server's unlock key in their boot
  system (the admin's was refused), the port by `network.interface` (a board with two ports), and an
  unlock that times out after the disk opened counts as done (Debian 13's `cryptroot-unlock`).
- docs/design/ai.md: the owner's workstation for the local AI.

## 2.304.0 — another exit every day, a ring on a small board

- **vpn-client `reconnect`** (kiwi-modules 0.122.0): `reconnect: "07:00"` connects the VPN client
  anew every day; with `server_countries` or `server_cities` the provider gives a random server of
  those each time, so the exit changes every day. The owner's v1 master does the same with a
  daily restart and six Mullvad cities.
- **Tang for 32-bit ARM** (kiwi-modules 0.121.1, `tang:15-kiwi7`): a Banana Pi M1/M2 on a battery
  can hold a ring. A machine's ring moves to the new image at its next apply.
- notes/migration.md: the owner's answers (the Banana Pi on a LAN cable, encrypted, unlocked by
  hand once; the daily new exit).

## 2.303.0 — encrypted boards built, and a lock for people

- **The encrypted Armbian image, built by kiwi-server**: `armbian: {encrypt: true, builder: sh3}`
  and `kiwi-server build` builds it with Armbian's framework on that machine, in a privileged
  container of its own (Armbian's Docker mode prunes the machine's images: not used; nothing there
  is removed). The builder gets the board's one-time disk key on a tmpfs and public keys only;
  with a fixed address the boot system takes it. The first `apply` replaces the one-time key, as
  for Debian. Built on sh3 for a Rock Pi E in about five minutes; the key in no log or file.
- **The secret store's lock is for people** (the owner, 22 Nov 2026): the sync with the control
  node runs while the store is locked. A merge opens it in memory with this computer's key and
  writes it back encrypted; a pull leaves a locked store locked (it opened it until now). The app
  syncs while locked and waits only when its key has a password of its own.

## 2.302.0 — a way out per group

- **Leave through a linked network, by group** (kiwi-modules 0.121.0): `kiwi-server federate A B
  --exit family,phones` writes `exit: [family, phones]`; only those VPN groups' devices leave to the
  Internet at B's master, each group with its own kill switch, and the others by A's own master.
  A device chooses its way out by its group. The control page and the app have a field beside the
  switch. A group the VPN does not have stops the master's render.
- tests/drills/multihop.py takes `--group` and `--elsewhere` for it. Tried on the two test networks:
  sorbet's group family leaves at crumble's exit, its group guests at sorbet's own.
- The test network's moving address is 192.168.2.69: .70 was also the address of the second test
  network's standby crumble-b. The drills look for a free address in every line of the fleet files.
- tests/drills/vip-gateway.sh: the device behind the moving address is a network namespace on a test
  machine (its own card and address) instead of a VM; through two switches it lost 3 of 58 fetches.

## 2.301.0 — one Pi-hole at a time

- **DHCP from the site's pair, done again** (kiwi-modules 0.120.0): only the machine that holds the
  moving address hands out leases; kiwi-server gives its dhcp-relay `follow` with that address,
  and both Pi-holes keep the whole range. The halves of 2.296.0 broke devices' addresses: Pi-hole's
  DHCP is authoritative, so each refused the other's leases and a device got another address at
  nearly every restart. tests/drills/dhcp-pair.sh (two Pi-holes and a dhcpcd client on a podman
  network of their own): the same address through two switches and with one Pi-hole gone, 14 of
  14; `HALVES=1` shows the old way (two addresses, 14 refusals in 7 asks).
- The app: a locked secret store holds the sync back until it is unlocked, instead of "Not in
  step"; a store that locked itself after the app's idle time says so.
- notes/migration.md: the plan for moving the owner's network to v2.

## 2.300.0 — updates run again

- **The nightly update stopped on every machine with a backup module** since 2.294.0 (kiwi-stack
  0.9.31): the backup before the update called the module's script without its `backup` verb, the
  script printed its usage and the update counted that as a failed backup. kiwi-stack 0.9.33 asks
  for a backup. Seen as a failed `kiwi-stack-update.service` on lime, lychee and quince.
- The drill for a device behind the site's moving address, tests/drills/vip-gateway.sh (written,
  not yet passed: notes/TODO.md).

## 2.299.0 — installs from the LAN

The owner, 22 Nov 2026: the LAN's cache is for updates and installs, "less traffic usage, faster
updates/installs since 1-10gbit/s possible here".

- **Install images from the LAN's cache** (kiwi-modules 0.119.1, the cache's `files`):
  `kiwi-server build` takes the Fedora CoreOS ISO and Debian's netinst from
  `cache.<hostname>/files/` first, on a computer on that LAN or the control node. The netinst: 77 s
  from the Internet the first time, 4 s from the cache after. Each image is checked as before
  (Fedora's signature, the checksum from Debian's own server); a cache that does not answer within
  three seconds means the image's own server.
- Updates already came through the cache, now said in the docs: a uCore machine's new system image
  (rpm-ostree pulls it through the registry mirror), podman's images, Debian's packages.
- **The app remembers its window size** (kiwi-template's kit, ui.md step 6).

## 2.298.0 — one login per machine

- **One SSH login per machine** for the calls of an apply (kept two minutes): an apply of lime went
  from 54 s to 38 s, most calls from about a second to 0.2 s. A probe, the boot system and a test of
  a new key log in on their own. `KIWI_SSH_REUSE=0` turns it off; `KIWI_APPLY_TIMES=1` prints each
  call to a machine with its time.
- The offsite drill: its stand-in on the host's network with its port opened on a firewalld machine,
  the store's reach checked before anything changes, and `--from-offsite` drilled (lychee's store,
  lime's repository back byte for byte).

## 2.297.0 — the runbook on the control node, a store back from its copy

- The moving address is said again every 30 seconds (kiwi-modules 0.117.1), and the Machines table
  names the machine that holds it.
- **The runbook on the control node**: `machine-gone` lines take the place of `recovery:` for the
  machines they fit, `backup-overdue: backup-now` starts a backup that is late, and
  `certificate-due: tell` leaves a certificate to a person.
- **A backup store back from its offsite copy**: a store installed anew after its machine was lost
  gets every repository its copy at the other place holds, and it has not, with
  `kiwi-server backups FLEET STORE --from-offsite` (kiwi-modules 0.118.0, `backup-offsite.sh bring-back`).
- Fixed: a text of several lines (a CA) written into the fleet file by a command could not be taken
  out again without losing the file's comments; it is written as a block of its own now.

## 2.296.0 — a moving address for a site's basics

- **The `vip` module** (kiwi-modules 0.117.0, docs/design/basics-twice.md): two machines of a site
  share an address (VRRP, keepalived); one holds it while its Pi-hole answers and, on a gateway,
  while the master answers through it; the other takes it within seconds. kiwi-server pairs the
  machines of a site with the same `vip.address`, gives both one password, lets the first by name
  hold it, and a Pi-hole that hands out leases gives the moving address as router and DNS server,
  each Pi-hole from its half of the range. Each machine says whether it holds it (its notes).
  Tried in two containers (it moved in about a second and came back); not yet on the test
  network's machines.

## 2.295.0 — a dead machine's part elsewhere, and a runbook

- **`move PART DEAD OTHER --gone`**: a part of a machine that is dead comes from that machine's
  newest backup onto another machine. A person decides it: what came after that backup is lost.
  The dead machine is neither asked nor applied; a plain move points at `--gone` when the machine
  does not answer, and `--gone` is refused while it answers. The recovery case "A machine is dead"
  offers it. Drill: tests/drills/part-gone.sh.
- **The runbook** (docs/design/runbook.md): `defaults.runbook` and `hosts.NAME.runbook` say
  beforehand what happens in which case; checked, and shown per machine (`kiwi-server parts`, the
  page, the app). `part-down` acts: a machine with such a line restarts a failed, crashed or
  unhealthy container of the part by itself (`kiwi-runbook`), at most `tries` times a day, and
  leaves a person's stop alone. `disk-full` acts too: images no container uses, a day old, are
  removed when the disk passes its mark, once an hour at most. What it did is in its notes for an hour.
- **Fixed: a ring away during an apply** put a disk that was bound to its rings to "its key only"
  for good, with no restart for updates any more (lime, while lychee was off). The binding now
  stays as it is, and a bind removes that guard again.
- **Fixed: every apply of a Debian or Armbian machine with rings rebuilt its initramfs** (a
  comparison that never matched); now only when something changed.
- **Only the machines a change reaches are rendered** (docs/design/scale.md): a fingerprint per
  machine of its own settings, what every machine shares and what its last render read of the
  others. A part's setting on one machine renders that machine alone, a comment nothing; each
  answer is the same as a full render's (test). Fixed on the way: a resolved setting could be a
  module's default itself, and a render wrote into it (access rules) for every later machine.
- **Only the stack changed: only the stack's steps** (kiwi-stack 0.9.32, `--stack-only`): when a
  machine's role script differs from its last apply's in the stack's files, containers or names
  only, the apply writes those, restarts what changed and checks the stack; the machine's own
  steps are left out. `KIWI_FULL_APPLY=1` runs the whole role.
- **A crash loop is told**: a container that systemd or docker restarted three times or more in ten
  minutes is a warning ("it does not stay up"), with the way to its log.
- **Devices by site**: the Devices page groups devices by the site of the master they connect to,
  with `site:NAME` in its filter.

## 2.294.0 — no part with data moves by itself

The owner, 22 November 2026: fast recovery with a copy kept ready uses older data, and the
machine, back, holds a second version of the same database. The network is for setting up and
running many servers and clients with ease; DNS, the VPN and the gateway can go over, a part with
data is moved by a person.

- **Taken out**: the standby's take with permissions, the control node's switch by itself
  (`recovery.switch`), the holds after a power off or restart (`standby --hold`, `X-Kiwi-Hold`),
  `switch --taken`, `defaults.parts.*.lost` (left in a fleet file it does nothing). An apply takes
  the permission scripts off the machines. The permissions stay in the code, unused, for
  automation that needs one actor at a time.
- **Kept**: a copy kept ready (`keep_ready`), `switch` and `move`, backups, emergencies and messages.
- **A switch needs the machine it leaves** and loses nothing: the part stops there, the standby
  fetches once more; when that last fetch fails, the part starts there again and nothing is
  switched. A machine that does not answer is not switched away from: installed anew under its
  name, it brings its data back from its backups.
- **A backup before an update** (kiwi-stack 0.9.31): `kiwi-stack update` backs the machine up
  first; when that fails, nothing is updated.
- **The diagnosis asks the provider**: switched off there means it is started, running and silent
  means it hangs.
- **The control node's own update** checks its page after the restart and goes back to the image
  before when the page does not answer.
- **The master's door** (kiwi-modules 0.116.2): an address that keeps opening more connections than
  the limit lets through goes into a fail2ban jail.
- notes/TODO.md cut down to the core; new: a runbook in which admins decide beforehand what happens
  in which case, carried out by each node's agent.

## 2.293.0 — the backlog, first part

notes/TODO.md is one list again, merged from every note, the roadmap and every design, each item
checked against the code; this release works its first items.

- **The role script does not stay on a machine** (kiwi-stack 0.9.30): it carries every secret of
  the machine and removes itself after a run without a fault. An apply sends a fresh copy.
- **The control node renews certificates of the network's own CA**: every six hours it applies a
  machine whose certificate has 30 days or fewer left. Before, only a person's apply did.
- **A sudo that wants a password** is said plainly, with the line that fixes it.
- **The app takes and writes network cards** (a network of another operator), as the page does.
- **The Machines table** has a column for the last apply.
- **After removing a computer** the page says what it still knows and where its keys are replaced.
- **`/api/v1/`** answers for every API route; new: `/api/v1/jobs`, `/api/v1/jobs/ID`,
  `/api/v1/machines/NAME`.
- A computer's first sync hands over the machines it switched off and the parts it held back.
- `standby --hold` says its minutes in words; the power-cut drill stops when the hypervisor does not
  answer; the notes, ui.md, the roadmap and five designs say what is built.

## 2.292.0 — an update's restart does not move a part

- When a machine says it restarts for an update (its last report), the control node tells the
  standbys of its parts with a permission to wait 15 minutes, as `kiwi-server power restart` does.
  A slow update no longer moves the part to its standby. After the leash's restart (a machine
  that may have been carried off) they do not wait.
- `kiwi-server standby <fleet> --hold MACHINE [--minutes N]` does the same by hand.

## 2.291.3 — reminders, not every hour

- What the control node did by itself, or leaves to you (a part a person switches, a machine
  restarted three times today), is told at once and, while it lasts, again after 1, 6 and 24
  hours, then once a day. It was repeated every hour.
- `tools/gui-preview.py stops`: the app's "When it stops" and Home's emergencies with made-up data,
  in a private session (looked at on 22 Nov 2026: both show, "I have it" runs `control ack`).

## 2.291.2 — the machine a part left gets its apply when it is back

- Fixed: after a switch, the apply of the machine the part left did not wait for it when it was
  away (the control node's own try counted only for a machine already in its book of waiting
  applies). Once back, it kept its old role until someone applied it. Found by the permissions
  drill of 22 Nov 2026.
- Fixed: the control node's own machine, which applies itself detached, stayed "Changes not applied
  yet" after every apply: what it was sent is noted when it is sent now.

## 2.291.1 — a switch while a ring is away

- Fixed: when the control node applied its own machine and one of its disk's rings was on a machine
  that was away, the whole apply failed. A switch after a power cut then ended as a failed job
  (drill of 22 Nov 2026), although the part had moved. It warns now, as every other machine does.
- A message about a machine that does not answer counts from when it fell silent (its last report),
  not from the control node's first look after: an emergency comes about three minutes sooner.
- What the network remembers: a change sent late (an outbox sent hours after) gives way to a newer
  one of the same line at the control node.
- A short case closes in words ("it was back before anything was to be done").

## 2.291.0 — what the review of the permissions found

An independent review of 2.286–2.290 found these; each is fixed and tested.

- **A standby that took a part fetched over it**: its next fetch (rsync --delete) could write the
  old machine's folders over the live part. Nothing is fetched over a part after its take.
- **Writing a take down could stop the part** on its new machine: the apply found no permission
  there. The switch now gives the new machine a start permission and sets the witness up anew.
  An apply of a standby waits until its take is written down.
- **A take that did not start lost the part**: both voters refused the old machine. Now the
  standby gives it the permission again, tries every minute, and the control node tells you.
- **The control node's own switch ignored the table and the diagnosis**: it moved parts a person
  switches, and parts of a machine that said it restarts. It follows both now.
- **A power off's hold could end at once**, when a permission was given in the seconds before the
  machine went down. It ends only when the machine answers two minutes after it was set.
- **A whole site away kept a master's devices from going to its standby master**; machines that are
  off on purpose no longer count as away; a power off without a reason is no longer "planned".
- The voters' times count from when a permission arrived, each SSH call has a limit, a boot drops
  the permissions from before it, a voter's key votes only as that voter, old voter lines and a
  part's old permission are cleaned up, lists in what the network remembers change item by item,
  and an emergency told before 2.290 is repeated too.

## 2.290.1 — emergencies reach the app

- Fixed: the app (and `status --porcelain` on a computer joined to a control node) did not get
  the control node's emergencies, so it showed no "I have it". Found by the emergency drill
  (tests/drills/emergency.sh).
- kiwi-modules 0.116.1: on Docker, a part that runs by a permission restarts when it fails, but no
  boot starts it before its permission is asked (`restart: on-failure`).

## 2.290.0 — emergencies, and messages by how much a part is needed

- **Emergency messages** (docs/design/authority.md): a machine that runs a part the network
  needs (a gateway, a site's DNS, an unlock ring, the control node) and does not answer is told
  after two minutes on every way that is set, at ntfy's highest priority, and again every 15
  minutes until someone says "I have it": on Home, in the app, by the link in the message, or
  `kiwi-server control ack <fleet> <key>`. Activity says who has it. `notify: team` (mail, ntfy)
  names people beside you who get the emergencies too; the settings page and the app have the
  fields.
- **Messages follow the table per part**: a machine whose parts can all wait is not told about
  at all (its page says it); one the network needs is told after two minutes.
- **The machine's page and the app show each permission live**: the seconds left, and a part
  its standby took over by itself.

## 2.289.0 — what happens to each part

The rest of step 3 of the rebuild in [docs/design/authority.md](docs/design/authority.md).

- **One table per part** (`policy.py`): whether it can move, whether its standby takes it by
  itself, how much the network needs it. The kinds of parts bring their rows; the fleet file
  changes them with `defaults.parts: { vault: { lost: ask, need: must } }`, checked by `validate`.
- **One sentence per machine** on its page (*Services*, *When it stops*), in the app, and from
  `kiwi-server parts <fleet> [machine]`: "When medlar stops: vault goes to quince after about
  four minutes; tang (the network needs it) and 11 more are away until it is back."
- **Permissions follow the table**: only a part whose standby takes it by itself runs by a
  permission; one a person switches, or that waits, keeps running on a machine that is cut off.
- Drill `tests/drills/last-report.sh` (2.288.0's last report, on the test machines): the reason
  of a `power restart` reached the control node in 7 seconds, the standby did not take the part,
  and the machine held its permission again 142 seconds after.

## 2.288.0 — a diagnosis before a decision

Part of step 3 of the rebuild in [docs/design/authority.md](docs/design/authority.md).

- **A machine says when it goes down.** Its agent sends a last report as the machine shuts
  down: a restart or switched off, and why when kiwi-server's own scripts asked for it (an
  update in its window, `kiwi-server power`, the leash). Activity shows it.
- **One look in a fixed order before anything is done** about a machine that does not answer:
  did it say it goes down (a restart is waited for 10 minutes without a message or a restart at
  the provider; switched off is left alone), is its disk waiting, does any other machine of its
  site answer (none: nothing is restarted, the whole site is away), do its voters or its standby
  still reach it (then only the way from the control node is cut: nothing is done). The message
  says what was found, and when the machine is back Activity has one line for the case.
- **`power off` holds the standby's take** of the machine's parts with a permission while it is
  off; `power restart` for 15 minutes.
- Fixed: a part the standby took was written down twice (a second switch job while the first
  ran), and the take's time was said in the control node's UTC.

## 2.287.0 — a part runs only where it may

Step 2 of the rebuild in [docs/design/authority.md](docs/design/authority.md).

- **Permissions that run out.** A part with a standby runs on its machine only while the
  standby or a witness (another machine at the site, or the master) gave it the permission
  within the last three minutes. Neither an apply nor a boot starts it without one. A machine
  that is cut off stops the part by itself; one that comes back after the part moved gets no
  permission, so nothing runs twice and nobody has to tell it (`kiwi-lease`, `kiwi-vote`;
  kiwi-modules 0.116.0, kiwi-stack 0.9.29).
- **The standby takes the part by itself**, without the control node, when its own and the
  witness's permissions have run out, the switch by itself is on and its copy is fresh: 244
  seconds after the power cut in the drill (tests/drills/permissions.sh). The control node writes
  it down as a switch from the standby's next report (`switch --taken`) and leaves such parts to
  their voters. A part without a possible witness is switched by the control node as before.
- **A switch by hand ends the permission** on the machine the part leaves: its voters give it no
  more, and it drops the part from its list.
- **The app follows the control node**: when the control node says something changed (an apply,
  a job), the app fetches what it holds and what it remembers. An idle sync asks for the revision
  only, and a push with nothing new sends nothing.
- Docs: [backups.md](docs/backups.md#permissions-a-part-runs-only-where-it-may),
  [security.md](docs/security.md#the-voters-keys).

## 2.286.0 — one keeper for what the network remembers

The first step of the rebuild in [docs/design/authority.md](docs/design/authority.md).

- **The control node keeps what the network remembers about its machines** (when each was
  applied and with what, what a machine holds back, which is switched off, where copies of the
  network went). Each computer kept its own before: the app showed lime, quince, medlar and
  sorbet as "Changes not applied yet" though the control node had applied them and `plan` found
  nothing to change. A computer now takes the control node's with every sync and sends what it
  did itself with the next one; the first sync hands over what it knew newer.
- **Fixed: "Not in step … that key does not open .pull.age".** Two syncs ran at once (the app's
  timer and its live watch) and shared one temporary file. One sync of a folder runs at a time
  now, each with its own temporary files.
- The design of the rebuild (one truth, permissions that run out, a table per part, a diagnosis
  before a decision, emergency messages, a second control node) is in docs/design/authority.md.

## 2.285.0 — a switch with your OK; the app keeps working while it waits

- **A machine that does not answer offers to switch its parts kept ready** (its problem row, in
  the app and on the page: "Switch vault to medlar"). The control node's own machine is switched
  away from this way only, with a person's OK (the owner, 21 Nov); when it is the one gone, the app
  runs the switch itself instead of through it.
- **Fixed: "Update everything" in the app ran on this computer**, not as the control node's update
  job: it looked for the list of machines in the wrong place.
- **The app no longer freezes** while a sync choice is made (that can take half a minute) or the
  access settings are saved: both run in the background with a word on screen.

## 2.284.0 — a sync that asks less, and four times faster

- **A sync asks only about what really needs a person.** The store's JSON maps (the machines'
  MACs, the pins) are merged key by key, and of a key both sides changed the later `seen`/`at`
  counts: the owner was asked to choose over two copies of macs.json that differed only in when
  each side last saw two machines. "Compare with the other copy" marks what merges by itself,
  shows the MAC file's entries with the newer side, and its buttons keep one side only for the
  files both changed (`control push --keep here|there`); every other change of both sides stays.
  Before, a choice took one whole copy and lost the other's changes.
- **`power off` holds the switch**: a machine switched off on purpose is left alone (no switch
  of its parts, no restart at its provider) until it answers again or is woken.
- **Faster** (kiwi-modules 0.115.0): compiled templates kept, YAML through libyaml, onion keys
  worked out once: `list`, which the app asks on every refresh, 4.0 s → 0.9 to 1.4 s on the test
  network; every render, `plan` and apply gains the same.

## 2.283.0 — the hold, as it was meant

- **Fixed (2.282.0): the machine a part was switched away from ran it again for minutes** when it
  came back, until its apply. The hold read the control node's listing kept for its pages, which
  is made anew only after a job; while the switch job still ran it said the machine still ran the
  part, and nothing was held back. It reads the fleet file itself now.
- The agent reports 45 s after a start too (and 10 s, and then every minute): a stack that starts
  the part a little later is caught then, not a minute later.
- The failover drill measures that time from the units by name: its pattern matched nothing and
  said 0 s.

## 2.282.0 — the switch, reviewed

A review of the switch by itself and the pair found ways to a part running on two machines,
a lost kept copy and a switch for no reason. Fixed:

- **A part on two machines**: the machine a part left kept running it after its apply, now that
  it keeps it ready (kiwi-stack 0.9.28 stops it); a switch whose old machine answers but whose
  containers there cannot be worked out switches nothing; a failing last fetch no longer counts
  as the old machine not answering; the fleet file is written before the part starts on the
  standby; a hold ends where the fleet file gives the part back to the machine.
- **A lost kept copy**: the copy is made once per first fetch by a marker, again after another
  switch, never skipped because of an older one, and a folder that cannot be copied is not
  fetched over.
- **A switch for no reason**: a machine asleep by its window is not gone; a standby at another
  site counts only while the master answers (it reaches the machine over the VPN only); gone not
  before the last look that saw the machine answer; an unknown policy word means by hand.
- A standby without what the part needs keeps nothing ready, with a warning, instead of failing
  its applies. The address in the standby's reach check is quoted as an argument.
- Tried before this release (2.281.0): the copy kept beside the folder (quince, 32 KB), two
  switches and their pair, 0 wrong each.

## 2.281.0 — what the machine a part left had written is kept

- **A standby's first fetch over a folder that holds data keeps that data beside it first**
  (`<folder>.kept-<date>`, hard links, 14 days): the machine a part left may have written after
  the copy it now fetches, and the fetch replaces the folder with the copy. A switch clears the
  taking machine's mark of a whole copy, so the day it keeps the part ready again this applies.
- Tried on 2.280.0: the power-cut drill (quince off with Vaultwarden): on medlar by itself after
  7 min 36 s with a fresh copy, quince's own copy ran 7 s after its start, the pair kept, 0 wrong.

## 2.280.0 — a standby that is behind says so, and is not switched to by itself

- **A copy kept ready that is more than ten minutes old is a warning** on the standby (page,
  `status`, messages), with what its last fetch said.
- **No switch by itself to a copy that was behind already** (more than ten minutes when its
  machine fell silent): that would lose what came since, and with the pair the machine, once
  back, would take the old copy over its own. It is told, and left to a person.
- The control node's own machine: its parts kept ready switch when you say so (the control node
  is the one that switches by itself); the page and the app say it.
- A switch does not wait on the machine that is gone to point the part's name.
- `kiwi-server standby` says whether a part goes over by itself. The roadmap's current picture.
- Tried on 2.279.0: the master-down drill (papaya's Pi-hole answered throughout).

## 2.279.0 — the switch by itself, told and shown

- **Tried with a power cut on 2.278.0** (tests/drills/part-failover.sh, medlar off with
  Vaultwarden on it): on quince 6 min 38 s after the cut by itself (was 10 min 42 s), its name
  answered there after 7 min 8 s with its data, medlar's own copy stopped 12 s after it started
  again, and medlar keeps it ready since: the two stay a pair.
- **A switch done by itself is in the messages** (mail, ntfy, webhook), as a restart is.
- The page and the app say on a machine's Services that a part kept ready goes over by itself,
  and after how long (`list --porcelain`: `switch_after`); so does the recovery report.
- certbot's image is pulled before each run (kiwi-modules 0.114.0): `latest` stayed the copy
  pulled the first time. A certificate renewal was tried on the test network (paste.dlhost.eu).
- Docs: README, examples, the scale design; the drills.

## 2.278.0 — a pair stays a pair; a failover two minutes sooner

- **After a switch the machine the part left keeps it ready** (`keep_ready` turned round by the
  switch): once it is back it fetches the part's data and has its containers made, so the part
  can fail over back to it. Tried with Vaultwarden from quince to medlar (part-standby.sh, 0 wrong:
  quince keeps it ready afterwards; the name answered on medlar after 36 s).
- **A machine counts as gone from its agent's last report**, not from the look that missed it:
  a failover by itself comes about two minutes sooner. Tried before this release: medlar's power
  cut, Vaultwarden on quince after 10 min 42 s, medlar's own copy stopped 13 s after it started
  again (the agent's hold), and medlar gave the part up with the apply that waited for it.

## 2.277.0 — the machine that was gone holds the part back; fetches during jobs

- **Tried live**: quince (a VM) lost its power with Vaultwarden on it; with nobody doing
  anything the control node switched it to medlar after 10 minutes, its name answered there with
  its data, and quince gave the part up when it was back (tests/drills/part-failover.sh).
- **Fixed: the machine that was gone ran the part again for minutes** beside its standby when it
  started (2 min 20 s in that drill, until the apply that waited for it). A switch made while the
  machine did not answer now keeps its containers to hold back; the agent's report gets them in
  its answer (`X-Kiwi-Hold`) and stops them at once. The agent reports 10 s after a start (was
  20 s).
- **Fixed: a computer's fetch of the fleet timed out while the control node ran a job** (a switch,
  an apply of several machines: minutes). It now waits at most 5 seconds and then gets the copy as
  it rests; what the job changes comes with the next fetch.

## 2.276.0 — a part goes to its standby by itself

- **Failover by itself**: when the machine that runs a part kept ready elsewhere has not
  answered for five minutes, and the machine that keeps it ready cannot reach it either (ping or
  its SSH port, at home or by name), the control node switches the part there as a job, as the
  page's Switch does, and Activity says why. If the standby still reaches it, only the way to the
  control node is cut, and nothing is switched. Once in 30 minutes per part.
  `recovery: { switch: { after: 5 } }`; `{ do: tell }` or `false` leaves it to a person; "When a
  machine is gone" on the page and in the app (docs/control.md).
- The control node's restart hold of an hour no longer holds after a restart that worked (the
  machine answered in between): written in docs/control.md now.

## 2.275.0 — a switch in seconds

- **A part switched to its standby answers within a minute** instead of six to eight
  (kiwi-modules 0.113.0, kiwi-stack 0.9.27). The standby's proxy holds the part's site in a
  second config and its certificate carries the part's name; the machines that answer for names
  keep the names of parts kept ready in a hosts file of their own. A switch starts the part's
  containers kept ready, puts that proxy config in place, and rewrites the names file on every
  machine that answers for names; the applies follow. Tried three times with Vaultwarden between
  medlar and quince (tests/drills/part-standby.sh, 0 wrong each): running on the standby 6 s
  after the switch began, lime's Pi-hole pointed its name there after 12–16 s, the name
  answered there after 29–37 s (docs/backups.md, A standby for a part).

## 2.274.0 — pages that follow changes; a standby with its part made; SFTP for the offsite copy

- **The control page follows changes** (`/api/v1/events`, server-sent events): Home, Machines,
  Services, Activity, Backups and a machine's page take the new state when a look, a job or an
  apply changes something, without loading themselves again; a page someone has ticked or typed
  on keeps it and says "Something changed meanwhile". `/api/v1/status`, `machines`, `activity`
  are the API's first version. A joined app follows the same stream (`kiwi-server control
  watch`) and asks again within ten seconds instead of once a minute.
- **A standby has its part made** (kiwi-modules 0.112.0, kiwi-stack 0.9.26): the machine that
  keeps a part ready pulls its images and prepares its containers with the settings and secrets
  of the machine that runs it, without starting them (`kiwi-stack ready list`). A switch starts
  them at once, before the standby's apply. Tried with Vaultwarden from medlar (Debian) to quince
  (uCore): it ran on quince 6 seconds after the switch began, nothing was lost, 0 wrong
  (tests/drills/part-standby.sh). Its name follows with the apply (217 s here): the name on both
  machines before a switch is the next step.
- **The copy at another place over SFTP** (a Hetzner Storage Box, a friend's server), its host
  key kept at the first copy; a Nextcloud's own WebDAV kind. Tried with stand-in servers
  (tests/drills/backup-offsite.sh … sftp: 0 wrong).
- **Fixed: a master that came back after a restart was not restarted again for an hour** when it
  went away a second time (the master-gone drill: 34 minutes). A machine that answered after the
  restart lifts that hold; three restarts a day stay the limit.

## 2.273.0 — a copy of the backups at another place

- **A copy at another place** (kiwi-modules 0.111.0): a backup store keeps an encrypted copy of
  everything it holds in a WebDAV folder (1&1 SmartDrive, a Nextcloud, a storage box), brought
  up to date every night by rclone and encrypted once more before it leaves, names included,
  with a key from the seed. Tried with a stand-in WebDAV server (tests/drills/backup-offsite.sh,
  0 wrong): 1.8 GB in 44 s, nothing readable at the place, a repository back byte for byte, the
  next night's run 12 s (docs/backups.md, A copy at another place).
- **A machine that is gone is noticed sooner**: when a machine's agent stops reporting, the
  control node looks at once instead of at its next ten-minute look, and the fleet's recovery
  policy (restart at the provider after 3 minutes) acts minutes earlier. The master-gone drill
  took 17 minutes to restart the master before.
- **Fixed: a sync stopped at "secrets/netcup.token changed on both sides"** after the control
  node and a computer had both used the netcup login (its refresh token changes when used).
  The newer is kept; the file is written only when the token changed.

## 2.272.0 — the time from the network; a sync that keeps both sides' settings

- **The time from the network** (kiwi-modules 0.110.0, kiwi-stack 0.9.25). Every Pi-hole answers
  time questions (NTP, port 123); the machines at a site ask the one on their LAN first, the
  others the master's, the public pool behind them; devices on the LAN can ask it too (and get
  it with DHCP where Pi-hole hands out addresses). Pi-hole no longer sets the machine's clock
  itself: it did so every hour beside the machine's own time service. `dns.ntp: false` switches
  a Pi-hole's time server off (docs/network.md, The time).
- **A sync keeps both sides' settings** when the control page and a computer changed different
  settings in the fleet file: it is merged key by key. Only the same setting changed on both
  sides, or a file with comments further down, still asks which copy counts.

## 2.271.0 — a home that goes on without its master; netcup's snapshots and rescue system

- **Fixed: while the master was away, a node's Pi-hole gave the names of the Internet no answer**
  (kiwi-modules 0.109.0). It moved on to its fallback only when a client asked a second time,
  so every lookup took five seconds or failed. Now a small resolver in front of a node's Pi-hole
  (CoreDNS) asks the master while it answers and Cloudflare over TLS while it does not: the first
  question takes about two seconds, the ones after it are as fast as before. Tried with the
  master's VPN switched off for three minutes: the home's Pi-hole answered throughout. The
  master-down drill reaches the node by its home address now; by name it had counted its own
  lost way to the node as a silent Pi-hole.
- **netcup snapshots**: `kiwi-server vps snapshot|snapshots|revert FLEET HOST`. One is taken
  while the server runs (13 seconds on sorbet); going back restarts the server with its disk as
  it was (sorbet answered again by itself 4 minutes later).
- **netcup's rescue system**: `kiwi-server vps rescue FLEET HOST --name on|off`, for a server
  that no longer starts. Its root password goes into the fleet's secrets, not onto the screen.
- Every change at netcup refuses a server that `KIWI_NEVER` names, by id or address (the guard
  the drills use next to a live network).
- The VPN client uses gluetun's current name for its resolver setting (`DNS_UPSTREAM_RESOLVERS`).
- **The app reads the control node's look** instead of logging in to every machine from this
  computer: `status --porcelain` on a computer joined to a control node gives the control node's
  word on each machine (a second, not a minute), as long as it saw each one in the last 15
  minutes; otherwise, or with `--direct`, the machines are asked from here as before.
- **Fixed: the control page warned that clocks were half a minute off** that were right. A
  machine's report, up to a minute old, was measured against the time it was read, not the time
  it came.

## 2.270.0 — "No master yet" opens its control page at home again

Found by running the starter stick's drill on the released version (`tests/drills/starter-vm.sh
alone`, its VM on another machine).

- **Fixed (kiwi-modules 0.108.0): a network without a master refused its own home.** Its
  control page let in the VPN the network has in mind for later and answered 403 to the home
  network, since new networks get a mesh of their own (2.2xx). The home network stands in
  for the mesh on a machine off the VPN, whatever mesh is planned.
- **Fixed: a second "Set it up" while the machine applies itself ended as failed** ("Unit
  kiwi-self-apply.service was already loaded"). It now says that the machine is applying
  itself already and starts nothing a second time.
- Docs: what the resolver passes on about who asks (no client subnet with Cloudflare; Google
  passes the exit's; one of your own cannot be sent), docs/network.md, DNS.
- The starter drill makes its Windows disk where it is started and sends it when the VM's
  host cannot make one.

## 2.269.0 — install media left in a machine do not install it again

Tried in VMs whose firmware starts from the media first (`tests/drills/install-guard-vm.sh`:
uCore with UEFI and with BIOS, Debian).

- **The guard.** Install media wipe the disk without asking; left in a machine that starts
  from them first, they wiped it again at every start. Each ISO now has an id of its own, the
  installer leaves it on the installed system (`/boot/kiwi-installed`), and before anything
  is erased it looks for it there. Found: nothing is installed and the screen says so. A
  uCore machine with UEFI puts its disk first and restarts into it; any other switches
  itself off after a minute. An ISO built again has a new id and installs: that is how a
  machine is installed again on purpose (docs/getting-started.md).
  `kiwi-server vps install` does not send the ISO that installed a server a second time (it
  would switch the server off untouched): it says to build it again, and `kiwi-server next`
  builds it again by itself.
- An encrypted board's volume is grown to its disk by the first apply (Armbian's first
  start grows the partition only).
- `kiwi-server recovery` (and the Recovery page) names the parts of a dead machine that are kept
  ready on another one, and the switch that brings them up there.
- `kiwi-server ssh-config FLEET [--write]`: ssh's own configuration for the machines, with the
  fleet's key and host keys: `ssh papaya`, and `papaya-lan`, `papaya-vpn`, `sorbet-public` for
  when names do not resolve (docs/machines.md, A shell on a machine).
- **The resolvers answer every name** (kiwi-modules 0.107.0, kiwi-stack 0.9.24). The default was
  Quad9, which leaves out names it holds to be malicious: a site was blocked that no blocklist
  of the network named. The VPN client's DNS over TLS now goes to Cloudflare, and so do the
  fallbacks reached directly. A fleet that set `dot_providers` or `fallback_dns` keeps its own.
- **Fixed: `kiwi-server control activity` crashed** as soon as the control node had run a
  task. Its log's times are in this computer's time now, as the tasks' are.
- A copy of the network without a signature (made before 2.170.0) can be opened on purpose
  in the app (*Open it anyway*) and on the control node's first page (a tick), as
  `restore --unsigned` does. A copy with a wrong signature is never opened.
- `kiwi-server switch` says how long the part was away as soon as its standby runs it; what
  follows only tells the other machines where it is.
- Tests: a notification's mail goes through a real SMTP conversation (STARTTLS, login); the
  page preview shows the plan of a move.

## 2.268.0 — move and switch on the page and in the app; three things found on real machines

Tried on the test machines before the release: `tests/drills/part-standby.sh` (a named volume, a
public name), `tests/drills/relay-public.py`, a clock set back on a machine.

- **Move, keep ready and switch on a machine's page and in the app.** The page: Services has
  the plan, *Move it*, *Keep it ready* and *Switch*. The app: *Move…* and *Switch* on a
  machine, through the control node when there is one. Both settings forms have *Names of its
  parts* (`names`) and *Parts kept ready on another machine* (`keep_ready`).
- **A standby follows named volumes too**, not only folders (the pastebin's data).
- **Fixed: a part with a public name was dead after a move or a switch.** The part's settings
  moved, `reverse-proxy: public` stayed behind. The new machine's proxy now opens to the
  Internet as the old one's is, the old one's closes when no public name is left there, and
  the new machine asks for its certificate again once the master hands the name on.
- **Fixed (kiwi-modules 0.106.0): the relay refused every note not dated this very second**
  with the default `keep_days: 0`. Found by posting to the public relay from outside.
- **Fixed (kiwi-modules 0.106.0): the control node's own machine could not report** (403), and
  a public name without a certificate is asked for again in ten minutes, not a day later.
- **A machine reports a clock that was set back** (a warning until the time has caught up:
  the VPN's other ends may refuse it that long) **and packets cut into pieces** (a note for
  an hour: a tunnel's MTU is larger than its path carries). The agent sends both each minute.
- The page links a new network by card (*Link a new network*). The app has a machine's
  *History*, its status chips under its name, and *Open the game page*.
- Wake-on-LAN on an ODROID-N2+ with Armbian: the card takes the setting and gets the packet,
  the board does not start from off (docs/machines.md says so).
- Docs: the roadmap, the README and the page review say what is built; `notes/TODO.md` is the
  one list of what is open.

## 2.267.0 — a part moves, and has a standby: tried on real machines

Everything here was run on the test machines before it was released (a uCore and a Debian
machine, both ways): `tests/drills/part-move.sh`, `tests/drills/part-standby.sh`.

- **A standby for a part** (`keep_ready: { vault: medlar }` on the machine that runs it): the
  standby machine fetches the part's folders every minute with a key that can only read
  them. `kiwi-server standby` says how old each copy is; `kiwi-server switch FLEET PART`
  gives the part to its standby, also while the machine it runs on does not answer. That
  machine then gets the change from the control node the moment it answers again
  (docs/backups.md, A standby for a part).
- **Fixed: a part under a name its machine's own name does not cover had no valid
  certificate.** A machine's certificate held its name and `*.<machine>.<domain>` only. A
  part named by service (`vault.home`, 2.263) or one that moved and kept its name
  (`vault.quince.home` on medlar) answered, and every browser refused it. A machine's
  certificate now holds every name its parts answer to.
- **`kiwi-server move` now looks before it starts and puts things back when it fails.** The
  plan renders both machines as they would be after the move and stops on what an apply
  would refuse (a hidden service on the old machine that still names the part). If the new
  machine cannot be applied or the data does not arrive, the fleet file goes back, the part
  leaves the new machine and starts again where it was. A failed restore shows restic's own
  lines.
- kiwi-modules 0.105.0: a restore leaves SELinux labels alone (a part could not move between
  uCore and Debian), and a clearer message when a backup or a restore runs already.

## 2.266.0 — a part moves to another machine

- **`kiwi-server move FLEET PART FROM TO`** moves a part with its data, its secrets and its
  name: it stops where it is and that machine makes one last backup; its generated secrets are
  pinned to the new machine; the fleet file moves the part and its settings and keeps its
  name; the new machine is applied and gets the data from the old machine's backups; the old
  machine and everyone the change reaches are applied; the new machine starts a backup into
  its own store. Without `--yes` it prints the plan and what stands in the way
  (docs/backups.md, Moving a part to another machine).
- `kiwi-server backups FLEET MACHINE PART --restore --from OTHER`: the copies another machine
  made of a part, put here; its way into its backups goes over for the one run.
- kiwi-modules 0.104.0 (`kiwi-stack restore --from`).

## 2.265.0 — the control node can update itself

- **"Update everything" on the control page brings the control page itself to the newest
  release.** An apply sets the control page's image to the release of the kiwi-server that
  applies it; a control node applying its own machine therefore stayed on its own release for
  ever, and only an apply from a computer with the newer kiwi-server moved it. Now, when the
  control node updates its own machine, the image stays on the major tag and the update pulls
  the newest release of it. A plain apply changes nothing about this.

## 2.264.0 — the agent: machines report by themselves

- **Every machine runs a small agent** (`kiwi-agent`, installed by an apply when the network
  has a control node). Once a minute it sends the control node how the machine is, signed
  with a key of its own. The control node looks from these reports instead of logging in to
  every machine: the pages are a minute behind, not ten.
- **A machine that starts is seen at once**, and an apply that waited for it runs at once
  (before: within a minute, by the control node asking).
- A machine whose agent is silent is still asked over SSH, as before. `kiwi-server status …
  --reports DIR` is what the control node runs.
- Design: the agent, and the order to build in (docs/design/scale.md). This is the agent's
  first step; taking orders and the neighbours' vote for a failover come on top of it.

## 2.263.0 — names by service: paste.home

- **`names: service`** (under `defaults:`, or on one machine): a part that runs on one machine
  only is named for itself, `paste.home` instead of `paste.quince.home`. Its own site answers
  to the name, the machines that answer for names learn it, and it stays when the part moves.
  A name set by hand counts; a part on two machines keeps its machines' names; one name for
  two parts is refused; the control page and the backup server keep their machine's name
  (docs/network.md, Names by service).
- kiwi-modules 0.103.0: every module with a name of its own says which setting holds it
  (`named_by`).

## 2.262.0 — "What differs" opens for secret files too

- **In the app's "This copy and the other", a secret file's row opens.** Before, only the
  settings file showed what differs; a secret's row could not be opened at all. Now it shows
  how big the file is on each side and, where the file is a list of names with values, which
  names were added, removed or have another value. No value is shown. Known host keys (they
  are public) show which hosts each side has more. `kiwi-server control diff` prints the same.
- CI runs once per pull request, not twice (a branch's push started it a second time).
- Design: staying up (what operators do, what fits here) and the new order to build in
  (docs/design/scale.md).

## 2.261.0 — the tests run several at once; one try per waiting machine

- **Fixed: two looks at the same moment could each start an apply for one waiting machine**,
  and a late try could put a machine back among the waiting ones after the control node had
  given up on it. A try is now started under a lock, only the try itself ends it, and a
  machine that left the book stays out.
- **The unit tests run several at once** (`tests/run-parallel.py`, one process per core, the
  tests dealt out evenly): 64 seconds instead of six and a half minutes on a 16-core computer,
  and CI uses it (the tests were nine of its ten minutes).

## 2.260.0 — a waiting apply is picked up within a minute; the design for many machines

- **A machine whose apply waits is asked every minute**, alone, instead of at the next look at
  every machine (ten minutes). What is known of the other machines stays as it is.
- Design: [many machines, and services that move](docs/design/scale.md): why not Ansible or
  one cluster over everything, what 2.259 built, and the order for what comes: machines that
  report in, names by service, moving a service, a standby and failover, a control node per
  site, live replication, teams.
- Drill: `tests/drills/apply-waits.sh` restarts a machine, applies it meanwhile and watches
  the control node finish the apply by itself.

## 2.259.0 — many machines: side by side, all at once, an apply that waits, shorter labels

- **Jobs on different machines run side by side on the control node.** Before, one lock held
  every job behind the one that ran. Now two applies, checks, previews or restarts that name
  different machines run at the same time; a job on the same machine waits its turn; a job
  that changes more than its machines (Update everything, a removal, a rotation, a restore)
  and an apply to the control node's own machine still run alone.
- **An apply works on all its machines at once**, not on six. `--at-once N` or `KIWI_AT_ONCE`
  says fewer for a small control node. The look asks all machines at once as well (was 8).
- **An apply that did not reach a machine waits for it.** A machine that was off no longer
  ends as "failed" and stays so: the look that sees it answer again applies it by itself (a
  job by `control`). Machines shows "apply waits"; a machine that answers and still fails is
  tried three times, then left to a person.
- **A role script is rendered once per change, not at every apply.** The check "which other
  machines does this change reach" kept rendering every machine (0.15 to 0.2 s each). The
  fingerprints are now kept while nothing a script is made from has changed, an hour at most.
- What the fleet remembers (`.kiwi-state.json`) is written under a lock across processes, so
  two applies at once do not lose each other's lines.
- **Shorter labels**: Access rules (was "Who may reach what"), Controllers (was "Computers"),
  Take in a machine, Add a machine, Updates, Lost device.

## 2.258.0 — the look at the machines does not wait for a job

- **The control node looks at the machines while a job runs.** Before, the look waited for the
  one job lock: during a long apply the page showed what was known before it, and "Check now"
  did nothing until the job ended. Now the look asks every machine the job leaves alone and
  keeps what it knew of the job's own machines (one in the middle of an apply would look
  broken). Only a job on every machine ("Update everything") still makes it wait.

## 2.257.0 — masters as their own group, the Devices table, a job that outlives a page restart

- **A job no longer ends with "the control node lost job … (502)" when the control page
  restarts under it.** An apply to the control node's own machine restarts the page, and its
  jobs live in memory. `kiwi-server control run` (what the app's buttons use) now waits for
  the page (up to 5 minutes), goes on if the job is still there, and runs an apply once more
  if the job ended with the page: an apply that has nothing left to do ends at once. The
  page's own view of a job says the same instead of standing still.
- **"If something breaks" is called Recovery**: in the menu, on its page, in the app and in
  the hints' buttons. The command was `kiwi-server recovery` already.
- **The masters and their standbys are a group of their own** at the top of the Machines table,
  not machines of the site "home". A master's own site, if the fleet file names one, shows
  beside its name and still filters (`site:`).
- **Devices is a table**, made for hundreds of devices: name, group, address on the VPN, and
  whether everything or only the network goes through the VPN. Counts by group filter on a
  click; the filter is text in the address (`group:staff`, a part of a name, the start of an
  address). A page with 350 devices is a quarter of the size the old list would have been.
- The page preview's made-up network has devices with addresses and groups
  (`KIWI_PREVIEW_MANY=1`: 350 more).

## 2.256.0 — the Machines page is a table, by site

- **Machines on the control page is a table with a row per machine, grouped by site**
  (`network.site`), made for many machines: state, role, parts, three small meters (CPU,
  memory, fullest disk), last backup, last seen. A site's line sums up its machines
  ("11 fine · 1 waits for unlock"). Before, it was a grid of cards.
- **One state per machine**: fine, wants a look, has a problem, not reachable, waits for unlock,
  being installed, not set up yet, asleep, not checked yet. A machine that waits for its
  disk's key or is being installed is no longer counted as "not reachable" there.
- **Counts above the table filter on a click, and the filter is text in the page's address**
  (`/machines?q=site:main state:down part:dns`), so a view can be bookmarked. Filters:
  `state:`, `site:`, `part:`, `role:`, or a part of a name (docs/control.md).
- **Ticks in the table replace "Several at once"**: tick machines, or a whole site, and Check,
  Preview or Apply them. The limit of 50 machines per action is gone.
- The page preview can show a company's size: `KIWI_PREVIEW_MANY=1` adds 72 made-up machines
  at five sites (`tests/drills/page-preview.py`).

## 2.255.0 — a Debian machine on DHCP opens its disk with its rings

- **Fixed: a Debian machine without a fixed address never asked its rings at boot.** Its boot
  system got `IP=dhcp`, and clevis-initramfs (20) takes the sixth field of that value as the
  network device to wait for: with no colons it waited for a device called "dhcp", gave up,
  and the disk waited for its passphrase. It now gets `:::::DEVICE:dhcp`, with the device of
  its default route, as machines with a fixed address already did. Found by the Debian
  desktop drill (`tests/drills/desktop-clevis-vm.sh`), which now installs GNOME after the
  first start and passes `ip=::::::dhcp` itself.

## 2.254.0 — the app shows its jobs in the kit's strip

- **A running job shows as a strip with the filling kiwi** under the app's window, as in
  kiwi-updater: what runs, and for an apply to several machines how many are done ("2 of 3
  done"). Its output opens from the strip. It is the kit of kiwi-template 0.1.3, now vendored
  in `gui/kit/` and pinned in `VENDORED` (`tools/vendor.sh kiwi-template=vX.Y.Z`); the
  installer copies it beside the app.
- `tools/private-session.sh` no longer prints permission errors for processes that are not its own.

## 2.253.0 — faster pages, and a look that shows each machine as it answers

- **The look at the machines writes each machine as it answers** (`status --stream`): one that is
  off costs its own timeout, and the others are on the page meanwhile. Before, nothing was
  written until the slowest had answered or timed out.
- **Pages that started kiwi-server at every view start it once**: Who may reach what, Disk
  unlock, If something breaks and the hidden services keep what was worked out until the fleet's
  files change or a job ends (0.3 to 0.6 s saved per view, each).
- Design: the size to design for (about 70 machines and 350 devices at five sites), desktops
  and laptops as clients of the same control node, modules of one's own on one's own git.
- Third step of docs/design/ui.md, first part.

## 2.252.0 — one name per thing

- **A machine's parts are named by their title first**, the technical name small after it:
  "Ad blocker (Pi-hole) `dns`" under a machine's details on the page.
- **A container that is down or unhealthy is named under its part**: "Files (Nextcloud):
  nextcloud-aio-apache is not running", in `status`, on the page and in the app (kiwi-modules
  0.102.0 says which module a container is of).
- The app says **Linked networks**, as the page does (it said Federation).
- Second step of docs/design/ui.md.

## 2.251.0 — boards: a fixed address, and rings for an encrypted one

- **A board gets its fixed address** (`network.address`, `dhcp: false`): written at an image's
  first start, or by `adopt` for the next restart. Until now nothing wrote it, and a board
  flashed anew came up wherever DHCP put it.
- **An Armbian board whose image was built encrypted** (`armbian.encrypt: true`) binds rings as
  a Debian machine does: `unlock.rings`, the boot system's fixed address, `kiwi-server unlock`,
  and it can be an opener. Proven on an Odroid N2+: it opens by itself 48 seconds after a
  restart, and opened the master with the control node's opener switched off. kiwi-server does
  not build that image yet (docs/boards.md says what is still by hand).
- "Who opens whom" says "start" for several machines.

## 2.250.0 — a machine's story, and what to do as a button

- **A machine that was installed anew no longer just says "unreachable".** When its install
  media are newer than its last apply and it does not answer, `status`, the page and the app
  say so: "Its install media were made 40 minutes ago (it was set up before: this is a
  reinstall) and it has not answered since: it is being installed, or it waits at boot for its
  disk's key." A first start that waits for its one-time key is named with its address.
- **Every hint has its actions**, from one table for the page, the app and the phone: a job for
  the machine as a button (Unlock it, Apply), a page as a link (Disk unlock, If something
  breaks, Backups). "If it stays away: If something breaks." without a link is gone.
- First step of docs/design/ui.md.

## 2.249.0 — switch off, restart

- **Switch a machine off or restart it**: `kiwi-server power <fleet> <machine> off|restart` says
  first what that means for this machine (the master takes the VPN with it, the control node its
  page, a disk without rings waits for its key, who can switch it on again) and does it only with
  `--yes`. On the page: **Restart** and **Switch off** under "What you can do"; in the app: a
  **Power** group on a machine's page. Both ask first, with the same words.
- **Fixed:** an apply did not update who may reach a machine's boot system (its openers' keys)
  while one of its rings did not answer. Found live: the master's opener was missing while a
  ring's machine was being reinstalled.
- Design: the page and the apps as server management (docs/design/ui.md): a machines table by
  site, a machine's story and states, one name per thing, speed, the app on kiwi-template's kit.

## 2.248.0 — openers

- **Openers**: a master at a hoster that waits at boot for a ring it reaches only through a
  tunnel is opened by the ring's own machine as well, not only by the control node. That
  machine looks once a minute whether the master's boot system answers, and offers it its ring
  with a key that allows nothing else there. Only machines with an encrypted disk are openers.
  `unlock.openers` (optional) names them; `kiwi-server unlock <fleet>`, the Disk unlock page and
  the app show them, and the recovery report's power-cut check counts them: with one, the
  master no longer waits for the control node after a power cut.
- Design: desktops and laptops open by a policy of rings: every health ring and its
  auto-unlock ring, or its emergency ring (**Unlock now**). Proven in VMs on Fedora Silverblue
  (`tests/drills/desktop-silverblue-vm.sh`, 0 wrong); the Debian desktop drill follows.

## 2.247.0 — a log a person can read

- **Fixed (kiwi-modules 0.101.1):** the accounts' sign-up page (kn-signup) stopped at every start
  with "argument --id-onion: expected one argument" once the accounts had no hidden service: an
  empty word vanished from its container's command. Empty words stay words now.
- **A service's log says first, in words, why it stops**: "kn-signup keeps stopping right after
  it starts (24 restarts so far)… Its last words: …". Then only the service's own lines with a
  short time; podman's lines about its container are left out (and counted). In the terminal
  `kiwi-server service … logs` (`--raw` for every line, `--save FILE` for the full log); on the
  page the log is open at once, with **Open as text** and **Download**; in the app **Log** opens
  a large window with **Save…** (the full log) and **Copy**.

## 2.246.0 — who opens whom

- **Disk unlock**: one picture of how each machine's disk opens at boot, with which rings (and
  on which machine each ring runs), how it reaches them, and whether it comes back by itself
  after a power cut: `kiwi-server unlock <fleet>` (no machine), the control page's new **Disk
  unlock** page, `GET /api/unlock` for the Android app, and the app's **Disk unlock…** window.
  Read only; step 1 of docs/design/unlock.md.
- **Previews and tests of the app run only in a private session** (`tools/private-session.sh`):
  a throwaway runtime folder and a session bus that starts no services, no portals, no gvfs.
  `tools/gui-preview.py` refuses to start outside one, and the app-preview drill goes through
  it. Afterwards the desktop's document portal mount is checked and the portal restarted if it
  went missing. Why: twice a preview's own bus started a second document portal on the
  desktop's runtime folder, and stopping it took the desktop's `/run/user/<uid>/doc` along.
- A new drill, `tests/drills/desktop-clevis-vm.sh`: a Debian desktop whose encrypted disk opens
  with rings by a policy (all health rings and its auto-unlock ring, or its emergency ring).
- Designs: which identity server the public side would take (compared), and why the owner's
  network needs none now.

## 2.245.0 — 3-2-1

- `kiwi-server recovery` (and the page, the app) has a line for **3-2-1**: the data, two
  copies of it, one of them elsewhere. It names the machines that keep one copy only, or every
  copy in the same place as the machine. A hint, not a gap: a machine without any backup stays
  the gap it was.
- `kiwi-server check` ends with one line: all N checks pass, or which failed.
- Designs: **who opens whom** (docs/design/unlock.md: ways a disk opens, openers, one picture
  for page and apps, desktops, an encrypted Armbian image), and in public-services.md the
  decision of 19 November: public and internal services may be separate instances; Kanidm
  takes one address only, so it gets no hidden service.

## 2.244.0 — 1 day, not 1 days

- Counts say "1 day", "1 minute", "1 snapshot", "1 machine": in status, recovery, the backup
  notes, the watchdog's messages, the control page and two lines of the app. A prune of today
  says "pruned today".
- README: a board (Odroid, Banana Pi) gets its own Armbian image; docs/roles.md: a role or
  setting for debian counts on armbian.
- `./install.sh --help` prints the usage and exits 0.
- A sentence of the API docs reads plainly ("which of its people this network lets in").

## 2.243.0 — a typo gets a guess

- A mistyped command gets one line and a guess (`statsu` → did you mean status?) instead of
  the whole help; a mistyped machine too (`papya` → did you mean papaya?).
- `kiwi-server status` says which kiwi-server each machine was applied with, beside when.
- `kiwi-server plan` counts a new kiwi-stack tool or library as a change (it said "nothing
  changes" when only those were new), and writes "1 file", not "1 files".
- The last hints that printed the full fleet path name it as typed (`~/kiwi/fleet.yaml`): the
  secret store, sshca, unlock, next, sources, restore. A missing fleet file too.

## 2.242.0 — every command in the help and in completion

- **Fixed:** on an Armbian board a bare machine's **Extra packages** were dropped: the setting
  was for Debian only, and Armbian is Debian on a board. What runs on debian runs on armbian
  now, and `kiwi-server roles` lists armbian where it can run.
- `kiwi-server --help` names `next`, `adopt`, `service` and `sources` too. Bash completion
  knows the 14 commands it was missing (access, connect, recovery, rotate, qr, …) and offers
  rotate's kinds. Tests keep both in step with the commands.
- `kiwi-server recovery`: a long label ("Bring something back on …") on a line of its own,
  so it no longer runs into its command.
- `kiwi-server disks`: the columns as wide as the longest name (LVM names ran into the size).
- Docs: `kiwi-server qr` shows a device's code again, or saves it as an image.
- The stand-in drill counts the ring's requests again; leftovers removed.

## 2.241.0 — hints that work from any folder

- Every "next: kiwi-server …" hint (list, the wizard, recovery, apply, build, access, onion and
  the others) names the fleet as you would type it, `~/kiwi/fleet.yaml`, instead of only
  `fleet.yaml`: copied from any folder, it works. A path with spaces is quoted, the `~/` stays
  outside the quotes so the shell still expands it.
- kiwi-stack 0.9.23: `kiwi-server status` shows each host unit's state without its journal
  lines (the ACME timer's last run filled it). A failed unit still shows its last 10 lines.
- `kiwi-server move`: a warning about the new domain (such as `.lan`) says **Take care**, not
  "To do for people".
- `kiwi-server --help`: one column for what each command does; a long command says it on the
  next line. It also lists rotate, wake, move, `federate --invite|--accept` and `--ca`.
- Docs: no placeholder words left.

## 2.240.0 — connect with a linked network's CA

- **Fixed:** `kiwi-server connect` stopped with an error on a network whose linked network's CA
  is offered to its devices (since 2.222.0): the step that puts that CA into the browsers did
  not know the module it uses. Found by a static check of the code; a test runs that step now.
- **Fixed:** a machine removed on the control page could show in the last look for a moment
  after its job said done; now it is out of it before.
- Leftovers the same check found are gone (imports and variables nothing used).
- ROADMAP: where it stands, as of 19 November.

## 2.239.0 — a service at one address only

- kiwi-modules 0.101.0: every module that publishes ports has the setting **`listen`** ("Only at
  this address", Advanced, on the page and in the app): its ports answer at that one address of
  the machine, a VLAN's, the LAN's or 127.0.0.1. A module on the host's own network is refused.
- The control page shows a machine asleep in its window as "Asleep until …", with *Wake it now*
  when it has Wake-on-LAN.
- Over the VPN first (`install.over_vpn`) works on Fedora CoreOS and uCore too: their images
  carry `wireguard-tools` and `wg-quick@` (checked in Fedora CoreOS's image).
- README and the notes on what the page and the app offer list this week's additions.

## 2.238.0 — asleep by day, awake for the backups

- **`asleep: { from: "06:00", until: "02:30" }`** on a machine (settings: *Asleep from*, *…until*):
  in that window it suspends to RAM and its own clock wakes it at `until` (`rtcwake`), from a
  timer that looks every quarter of an hour. Not while it is set up, its own backup runs or a
  backup comes in to its backup server; then a quarter of an hour later. Wake-on-LAN wakes it
  earlier. Taken out of the fleet file, the next apply removes it.
- **`status`** says "asleep until …" for a machine in its window that does not answer (state
  `asleep`, no problem, no message); the control page and the app show it.
- Tried on a VM (`tests/drills/offsite-vm.sh`, `ASLEEP=1`): at the window's start it suspended
  (`rtcwake -m mem`), did not answer, `status` said asleep; at its end its clock woke it. In QEMU
  the firmware starts afresh on that wake instead of resuming; real hardware resumes. The first
  try found that a finished one-shot unit (the first setup) counted as running: "busy" is now
  what systemd says is running.
- Tests that use the control page wait up to a minute for the look a login starts (one failed
  now and then on a slow run). ROADMAP: papaya has three rings.

## 2.237.0 — a plan for moving the network, just in case

- **`kiwi-server move FLEET --mesh 10.X.0.0/16 --domain D`** (either or both): what moving the
  whole network would change, and nothing changed. Per machine its new address and name, how many
  generated passwords and data disk keys would be kept (pinned before anything else), the
  groups' new ranges, the passwords already kept that move to the new names; for people: the
  devices that need a new config (a new QR code), the linked networks that link again, a new CA
  when the old one may sign only the old domain. It refuses a mesh that overlaps a network at
  home or a group of it, and a domain that cannot work (`.local`). `--porcelain` gives it as JSON.
  The move itself comes later, on this plan (docs/design/federation.md).

## 2.236.0 — a ring at home for a machine at another site, relayed by itself

- **A machine at another site** whose ring stands at home no longer needs `unlock.via` and the
  master's `vpn-server.unlock_relay` written by hand: kiwi-server fills both in. The master passes
  the ring's port on over the mesh to the ring's machine and keeps no key; the port is fixed by the
  ring's name (7600 to 7799), as a disk keeps the address it was bound with. Apply the master once
  after such a machine joins. A way written by hand stays as it is.
- The offsite drill's `ENCRYPT=RING` uses that relay to a ring at home (no ring on the master); it
  applies the master before and after. With `ENCRYPT=infra OVER_VPN=1`: 29 of 29, the disk bound to
  `http://<master>:7793` and opened by itself after a restart.
- docs: the decision on joining (no endpoint on the Internet; a machine at another site comes onto
  the VPN first) in design/control-plane.md and the ROADMAP.

## 2.235.0 — a machine at another site sets itself up over the VPN

- **`install.over_vpn`** ("It stands at another site" in a machine's settings, page and app):
  `kiwi-server build` makes a one-time join peer on the master and puts its WireGuard config on
  the machine's install media (Debian, CoreOS, uCore). The installed machine comes onto the VPN
  with it at first boot (`wg-quick@kiwi-join`, the mesh only, a routing table of its own so the
  role's own VPN client does not cut the setup), `kiwi-server next` or the control node sets it up
  over the mesh, and once it answers at its own mesh address the join tunnel goes and the peer is
  removed from the master. No computer at its site and nothing more opened on the master.
- `tests/drills/offsite-vm.sh` has `OVER_VPN=1`: a VM behind QEMU's NAT, set up from home; 21 of 21
  checks. Its first runs found two things, both fixed before release: wg-easy's `/24` on the join
  address put the mesh on the join tunnel ahead of the machine's own VPN client (now `/32`), and
  the join went before the apply's last steps over it (it goes last now).
- `remove` takes a join peer still there off the master too.
- The federation drill names why a master gave no facts (a store that locked itself).

## 2.234.0 — a ring taken out comes off the disk

- **Fixed:** a machine whose rings were taken out of `unlock.rings` kept its binding to them, so
  its disk still opened by a ring the fleet file no longer named (damson and a ring on the
  master, 19 November). The next apply of a machine with no ring now removes its ring bindings,
  on each disk only after its key on record is checked to open it; without a key on record it
  says so and removes nothing.
- docs: for a machine at another site the master relays a ring at home (`unlock_relay`) and keeps
  no key; a ring on the master itself is possible, but its keys then lie on a rented server.

## 2.233.0 — how many rings open the control node

- **`unlock.control_threshold`**: how many of the rings in `unlock.control` must answer together
  before the control node's key store opens after a restart (clevis sss), as `unlock.threshold`
  does for a disk. 1 (the default) is any one of them, as before. A setting on the page and in
  the app (*Disk unlock*, "…how many of them"); `validate` says when it is more than the rings
  named. Logging in to the page always takes the password: this is only about the key store.

## 2.232.0 — a quieter status

- kiwi-stack 0.9.22: `kiwi-server status` no longer shows podman's
  `conmon … <nwarn>: Failed to open cgroups file` lines (one for every health check), which
  buried what the units really said.
- ROADMAP: the master in RAM has about 160 MB free again (crumble, 83 %).

## 2.231.0 — only the container whose image changed

- kiwi-stack 0.9.21 fixes 0.9.20 (in 2.230.0): on a disk 85 % full or more, making room for a
  changed image stopped every container of the stack, not only the one whose image changed
  (podman shows short image IDs in one place, long ones in the other). On crumble, the master in
  RAM, all seven restarted at the apply of 2.230.0. Machines below 85 % (papaya: 12 %) never ran
  it. crumble's /var went from 95 % to 83 % with nginx on Alpine.

## 2.230.0 — nginx on Alpine

- kiwi-modules 0.100.0: the reverse proxy runs `nginx:1-alpine` (64 MB) instead of the Debian
  `nginx:1` (167 MB): the same official nginx, about 100 MB less on every machine. For the master
  in RAM it is room it lacked: crumble's /var (half its memory) was 94 % full. The next apply
  fetches it and restarts the proxy once. `reverse-proxy.image: docker.io/library/nginx:1` keeps
  the Debian one. `tests/drills/nginx-check.py` checks with the machine's own image, as before.
- kiwi-stack 0.9.20: on a disk 85 % full or more, a container whose image the stack no longer
  names goes, with that image, before the new one is pulled (it comes back on the new one at
  once). Without it the switch above could not be pulled on crumble.

## 2.229.0 — apply says how to reach a new machine

- `kiwi-server apply FLEET HOST` on a machine met for the first time (nothing of it on record,
  its name resolves on the VPN only) stopped with an SSH error that said nothing useful. It
  says now that `kiwi-server next FLEET HOST` finds it at its fixed address, or which `--ssh`
  to give. Found in the first-run review (notes/REVIEW-first-run.md, 27).
- `wake`: tried live, crumble-b sent damson the packet (both test VMs on sh3); its hint names
  the fleet file as `~/…`.

## 2.228.0 — Wake-on-LAN

- **`network.wol: true`**: the next apply switches waking on at the machine's card (a drop-in
  for systemd's `99-default.link`, `WakeOnLan=magic`, and `ethtool` at once where it is there).
- **Every apply learns the machine's card, MAC and LAN address** into the store
  (`secrets/macs.json`); `network.mac` for a machine not applied yet.
- **`kiwi-server wake FLEET HOST`** (`--via`, `--mac`, `--address`): another machine of its LAN
  sends the magic packet, to its address through a neighbour entry naming its MAC for that
  moment, so no broadcast is needed. *Wake it* on the control page and in the app for a
  machine with Wake-on-LAN that does not answer; the setting in both (Network).
- `tests/drills/wake-netns.py`: the packet reaches a card that has no address (4 checks).
  Waking real hardware is not tested yet.

## 2.227.0 — a translated partner's names between two operators

- **Cards carry a certificate request per machine** (public). On `federate FLEET --accept CARD`
  of a partner that has this network's domain, this network's CA signs the names its devices
  use for the partner's machines into `<this>.signed-for-<partner>.yaml`; the partner takes it
  with `--accept` that file. It is taken only when it is for that network, signed by the CA on
  the sender's card, for the machine's key and for its names; what is not is said.
- **A machine keeps its key** when its own certificate is issued again (new names, near its end):
  a certificate a partner signed for it still fits. Before, the first render after linking
  issued a new key and the partner's certificate was left out until linking again.
- A card made before the network's first render carries its CA too: the CA is made then.

## 2.226.0 — a translated partner's pages trusted

- **A partner with this network's domain** (translated at the link) is trusted on your devices
  without importing its CA: `kiwi-server federate A B` has A's CA sign the names A's devices
  use for B's machines (`papaya.kiwi2.home`, `*.papaya.kiwi2.home`) for each machine's own key,
  and the other way round. B's machines show that certificate on those names (kiwi-modules
  0.99.0: the alias names in a server of their own). It is used while it fits the machine's key;
  after a new key the render leaves it out and says to link again. With both fleets on one
  computer; between two operators not yet.
- **Fixed:** a node with admin pages (Portainer, Pi-hole, the control page) lost the name a
  partner of the same domain gives it (`federation.alias`) when its admin pages were closed to
  partners, so it did not answer that name at all (since 2.216.0). The rules keep it now.

## 2.225.0 — a tagged interface at boot

- kiwi-stack 0.9.19: `kiwi-vlans.service` brings the card up before its tagged interfaces. It runs
  before the network, and with the card still down the unit failed (the kernel brought the
  interface up a moment later, so it worked, but the machine showed a failed unit). Found on a
  Debian test machine after a restart; `tests/drills/vlan-netns.py` now starts the script with
  the card down.

## 2.224.0 — the disk unlock and VLANs in the settings

- **Settings, *Disk unlock*** on the control page and in the app: the rings that open a machine's
  disk, how many of them, the way to a ring at another site, SSH while it waits (and from where),
  the rings that open the control node, and the leash. Until now the fleet file only.
- **Settings, Network, *Tagged VLANs*** (a machine's `network.vlans`, as YAML lines).
- The notes on what the page and the app offer are brought up to date: the app has had *A new
  recovery key…* and *Connect a service to the accounts* for a while.

## 2.223.0 — a machine on tagged VLANs

- **`network.vlans`** in a machine's block: `[{id: 20, address: 192.168.20.5/24, name: iot}]`.
  The next apply makes the tagged interface (`eth0.20`) with its address and no default route;
  `kiwi-vlans.service` makes it again at boot (kiwi-stack 0.9.18, kiwi-modules 0.98.0). The card:
  the VLAN's `interface:`, else the machine's `network.interface`, else the card of the default
  route. A VLAN taken out loses its interface with the next apply.
- `validate` checks each VLAN: its number, a private address with its network that is not the
  machine's own network, the mesh or another VLAN's; a VLAN named as a group of the home network
  has its address in that group's subnet, whose rules then hold on the VLAN.
- `tests/drills/vlan-netns.py`: a switch with VLAN filtering, rootless; 12 checks.
- `federate` says "what each shares is as it was" when linking two networks again.

## 2.222.0 — a linked network's certificates on your devices

- **A network's card carries its CA's certificate** (public), and `kiwi-server federate` keeps it
  in `federation.yaml` as `ca:`. A card without one keeps the CA that is there.
- **The partner's CA is offered to your devices** when its name constraint permits only the
  partner's own domain and nothing of yours: the control page's *Linked networks* has a download
  with its mark, the app's *Federation…* a *Save…*, and `kiwi-server federate FLEET --ca PARTNER`
  prints it. `kiwi-server connect` puts it into this computer's browsers too. A CA that could
  sign any name, other names or this network's own (a translated partner) is not offered, and
  the page says why. `/api/federation` gives `ca`, `ca_mark` and `ca_why`.
- Networks linked before this release bring their CA when they are linked again
  (`kiwi-server federate`, or the cards once more); what each shares stays as it is.

## 2.221.0 — new disk keys from the page and the app

- **The control page's *If a computer was lost or stolen*** has *3. The keys that open the disks at
  boot*: each unlock ring with when its keys were last replaced, *Replace*, and *Leave … out* for
  a machine that waits. The app's dialog has *Replace the disk keys* (every ring in turn).
- `kiwi-server rotate FLEET ring all`: every ring the machines name, one after the other; with
  `--waive NAME` only the rings still waiting for that machine, and no new keys.

## 2.220.0 — the leash, and new keys for a ring

- **`unlock: { leash: 10 }`** (docs/design/control-plane.md, ROADMAP's unlock list): a machine that
  saw the rings of its own site since it started, and then has not reached them for that many
  minutes, restarts into its locked state, so a box carried off while running locks itself.
  Opened by hand without its rings it never saw them and stays up; a ring on the master far
  away does not count; `true` is ten minutes, five the least. `apply` puts the timer on the
  machine (`kiwi-leash.timer`) and takes it away again when the setting goes. Off by default:
  a house without its network for that long restarts its leashed machines too.
- **`kiwi-server rotate FLEET ring NAME`**: new keys for an unlock ring (`tangd-rotate-keys`, the
  old ones kept hidden), every disk it opens bound again to them, and the old keys removed only
  when the last machine has changed; a machine that is off meanwhile still opens and is taken by
  the same command later (`--waive` for one gone for good). `rotate FLEET` lists each ring and
  when its keys were last replaced (was: "the key that unlocks disks at boot: not built yet").
  Each disk is bound again in place (`clevis luks regen`) and checked to open. Tried live: the
  ring `away` on sorbet, and the ring `attic` on medlar with papaya's and quince's disks bound
  again; the old keys gone, both disks open.
- **A disk whose new binding does not fit beside the old one is bound all the same** (found by
  that rotation: on CoreOS, Ignition's binding fills the LUKS2 header): the old binding goes
  first, while the key on record opens the disk, then the new one. Before, a change of a CoreOS
  machine's rings failed with "Error adding new binding".

## 2.219.0 — the control node opens by any of several rings

- **`unlock.control` takes several rings** (`[house, attic]`): the control node's key is kept
  for all of them (clevis `sss`, any one opens it), so after a restart it no longer hangs on one
  machine (ROADMAP: "the control node's own unlock, which hangs on one ring today"). A ring that
  does not answer when the key is made is left out with a note. Proven with the real clevis and
  two Tang servers: one stopped, the key still opens; both stopped, it stays locked.
- `kiwi-server recovery` counts any of them when it says which machines come back by
  themselves after a power cut (a ring forwarded by the control node needs one of its rings up).
- The app's control node setup offers *any of lychee, medlar opens it* when several machines
  serve a ring (still opt-in: *I log in on its page* stays the first choice).

## 2.218.0 — the gateway keeps the groups of the home network; a removed machine is gone at once

- **A gateway node keeps the groups of the home network too**, for what it routes from the home
  into the mesh (machines at another site, nodes by their mesh address): kiwi-modules 0.97.0's
  chain `KIWI_GW_LAN` lets a group through to what it was given and no further; a client in no
  group reaches the mesh as before. `tests/drills/lan-netns.py` covers it (13 checks).
- **A machine removed on the control page is gone from it at once** (the owner: kumquat was
  "still half there", and its Remove then said "no such machine"): the remove takes it out of the
  last look and of the recovery watch's notes, which kept it until the next look.

## 2.217.0 — groups of the home network

- **A part of the home network can be a group in *who may reach what*** (the owner: VLANs "kinda
  like the subnet-group filter"; docs/design/lans.md): a guest Wi-Fi, a camera network, a VLAN,
  any subnet at home, given things in the same words as a VPN group.
  `kiwi-server access FLEET iot --new --lan 192.168.20.0/24 cloud.papaya`; on the page and in
  the app a new group with a subnet in *At home*. It lives in the fleet file as `lan.groups`. A
  fleet without it changes nothing: the home network reaches everything, as before.
- **Each node keeps it itself**, since the home network reaches a node across the switch and not
  through the master: its web server refuses the names the group was not given (as for a VPN
  group), and its nftables table `kiwi_lan` the ports (kiwi-stack 0.9.17, kiwi-modules 0.96.0:
  `lan_rules`), before a published container port's DNAT. DNS, DHCP and ping stay open.
- `tests/drills/lan-netns.py` proves the node side on this computer's kernel (rootless
  namespaces): a client in a group opens only what it was given, a published port included; one
  in no group everything; 8 checks.

## 2.216.0 — two networks of one mesh and one domain linked

- **`federate` links two networks with the same mesh or the same domain** (the owner:
  "translate is the best idea"). Each side sees the other under an alias it picks and keeps in
  `federation.yaml` (`seen_as`: a free /16 at random, `<its name>.<its domain>`). The master
  maps the alias onto the partner's real addresses at the link, its small DNS (kiwi-modules
  0.95.0, `<prefix>-fed-dns`) gives the partner's names under the alias, and a shared machine
  answers the name the partner gives it and carries it in its certificate
  (`papaya.kiwi.home` beside `papaya.home`). Devices' split configs, `connect`, the nodes'
  Pi-hole, the picture and who may reach what all use the alias. Before, `federate` refused it.
- `tests/drills/translate-netns.py`: two masters of one mesh and one domain in throwaway network
  namespaces of this computer (no root) over real WireGuard, running the link part of the
  start.sh each would get: 10 checks, among them a client that reaches its own 10.9.0.5 and the
  partner's at 10.209.0.5.
- Two partners that have one mesh between them are refused: the link cannot tell them apart.

## 2.215.0 — ready to link: a mesh of its own, a domain of its own

- **`kiwi-server secrets forget FLEET HOST module.key`** takes a password out of the secret store
  (what `secrets keep`, the page or the app put there): the machine gets a generated one with
  its next apply. The app's kept password field has *Forget* for it, as the page has its
  *clear* box.
- **`federate` refuses two networks with one domain** (the owner: "can we federate with the same
  subnet and tld?"). Each side's DNS sends the other's domain to the other: with `home` on both,
  `papaya.home` would be both networks' and the partner's names would not resolve. The same
  mesh was refused already. docs/network.md says to pick a free /16 and domain from the start.
- **A new network takes its VPN's /16 at random** (the owner: "give a random 10.X.0.0 subnet, so
  the chances that X is the same are lower"): `init`, the app's and the page's first run write
  10.X.0.0/16 with X from 10 to 250, not the home's LAN and not a mesh of the fleets in
  `~/kiwi*`, with everything that goes with it (the VPN server and its groups, Tor's allow list,
  every node's mesh and master). Before, every network took 10.8. *The VPN's addresses* is an
  advanced question to change it.
- **A machine at another site is reached at its mesh address before the home's DNS knows its
  name**: `status`, the control node and every other command take the Address of the WireGuard
  config the master gave it (the encrypted offsite drill: "Could not resolve hostname
  nashi.home" right after its first apply). That drill passed otherwise: its disk, bound to the
  ring `away` on the master, opened by itself after a restart.

## 2.214.1 — secrets keep with a standby

- `secrets keep` stopped at a master's standby ("no such machine: crumble-b"): a standby is not
  written in the fleet file of its own, it renders with its master's settings under the same
  host name. It is left out now; its master's passwords in the store are its own as well.

## 2.214.0 — no password in the fleet file

- **`kiwi-server secrets keep FLEET`**: every password written in the fleet file for a machine's
  module (Pi-hole's, Portainer's, Nextcloud's, the VPN server's, a VPN provider's key, a
  router's password) moves into the secret store (`secrets/pins.json`, `hostname/module/key`)
  and out of the file. The machines keep the same passwords: an apply afterwards changes
  nothing. Before, taking one out of the file would have changed it, so they stayed there in
  the clear on the disk of every computer that holds the fleet.
- **A password typed on the control page or in the app goes into the secret store by itself**
  when the settings are saved; the page counts it as set (and its *clear* box takes it out of the
  store), the app's field says it is kept there.
- kiwi-modules 0.94.0: a password nothing can generate (a provider's key, a router's
  password) comes from the secret store when the fleet file leaves it out.
- `validate` names every module password still written in the file, generated or not, and
  points to `secrets keep`.
- The messages' mail password and ntfy token (`notify.mail.password`, `notify.ntfy.token`) go
  the same way: `secrets keep` moves them, the messages still go out with them.
- ROADMAP: restore on first boot (2.43.0) and port ranges were done; the RAM master's
  one-image-at-a-time update (2.209.0) noted.

## 2.213.0 — the control node's buttons for the apps

- **What changes something, as JSON for a computer or phone that manages the network** (its key's
  token; ROADMAP: the control node as the one admin, the Android app as its controller). Each route
  runs the same function as the control page's button, so the page and the apps cannot drift apart:
  - `GET/POST /api/devices`, `DELETE /api/devices/{name}`: list, add (its config, QR code and, for
    a split config, the NetworkManager line's domains), remove. The phone can put itself on the VPN.
  - `GET/POST /api/accounts`: the people, invite codes and requests; every button of the Accounts
    page (invite, accept, deny, create, link, delete, admins …).
  - `GET/POST /api/settings`: the settings form of a machine or the defaults, with the page's checks;
    secrets say only whether they are set. Save, or Save & apply as a job.
  - `GET/POST /api/access`, `GET/POST /api/federation`: who may reach what, and what a linked
    network may reach here.
  - `GET/POST /api/modules`: the module sources, their newest tags; add, update, remove.
- The Accounts page, the settings form and the module sources were split into one part that reads or does and one
  that shows it; nothing changes on the page.
- **The app shows a person's key for a hidden service** (*Show key* under Who may reach what), as the
  control page does; before, it sent you to `onion … --show NAME` in a terminal.
- Docs: the split choice for devices and its DNS line (network, control page, app).
- The offsite drill takes `ENCRYPT=RING`: an encrypted machine at another site, its first boot opened
  through the initramfs's SSH, every later one by a ring on the master.

## 2.212.0 — a laptop that keeps its own Internet and names

- **Only the network through the VPN, from the app and the control page** (the owner: "does the
  GUI show the same?"): *Add a phone or laptop* has the choice, as `enroll --split` has; the
  linked networks' meshes go through it too. Such a config imported as it is would send every name
  of the computer to the network's DNS (the owner: "I can't use my local DNS stuff anymore"):
  the app, the page and `enroll --split` say the one NetworkManager line that keeps the
  computer's own names (`ipv4.dns-search ~home,~internal`).
- **`kiwi-server connect` asks the master for the linked networks' names too** (`~internal`).
- **`www.` of the website leads to its bare name** (one address for the site).
- The offsite drill leaves `run.sh` beside its VM: after this computer restarts, it starts the
  machine at the other site again.

## 2.211.0 — the public pages apart from the network

- **The website, the status page for the Internet and the public registry run in a container of
  their own** (kiwi-modules 0.93.0; the owner: "this whole thing is about security"). They ran in the
  control part, which holds the fleet, the secret store and the keys to every machine; one fault in
  a page strangers reach would have opened all of it. `kiwi-server serve-public` has no fleet and
  no key, its root is read-only, and what it shows comes from a folder the control part writes
  after each look (`health.for_strangers`: the services open to the Internet, their days and
  incidents, the domain, the CA's certificate), mounted read-only. Every other route answers 404
  there.

## 2.210.0 — the public names in the check

- **`kiwi-server check` asks every public name too**, from this computer as a stranger reaches it,
  its certificate checked as a browser does: a public name was left out since 2.202.0 (it is not
  in the network's own DNS). `--no-public` leaves them out. On the test network: 8 public names, all
  answering with valid certificates.
- The page-parity notes say what the app has had since 2.92.0 (Preview, Update everything, the
  devices' codes and removal).

## 2.209.0 — an update with little room

- **An image update on a nearly full disk takes one image at a time** (kiwi-stack 0.9.16): it pulls
  one, restarts what runs it and drops the old copy before the next. A master in RAM has its
  images in half its memory, and `podman auto-update` pulled all new images first (crumble had an
  nginx update waiting with 51 MB free).
- **A device's config downloads on the control page** (the owner: "Download lime-pc.conf doesn't
  work"): the button asks the control node for the file. It was made in the page by a script that
  some browsers ignore, and the private key stood hidden in the page.
- The access drill finds the linked network by its mesh, not by its folder's name.
- The roadmap's top says where things stand at 2.208.0.

## 2.208.0 — the console password out of the fleet file

- **The machines' console password is no longer kept in the clear** (the owner's rule: no secret
  unencrypted on a disk). `kiwi-server secrets admin-password FLEET` moves a `password:` of the
  fleet file into the secret store and leaves its hash (`password_hash`); a password typed on the
  control page or in the app is kept as a hash from the start. `validate` points to the command.
- **`kiwi-server logins` lists every machine's screen login**: the admin user and its password,
  from the secret store (or the fleet file while it is still written there). A bare machine has it
  too.

## 2.207.0 — the website's images, through a CDN if wanted

- **Images in the website's pages**: `![Our logo](assets/logo.png)`, the site's own files only;
  an image from elsewhere stays a link that loads nothing by itself.
- **The website's files through a content delivery network** (the owner: "use cdn.dlhost.eu
  properly"): the control module's `website_cdn_hostname` (kiwi-modules 0.92.0). The pages load
  their images from that name, which answers `/assets/` and nothing else; each address carries the
  pinned commit, so the CDN keeps a file for good. The site says that the CDN sees the address of
  whoever loads those files.

## 2.206.0 — a group and a linked network, on the page and in the app

- *Who may reach what* on the control page and in the app says that a group can be given a
  linked network by its name (`kiwi2`) next to single ports, as `kiwi-server access` can since
  2.205.0; the network docs list it.
- The federation drill runs both ways: B's DNS is found from B's mesh, and it says which group
  its client stands in. Run from kiwi's side (a client of kiwi opening kiwi2's damson), a group
  without `kiwi2` was refused and one with it got through.

## 2.205.0 — the website, and what federation is for

- **Every page the network shows wears the control page's frame** (the owner: "why don't you use
  the control node's design for every web UI"): the website, both status pages and the game page
  have its sidebar, its top bar and its bottom bar on a phone, with their own menu and the light
  or dark switch, no machine counts and no logout. The website's pages are its cards and buttons;
  its *Status* is the status page for the Internet (status.dlhost.eu), and `/status` leads there.
- **The public services are listed again** on the status page for the Internet and the website:
  since 2.202.0 a machine's sites were read from the network's own DNS, which no longer has the
  public names.
- **A device on a split tunnel routes the linked networks' meshes too** (the owner: "that's the
  sense of federation"): `enroll --split` writes them into the config next to the own mesh. A
  device made before gets them with `kiwi-server enroll FLEET NAME --existing --split`.
- **Measure the MTU on a machine's page**, in the app (beside *VPN client*) and on the control
  page (the owner: "is the MTU measuring in the GUI?"). `kiwi-server mtu` now measures the path
  outside the tunnel too and says how large the tunnel could be: at home today 1376 fits, the path
  to the master takes 1452 bytes, so 1392 would (1.2 % more a packet).
- **Who may reach what in a linked network** (kiwi-modules 0.91.0): a group that reaches
  everything reaches what the linked networks open; a narrower one only when it names the network,
  `kiwi-server access FLEET guests kiwi2`. Before, guests and pentest reached what a partner
  opened.

## 2.204.0 — the control part of this release, and the picture at its smallest

- **An apply brings the control part of the kiwi-server that applies it**: the control module's
  image is pinned to this release (`kiwi-server-control:2.204.0`) instead of `:2`. Since 2.198.0 an
  apply pulls only images a machine does not have, and `:2` was always there: papaya still ran
  2.200.0's page after 2.203.0 was applied, and dlhost.eu answered with the control page. An
  image set by hand in the fleet file stays as it is.
- **The narrow picture** (a phone, the app at its smallest) puts what a linked network opens right
  under it, with its label beside its line, not after the last site.

## 2.203.0 — a linked network's names at home

- **A node's Pi-hole knows the linked networks' domains** (kiwi-modules 0.90.1): it asks the
  master for them, and the master asks the partner. `dig damson.internal @papaya` said NXDOMAIN
  while the master's Pi-hole answered: a computer at home could not reach a partner's machine by
  its name.
- dlhost.eu's website is on, from the template [dlhost-eu](https://github.com/derlocke-ng/dlhost-eu).

## 2.202.0 — a public name is public everywhere

- **A public name resolves to the master's public address at home and on the VPN too** (the
  owner: "for dlhost.eu, an only external domain, we want no internal one"): the network's
  Pi-holes and hosts files keep only its own names. `status.dlhost.eu` shows the status page for
  the Internet from everywhere; what is public is reached the way strangers reach it, through
  the master. A service wanted both ways is better two: a public one and an internal one.

## 2.201.0 — a website for strangers, and a partner's names under .internal

- **The network's website** (docs/design/website.md): the control node serves it at its name and
  `www.` (kiwi-modules 0.90.0: the control module's `website_hostname`, `website_repo`,
  `website_commit`). The pages come from a repository pinned to a commit, in a small, safe part
  of Markdown; the services open to the Internet, whether they work, the sign-up and the status
  come from the network itself. Nothing else answers at those names. The template is
  [dlhost-eu](https://github.com/derlocke-ng/dlhost-eu); `KIWI_SITE_DIR` shows a folder while
  writing it.
- **A partner's names under `.internal` resolve** (kiwi-modules 0.89.2): Pi-hole 6 kept
  `.internal` to itself, so kiwi did not reach kiwi2's names, nor learn what kiwi2 opens to it.
  The federation drill now asks that way too.

## 2.200.0 — one admin: the control node applies

- **A computer that joined lets the control node apply the machines** (the owner: "two apps
  working against each other"): the app's Apply buttons push this copy, start the job on the
  control node and show its log as it comes; what the job changed comes back. In a terminal:
  `kiwi-server control run FLEET apply MACHINE…`. Without a control node, for a first apply
  over SSH, or with *Preferences*, *Applying* off, the computer applies itself as before.
- **`POST /api/jobs`** for a computer's token: the page's actions as jobs; `/api/jobs/{job}/log`
  takes the token too. kiwi-app can start applies the same way.

## 2.199.0 — the network as a family tree, with what the linked networks open

- **How they are linked is a family tree** on the control page and in the app (the owner: "masters
  on top, show proper federation"): the master on top with its standby and the linked networks
  beside it, the machines under it in a zone per site, one line down from the master to each
  site, a bar and a drop for each column. Many machines make more rows instead of a list; only a
  phone gets the list. Dashed: another site, over the Internet.
- **A linked network's line goes the way its traffic does**: over the link into the master, then
  beside the master's own line down to each machine it may reach here, in violet, with its name
  on the machine.
- **What a linked network opens to this one stands under it**, in a violet zone: its machines and
  their services. Its master's DNS says so over the link (kiwi-modules 0.89.0, 0.89.1: a TXT
  record per partner, and the master's name), and the master's status asks it. The linked
  network's box names its master.
- Pointing at a machine or a linked network shows its lines and dims the rest; on the page too.

## 2.198.0 — quicker applies, the kiwi on every page

- **An apply pulls only the images a machine does not have yet** (kiwi-stack 0.9.15; the owner:
  "why do reapply/download everything?"): newer ones come with the update (the weekly timer,
  `apply --update`). papaya asked 31 registries at every apply, medlar tried codeberg.org three
  times. Packages already installed are not looked up again either. With `auto_update: off` the
  apply still brings every image, as there it is the only way they change.
- **A new release alone is no change of a machine**: `apply --changed` and the app's "changes
  not applied" compared the whole role script, kiwi-server's version in it, so every release
  named every machine. Now only what a machine gets counts.
- **Every page kiwi-server serves has the kiwi as its icon**: the control page, the status page
  and each machine's page, the game page, the starter's page. It is inside the page, so it shows
  under every name a page answers at.
- **A machine's logins list its accounts page** (kiwi-modules 0.88.2), and say why Kanidm's admin
  has no password there: kiwi-server takes it over for each change and keeps none. Accounts and
  admins are made under Accounts.
- **Images nothing uses go when the disk runs full** (kiwi-stack 0.9.14): after an apply, at 75%
  or more, every image that no container and no module of the stack uses. crumble, a master in
  RAM, had its 913 MB /var 95% full.

## 2.197.0 — a module ticked shows its settings at once

- **The control page shows a module's settings as soon as it is ticked**, as the app does (the
  owner: "need to save first it seems and refresh"). Every module the machine may run has its
  settings on the page, hidden until it is ticked; tick it, fill them in, save once. The settings
  of a module that is not ticked are not written.

## 2.196.0 — the app asks one kiwi-server that stays

- **`kiwi-server agent`**: a kiwi-server that the app starts and that ends with it, on a socket
  only its user opens. It answers what only reads (`list`, `logins`, `secrets status`,
  `sources list`, `names`, `validate`) without a new process each time, and keeps `list`'s
  answer until the fleet's folder changes: four seconds became none after the first time, a
  machine's logins half of what they took. Everything that changes something still runs as a
  command of its own.
- **The registry** names the network's mark (`ca_mark`: the CA's first eight SHA-256 digits, as
  an invite ends with) and each service's Android app where there is one (`android`); the status
  page on the VPN shows the mark, to compare with what kiwi-app shows for the network.

## 2.195.0 — several machines at once

- **`apply` of several machines runs them together** (the owner: "the last apply took server
  after server"): the masters first, then the machines that answer for names or open disks,
  then all the others at once, up to six; the control node last when it applies itself. Every
  role script is made first, the fleet's own files are written one machine at a time, and each
  line of a machine's output starts with its name.
- **A machine with no site of its own answers at the mesh** (kiwi-modules 0.88.1): its own page
  and its registry address open 80 and 443 there too. The offsite drill's minimal node answered
  SSH over the mesh but not its page.
- **The offsite drill** (tests/drills/offsite-vm.sh) gives the new machine its first apply the
  way a computer at its site would: home cannot reach a machine behind another router before it
  is on the VPN, and the install media bring a bare system. It asks SSH over the mesh, not ping,
  which nodes do not answer.

## 2.194.0 — a machine's logins on the phone

- **`GET /api/hosts/{name}/logins`** answers a controller's token too (kiwi-app shows a machine's
  logins and passwords): the same body, never cached, and the activity log names the computer
  that was shown them.
- **"Changes not applied yet"** names a new kiwi-server release as a cause too: after an update
  every machine whose files it changes is listed until it is applied.

## 2.193.0 — the network's registry, for the apps

- **`/api/registry`**: the status page as data, without a login: every service with what it
  is for, where it is and whether it works, the game servers, the sign-up and game pages, the
  network's CA. `?machine=NAME` for one machine; the public name gives the strangers' part.
- **`/.well-known/kiwi`** at every machine's own name and at its address on the LAN leads
  there: kiwi-app's user side finds the network from a name typed in or by asking the LAN
  (kiwi-modules 0.88.0). [control.md](docs/control.md#more-controllers) has the fields.
- `tests/drills/offsite-vm.sh` waits longer, keeps a machine that failed a check, and reads
  what the machine itself says when it does not join; `status` that cannot reach it is a fail.

## 2.192.0 — every machine's own name has a page, and the roadmap is current

- **`https://papaya.home`**, a machine's own name, leads to its part of the status page: its
  services, whether they work, whether it answers, and a link to the whole network. It
  answered nothing before. `status.<host>` stays the network's page, and the page for the
  Internet stays at its public name (kiwi-modules 0.87.0).
- **The roadmap** ([docs/ROADMAP.md](docs/ROADMAP.md)) opens with where kiwi-server stands and
  what is open, in order; the history stays below. Five design pages are listed for the site.
- `tests/drills/offsite-vm.sh` is in the repository now (2.191.0 named it without it).

## 2.191.0 — Preferences and a short menu, sites, and the whole network in the picture

- **Preferences** in the app (the gear, Ctrl+,): its icon from kiwi-icons in any colourway and
  style, as in Kiwi Apps; light or dark; the kept messages; sharing; locking; the tools. The menu
  is short now: *This network* and *Manage* open further, the app's own things are in Preferences.
- **The picture of the network** (app and control page, one layout for both): the master's
  standby beside it, dashed; every linked network, dotted; and the machines in a zone per site.
- **A machine at another site** (`network.site`, "Site" in its settings): machines of one site
  with fixed addresses reach each other on their LAN, one at another site over the VPN, also
  when that LAN has the same numbers as home's; its unlock ring is not looked for on this LAN.
  `list` names each machine's site and the linked networks.
- `tests/drills/offsite-vm.sh`: a node in a local VM behind QEMU's NAT joins the network as a
  machine elsewhere.

## 2.190.0 — in step without a riddle, the differences, the network's admins, the API for the phone

- **"Not in step: this copy changed since the last sync … push first"** came again and again
  in the app (kiwi-2, 18 Nov 2026): a sync fetched first, the fetch refused because only this
  computer had changed something, and the push that would have sent it never ran. Now the fetch
  says there is nothing new there and the push follows; the CLI says so too.
- **What differs** between this copy and the control node's or the synced folder's:
  `kiwi-server control diff FLEET`, and in the app *Compare with the other copy…* in the menu
  and *Show the differences* when both sides changed the same thing. Per file who changed it
  since the last sync; of the settings the lines, every secret value shown as •••; of the
  secrets only their names. Then *This computer's* or *The other one's*.
- **Leave it out** takes the warning away at once, in the app and on the page, instead of
  after the next look at every machine.
- **The Android app reads the network** (kiwi-app): `GET /api/status` answers a controller's token
  too, and the new `GET /api/machines` gives what `list --porcelain` says of the machines, without
  the control node's own paths. Both only read and leave no line in the activity log.
- **The network's admins** (kiwi-modules 0.86.1): *Make admin* at an account on the control
  page, the *Admin* switch in the app's Accounts: an admin of Forgejo, Nextcloud and Immich
  from the next sign-in there. Tried in a real browser on 18 Nov 2026: a test account in
  `admins` became an admin of Forgejo (medlar), Nextcloud and Immich (papaya) at its first
  sign-in; one outside it stayed a user.

## 2.189.0 — what to do, warnings on purpose, the app's messages, module sources on the page

- **What to do**, with every problem a machine reports: on Home and a machine's page, in the
  app's *Needs attention*, and in the messages that are sent ("What to do: …").
- **Leave it out**: a warning that is so on purpose (papaya's unencrypted data disk) becomes a
  note with one click, on the page and in the app: the machine's setting `quiet` (*Warnings
  left out*). Something broken never goes quiet.
- **The app's messages**: a bell at the top right keeps everything the app said, with its time,
  after its short messages vanish; new and gone warnings of the machines too, and a count of
  what is new.
- **Kanidm's pages kept "Kanidm id.quince.home"** after 2.188.0: their name and logo are Kanidm's
  `admin`'s to set, not `idm_admin`'s (kiwi-modules 0.85.1).
- **A look at the machines said it was done** a moment before what it found was written: the
  page could show the look before as the new one.
- **The status page linked the game page wrong** (`play.<host>/play/`, which does not answer):
  it is `play.<host>/` now.
- **Module sources** without a terminal: *Module sources* on the control page (More) and
  *Module sources…* in the app's menu: each source with its version and modules, add one by its
  link, look for new versions, update, remove. The same checks as `kiwi-server sources`, which
  runs underneath; the control node saves its copy and the app sends it to the other computers.
- `sources FLEET list --check` asks each repository for its newest version; `--porcelain` names
  each source's modules. An `update` that finds the pinned commit is a version tag records it.
- **The docs** for a first network: the logins are on the *Services* page and a machine's
  *Services* tab, the app's entry is *Role script*, the disk's key is among a machine's logins,
  and the example of a control node is under `hosts:` (a check of the getting-started path
  against the code, 18 Nov 2026).

## 2.188.0 — one status page, the game servers on it, one look for the account pages

- **status.<host> is one page**: the status page (its look stays), with what each service is
  for, "Get an account" and the hidden services. There was a start page at `/` and the status
  at `/status`, which looked like two halves of one thing (18 Nov 2026). `/status` and `/start`
  still answer, with the same page; so does the page for strangers.
- **Game servers on it**: up, asleep (wakes when you join) or stopped, where to connect, and a
  button to the game page, which nothing linked to before.
- **The page on the VPN says Kiwi**: papaya's status page said dlhost, the name of the page for
  the Internet. `brand_name` names only that one now.
- **The account pages** (kiwi-modules 0.85.0): Kanidm's own pages say the network's name (the
  accounts `brand`, else Kiwi) and show the kiwi, not "Kanidm id.quince.home"; the sign-up
  page says Kiwi, not "home".

## 2.187.0 — a hub on a node calls through the master's turn

- A hub on a node with no `ice` of its own is told the master's `turn` server and its login,
  as a hub on the master always was: calls between two strict networks get through without
  copying the address and password by hand ([roles.md](docs/roles.md)). kiwi-modules 0.84.1.

## 2.186.0 — the network's public names on the VPN; versioned module sources

- **This computer on the VPN asks the network's DNS for its public names too**
  (`kiwi-server connect`, the app's Connect this computer…): `hub.kiwi-network.eu` was answered
  by the home router with the master's public address, so the relay took this computer for the
  Internet and refused the hub's posts (18 Nov 2026). Run Connect again once to get it.
- **Module sources by version**: `sources add` and `update` pin a repository's newest version tag
  (`v0.2.0`), `--ref` follows a branch. A source from `sources new` has a `VERSION`, tags it when
  merged, and checks that a changed module bumps its version (kiwi-modules-community and
  -personal have it, both at v0.1.0).
- **`control push --ssh` refused** whenever the control node had changed anything since the
  last sync ("the control node's copy changed"), even only a host key it learned; after every
  release here (17-18 Nov 2026). Over SSH push and pull now make one copy of the two like the
  control node's API always did; only a file both sides changed stops them.
- **`turn`** (kiwi-modules 0.84.0, from the pull request of 10 November): coturn on a master for
  the calls in a hub's chat when two networks allow no direct path; it relays and keeps nothing.
  A hub on the same master finds it by itself, a hub on a node names it in `ice`.

## 2.185.0 — save & apply, and every machine a change reaches

- **Changes not applied yet**: kiwi-server remembers a fingerprint of what each apply sent and
  names every machine whose role script is another now, also where the change came from
  elsewhere (a new site on medlar is a new name the master's and the home gateway's DNS must
  learn: `grow.medlar.home` did not open from a phone, 18 Nov 2026).
- `kiwi-server apply FLEET --changed` applies them; an apply says which other machines it left
  changed; `next` offers them once every machine is set up.
- **The page**: **Save** and **Save & apply** (this machine and every other one the change
  reaches) in the settings; on Home "Changes not applied yet" with **Apply all**.
- **The app**: Apply offers the other changed machines along ("Apply all 3" or "Only medlar");
  the overview has "Changes not applied yet" with **Apply all**.
- A machine this computer never applied with this release is not judged yet.

## 2.184.1 — a sleeping game server is not a failed one

- Zandronum ends with an error code when it is stopped, so a sleeping Doom server left a failed
  unit and medlar showed a failed service (18 Nov 2026). The sleeper clears it now
  (kiwi-modules 0.83.1), and a failed unit of a server that is asleep is not counted.

## 2.184.0 — open to: the VPN, Tor, the Internet, per site

- **Open to**, at each module of a node in the app and on the page: per web site a switch for
  Tor (a hidden service; the machine's onion part comes along) and a public name (the module's
  own name setting; the node's proxy opens through the master). On the VPN always; admin pages
  are offered neither. [roles.md](docs/roles.md#a-nodes-service-open-to-the-internet).
- kiwi-modules 0.83.0: each module says its sites, the setting for a public name, and whether
  they work over Tor.

## 2.183.0 — modules from a source, first-class; the app keeps hidden services

- **The app dropped a machine's hidden services** when any of its settings was saved (the page's
  bug of 2.179.1, in the app's own copy): saving smartfritz's settings on medlar took
  `onion: services` away again. Now only what a change itself empties goes.
- **A game server asleep failed the apply** although every container ran (kiwi-stack 0.9.13).
- **Its parts in the app** are switches with what each one is for, what it needs and the module
  source it comes from, as on the page; no more text box.
- **A module names its own pages** (`pages:` in its module.yaml, kiwi-modules 0.82.0): the start
  and status pages, the app and `list` show that name and what it is for.
- **A module that says how it signs in** (`accounts:` in its module.yaml) is connected to the
  network's accounts like Forgejo or Nextcloud: `kiwi-server accounts FLEET connect HOST MODULE`.

## 2.182.0 — the master routes, your data lives on the nodes

- Said where people read first (the README, [roles.md](docs/roles.md)): the master is a server you
  need not trust; by default it only moves traffic, and every service that keeps data runs on a
  node, reached over the VPN or through the master without it reading along.
- A master that runs a service with data of its own gets a warning naming it, and the way to run
  it on a node (allowed, not refused).
- A hub and its nostr relay run on a node now (kiwi-modules 0.81.0); roles.md shows a public hub
  on a node. The kiwi-modules table no longer lists Jabber, tang, the relay and the hub as master
  only, and its links lead to pages that exist.

## 2.181.0 — modules from elsewhere

- **Module sources**: modules beyond the built-in ones, from a git repository or a folder,
  listed by hand in the fleet file (`module_sources:`) and pinned to a commit.
  `kiwi-server sources FLEET [list|add LINK|update NAME|remove NAME]`; `sources new FOLDER`
  starts a source of your own with an example module and its render check.
  [modules.md](docs/modules.md#modules-from-elsewhere).
- Two to start from: [kiwi-modules-community](https://github.com/derlocke-ng/kiwi-modules-community)
  (pull requests, each module rendered by its CI) and
  [kiwi-modules-personal](https://github.com/derlocke-ng/kiwi-modules-personal) (smartfritz).
- Their modules are in the settings of the app and the page, and `list --porcelain` names the
  sources and their modules. The control image has git for them.
- kiwi-modules 0.80.0: `--source NAME=FOLDER`; a source never takes a built-in module's name.

## 2.180.0 — the first steps, tried as a newcomer

A dry run of `init` and `next` from nothing, as the getting-started guide says, found:

- A yes-or-no question took anything that was not a yes for a no (an address typed one line too
  early declined the sign-in at netcup). It now asks again: "y or n, please".
- A connection netcup dropped ended `next` in a Python traceback; netcup's login being down
  said "answered 503 with something that is not JSON". Both are a sentence now, and when the
  sign-in fails `next` says the way on: try again later, or upload the install media at the
  hoster yourself.
- `next` for a machine at home before the master was set up ended in an SSH error about the
  master's name. It now says that the place on the VPN comes from the master, and to set that
  up first.
- The app shows at each hidden service of a machine whether it answered through Tor when last
  asked (the status page has had it since 2.179.0).

## 2.179.2 — the hidden services' self-check keeps going

- kiwi-modules 0.79.1: the onion part's self-check ended quietly at the first address that did
  not answer through Tor (since 0.76.0, the case it is for): it neither started Tor anew nor
  told the status page. Now it writes the miss down and goes on.
- Tried on the test network: the status page as papaya's hidden service, opened over Tor from
  the master; the game page in a browser (`tests/drills/play-browser.py`: a member signs in and
  reads a log, someone outside the group is turned away); sleeping game servers on medlar
  (`tests/drills/games-sleep.py`: both slept, `status` said asleep, they woke in 21 s and 13 s).

## 2.179.1 — a saved setting no longer drops a machine's hidden services

- Saving any setting of a machine (the Settings page, the app's settings) also removed every
  empty `{}` of that machine's block. A hidden service with its defaults is one:
  `onion: services: {git: {}}` went, and the next apply would have taken the hidden services
  off the machine (seen on medlar's test entry, 17 Nov 2026; stopped by the nginx check before
  an apply). Now only the blocks a change itself leaves empty go. A machine whose hidden
  services are missing from its settings: compare with a copy (`kiwi-server backups`) and put
  them back.

## 2.179.0 — the hidden services on the status page; Jabber's sign-up page names its own service

- **Over Tor** on the status page: each hidden service, its Tor address, and whether it answered
  when its machine last asked it through Tor (kiwi-modules 0.79.0: the onion part's self-check
  writes that down; `kiwi-server status` notes one that did not). The status page as a hidden
  service itself: [control.md](docs/control.md#the-status-page-and-notifications).
- **Jabber with `separate: true`**: the internal sign-up page was headed with the public name
  (xmpp.example.org); each page now says its own service's name, the one its addresses end in.

## 2.178.0 — the game page

- **The game page** at `play.<control node>`: people with an account of the network, in one
  group (`games`), start, stop, restart and read the logs of the game servers without being
  admins. [control.md](docs/control.md#the-game-page). VPN only unless it gets a public name;
  the sign-in is the accounts' (OpenID Connect with PKCE), only for the group's members; only
  `/play/` answers at its name. Each click is a task, in the machine's History with the name.
- `kiwi-server accounts FLEET connect HOST control` and `accounts FLEET member GROUP NAME
  [on|off]` / `members GROUP`; the Accounts page has **Let in** at each account, the app a switch.
- `play_extra` (`machine/container`) puts other containers on it.
- `list --porcelain` names each machine's game servers and the game page.
- kiwi-modules 0.78.0: the control module's `play_page`, `play_hostname`, `play_group`,
  `play_extra`; the accounts' group-only sign-in.

## 2.177.0 — game servers that sleep while nobody plays

- **`sleep: N` for a game server** (kiwi-modules 0.77.0): stopped after N minutes without
  players, woken by the first who tries to join. [roles.md](docs/roles.md#game-servers).
- A sleeping server is **asleep, not down**: kiwi-stack 0.9.12, `kiwi-server status`, the
  machine's page (Its containers) and the app say so; nothing warns.
- Drill `tests/drills/games-sleep.py`: waits until the servers sleep, then knocks the way
  their games do and times the waking.

## 2.176.0 — one container at a time

- **`kiwi-server service FLEET HOST NAME restart|stop|start|logs`**: one container
  of a machine's stack, without an apply. `logs` shows its last lines (`--lines`,
  200 by default). Only the stack's own containers (`kn-…`, `km-…`); podman
  machines through their systemd units, docker ones through docker.
- **The control page**, machine page, Services tab: **Its containers**, with
  Restart, Stop or Start, and Log. Each is a job, and the machine's History says
  which container and what was done.
- **The app**: the same in a menu at each row of the machine's Services.
- kiwi-modules 0.76.1: the onion module's help says what `round` does (a new address).

## 2.175.0 — a new recovery key from the app

- **The app's Locking… has "A new recovery key…"**: kiwi-server makes the key (nothing changes
  yet), the app shows it, and only once its last 8 characters are typed back does it replace the
  old one (`secrets recovery --make` / `--key-stdin`, as the terminal's own way). The dialog is
  taller, so its three parts show without scrolling.
- A wrong passphrase on an older backup that slips past openssl (about once in 256 tries) is
  refused in plain words, not with a gzip traceback (it had failed CI now and then).

## 2.174.0 — the control page logs out when left; a hidden service gets a new address

- **A login on the control page ends 30 minutes after its last use** (and 12 hours after the
  login whatever happens), as the app's secrets lock: a browser left open at an unwatched
  computer does not stay in. The page's own refreshes do not count; a form already on the page
  stays good while the login lasts.
- **A hidden service gets a new address**: `kiwi-server onion FLEET git.medlar --new-address`, and
  **New address** on the page (Who may reach what) and in the app. The old address stops
  answering with the machine's next apply; its people and their keys stay. The first address of
  every service is the one it had (rounds: `onion.services.<name>.round`).

## 2.173.0 — the app sets how it locks

- **The app's Locking…** (in its menu): after how long unused the secrets lock (15 minutes,
  30, an hour, 8 hours or never), whether with the screen, and a password for this computer's
  key (set, change, remove). Clicked through in the app: 15 minutes taken, a password set, the
  store locked and opened again with it. `secrets status --porcelain` says both.

## 2.172.0 — the store locks by itself

- **After a while unused**: 30 minutes after the last command or action in the app (its own
  looks do not count), instead of 8 hours after it was opened. `secrets autolock --idle`.
- **With the screen**: a user service locks every open store when the screen locks (GNOME and
  others that say so on D-Bus), what changed in it saved first. `secrets autolock --screen`.
- **An extra password, if wanted** (not by default): `secrets password` keeps this computer's key
  in the keyring only together with a password, asked once per unlock; the app asks for it.
- **Hidden services that stop being found start anew** (kiwi-modules 0.76.0): each checks its
  own addresses through Tor every ten minutes. Two of medlar's three had answered nothing for
  hours while Tor ran on.

## 2.171.0 — a new recovery key when the old one is lost

- **`kiwi-server secrets recovery FLEET`**: a new recovery key in place of the old one, while a
  computer still opens the store. It replaces the old one only once it is kept: shown once and
  typed back (its last 8 characters), or written to a new file with `--out` and never shown. The
  copies are signed with it from then on; the old key opens only the copies made before. A recovery key is shown once, when the store is
  made, and nothing shows it again (docs/backups.md).

## 2.170.0 — a network's copies are signed

- **A copy carries a signature from a key the recovery key gives** (`secrets/copy-auth.key`,
  made with a new store). `restore` (and the control page's) checks it with the recovery key
  and refuses a copy that is not the network's own: someone who can replace a copy on a machine
  could otherwise hand back another network, encrypted for the same public keys. A copy without
  a signature is refused too, unless `--unsigned` (an older copy of one's own).
- A network made before: `kiwi-server secrets copy-key FLEET --identity RECOVERY-KEY-FILE`
  once, and its copies are signed from then on.
- tests/drills/ram-master-power.py finds a master that booted from its image on port 22
  (17 November 2026: role back 219 s after power on, the ring `away` with the same keys).

## 2.169.0 — the first machine at home opens by itself after a power cut

- **The ring `away` on the master** (docs/design/encryption.md): the first run gives the master
  a Tang ring (port 7501) that answers only the addresses enrolled machines last connected from,
  and the first machine at home opens with it. Tried on kiwi2: damson (a Debian VM at home)
  restarted and opened its disk with crumble's ring, nobody typing a key; asked from another
  address, the ring did not answer. A RAM master keeps the ring's keys with the fleet's copy; a
  standby serves no ring.
- **A smaller Tang image** (kiwi-modules 0.75.1, 15-kiwi6, 14 MB instead of about 150): it fits on
  a master in memory, whose first try ran out of room.
- **An apply that ended early no longer forgets a restart** (kiwi-stack 0.9.10, 0.9.11): what it
  wrote and did not restart yet is restarted by the next one. Seen when crumble's VPN server kept
  its old settings after an apply that ended at an image pull.

## 2.168.0 — a ring's keys survive a power cut

- **kiwi-modules 0.74.0**: the Tang image (15-kiwi4) makes a ring's keys beside, on the disk,
  then puts them in place, and never serves a key file a power cut left empty (the last gap of
  the power-cut round: files the machines write themselves; kiwi-stack's own were already
  flushed before they take their place).

## 2.167.0 — data disks are encrypted too

- **A new data disk is put in LUKS before its filesystem** (`mounts:` with a format word), as the
  system disk is. Its key comes from the seed, so a machine installed anew opens it again; on
  the machine the key lives on the encrypted system disk, and `/etc/crypttab` opens the disk at
  every start. `plain` (a fourth word) or `encryption: false` leaves it as before. A disk that
  holds data is not touched. Tried on a VM: encrypted, mounted, still there after a restart.
- `kiwi-server status` warns about a data disk that is not encrypted.
- Making the filesystem on a small Debian installs its tool first (xfsprogs was missing).

## 2.166.0 — phones follow the master to its standby

- **Phones and laptops are sent to the standby** (docs/design/standby.md, step 4): when the
  master's address is a name at a dynamic DNS provider and `secrets/ddns.url` holds the
  provider's update address, the control node points the name at the standby once the master
  is gone for its `recovery.master.after` minutes, and back when it answers again. The
  provider's token never appears in a message.
- **A standby shows as one** (step 3): `list` says "standby" and whose, `list --porcelain`
  has `standby_of`, the page says "Standby of crumble", the app lists it under the master.
- Getting started: `init` asks the way to the Internet too (Riseup suggested), and says every
  disk is encrypted.

## 2.165.0 — the master's VPN server always starts again

- **A container others live in starts again also when something was left in its network**
  (kiwi-modules 0.73.0): a container started there by hand once kept kiwi2's VPN server from
  being replaced after a stop, and its unit failed over and over until the whole stack was
  started anew.
- Proven on the test networks, 17 November 2026: a chained exit, a device of the first
  network leaving the internet through the second network's master and its Riseup exit
  (`tests/drills/multihop.py --expect`); a standby master taking over a node and handing it
  back (`tests/drills/standby.py`, in the drills README now).

## 2.164.0 — a standby master; federation by group and by card

- **A standby master** (docs/design/standby.md, step 1): a `standby:` block under the master
  names a second machine that runs the same master (same name on the mesh, stack, secrets and
  WireGuard identity) with its own disk, address and unlock. An apply of the master applies it
  too and gives it the master's peers. The master's nodes move their tunnel to it when the master
  is gone for three minutes, and back once the master's machine answers again (kiwi-modules
  0.72.0). A standby at home runs no Tor; no standby runs the federation link.
- **Federation: `from` takes the partner's groups by name** (`from: [devices]`) as well as
  addresses; `federate` writes each side's groups into the other's file. An entry that is neither
  is refused with what is known, not passed on to the master's firewall.
- **Federation between two operators**: `federate FLEET --invite CARD` writes this network's card
  (nothing secret), `--accept CARD` takes the other's and writes this side's card beside it.
- `federate` keeps a partner's entry when its folder was renamed, instead of linking it twice.
- `control pull` with nothing new on the control node sets the node's stamp right, so the next
  `push` is not refused for a change that is not there.
- A RAM master is no longer reported as "the disk is not encrypted": it has no disk.
- The app shows a computer asking to join also when the sync with the control node failed.
- tests/drills/federation-styles.py (each way of sharing) and tests/drills/standby.py (a node
  follows its master to the standby and back).

## 2.163.0 — Riseup, a free exit

- **`vpn-client: { vpn_provider: riseup }`**: the VPN's way out through Riseup, free and with
  no account. The computer that applies fetches Riseup's anonymous certificate into the
  fleet's secrets, renews it when fewer than ten days are left (the control node applies
  that machine by itself), and picks a Riseup server that
  answers (`server_cities` for a city). docs/network.md.
- **The first run suggests it** as the way to the Internet for people without a VPN provider
  (the master's own connection and the paid providers stay choices).
- **Tor wakes at every start** (kiwi-modules 0.70.0): it slept after a day without a client and
  stayed asleep across restarts, so the first request after that waited.

## 2.162.0 — the master is encrypted too

The third step of encryption by default (docs/design/encryption.md).

- **The first run and "Add a master" write the master encrypted** (Debian, with SSH in its
  initramfs). Its first start waits for the one-time key of its media; `kiwi-server next` sees
  that and gives it; the first apply puts its own key in place.
- **After a restart the control node gives a waiting machine its key** by itself when no ring is
  forwarded to it (`kiwi-server unlock` does the same, without `--manual`).
- **Rings that do not answer yet** at an apply (the machine serving them comes later) no longer
  stop it: the disk opens with its key until an apply after they answer, and the machine does
  not restart by itself for updates meanwhile.
- docs/ROADMAP.md: "a master without LUKS" (10 November) is replaced.

## 2.161.0 — every machine kiwi-server installs is encrypted

The second step of encryption by default (docs/design/encryption.md).

- **kiwi-server's own media for CoreOS and uCore encrypt the disk.** With the machine's rings when
  they answer at build time; else its TPM 2.0 stands in until the first apply binds the rings or
  leaves the key for its screen (as the starter stick since 2.159.0). The install checks for a
  TPM and 4 GB of memory first and, without, stops and says what to do.
- **`encryption: false`** on a machine installs it plain: a choice, and every page says so.
- **The first run picks the rings:** the first machine at home with a fixed address serves the
  ring `home`; the others open with it at boot by themselves. That first machine opens with the
  key for its screen (its Logins tab shows it): after a power cut one key is typed, the rest
  follow. A machine added later with a fixed address binds `home` too.
- Tried in a local VM with an emulated TPM (`tests/drills/iso-encrypt-vm.sh`): installed
  encrypted by itself; without a TPM no install, and the screen says why.

## 2.160.0 — the rest of the review of 15–16 November

With kiwi-modules 0.69.0 (0.68.0's fixes inside).

- **Taking in a starter stick** says what would be refused (its name, its address) before the
  stick hears anything: a stick taken in and then refused waited until it was restarted.
- **The sign-up page trusts only Kanidm's own certificate** when it talks to Kanidm; it checked
  none before.
- **One damaged line in the activity log** (a power cut while it was written) no longer breaks
  every machine's page; it is left out.
- **"Update every machine"** is in each machine's History, with how it went for that machine.
- **Several at once** does the control node last: its own apply restarts the page.
- **A wrong setup code** no longer freezes the whole page for a second.
- **The Accounts page** asks an accounts machine that is off once a look, not once a list, and
  keeps the lists 30 s.
- **Adding a master** to a network without one keeps a machine's commercial VPN: it becomes the
  new master's exit, for the whole network.
- **The role script** is shown after a button (a POST with the page's token), not a link: making
  it may make the machine's missing secrets.
- **Two hoster sign-ins** after another no longer share the file a login lands in.
- Site names and the recovery's view of a machine take `vpn: false` into account.
- From kiwi-modules 0.68.0: `vpn: false` keeps a module's exit or says so; no mesh ways in on a
  commercial exit off the VPN; Paperless documents without an owner belong to the admin;
  Immich's and Nextcloud's client secrets off command lines; a second Bedrock server's port; a
  provider's OpenVPN file as an exit (Riseup), also without a master.
- The starter's SSH key on the disk (a low finding) is on an encrypted disk since 2.159.0.
- docs/roles.md: `ldap` makes Kanidm answer LDAP; nothing uses it yet.
- `tests/drills/riseup-ovpn.py`: a RiseupVPN config (Riseup's API hands out an anonymous
  certificate), for a master's exit in tests.

## 2.159.0 — the starter stick encrypts the disk; admin areas for the admins only

With kiwi-modules 0.67.0. The first step of encryption by default (docs/design/encryption.md).

- **Admin areas inside a site are for the admins only.** The access drill, with one real VPN client
  per group, found that a device in a group without the admin pages (`family`) reached
  Vaultwarden's `/admin` and ejabberd's `/admin` on the test network. Such a location is now
  refused to every group without the admin switch, on nodes and masters; Vaultwarden's `/admin`
  answers the VPN only. The drill tries these areas too (`tests/drills/access.py`).
- **A new device lands in a group without the admin pages** (`family`, or the first such group),
  on the control page, in the app and with `kiwi-server enroll`, unless another is chosen. Before,
  the page preselected `devices`, which has them, and `enroll` without `--group` put a device
  outside every group, where it reaches everything.

- **The starter stick installs encrypted.** There is no ring before there is a network, so the
  machine's TPM 2.0 opens the disk until a network takes the machine in. Then `apply` adds the
  key for the console, binds the network's rings, or leaves the console key alone when there is
  no ring yet, and removes the TPM: from then on the TPM opens nothing. This also happens when
  the control node sets itself up ("Set it up" on the starter's page). Tried in a local VM with
  an emulated TPM (`tests/drills/standin-vm.sh`): installed by itself, then opened by the ring,
  and by the console key with the ring away.
- **Without a TPM 2.0, or with less than 4 GB of memory, only by choice:** the stick says why it
  cannot encrypt and installs only when PLAIN is typed at its screen or the page's button is
  pressed. Its screen says afterwards whether the disk is encrypted.
- **An unencrypted disk is a warning**, on the control page's overview and the machine's page
  and in `status`, not a note.
- **The disk's key is among a machine's logins** (the Logins tab, `kiwi-server logins`): a
  machine alone at home waits for it at its screen after a power cut. Such a machine no longer
  restarts by itself for updates (it would wait at the prompt): they are staged and start with
  the next restart. The key is sealed into the store before the control node restarts itself.
- Taking in a starter machine keeps a disk the stick encrypted, and sets the kernel arguments
  its rings need.

## 2.158.0 — Jabber: one page for new accounts; its admin panel from the VPN only

With kiwi-modules 0.66.0.

- **One page, `/join`, for every way to a Jabber address**: an invite code, a request, and (when
  switched on) the open way, now with a picture test on that page. It works without scripts, so
  also in Tor Browser at its safest. ejabberd's own `/register` page sends people to `/join`.
- **Invite codes and requests by default**, open sign-up off, as for the network's accounts.
- **ejabberd's admin panel answers the VPN only.** It showed its password prompt to the internet
  and over Tor.
- New Jabber settings: files deleted after `file_days` (30), `room_creators` (everyone or
  admins), `admins` (more admins). docs/roles.md says what kiwi-server sets and what the admin
  does in an app or on the panel.
- The control image carries Pillow, for the picture test.
- Dates: what happened on 16 November no longer says the 17th.

## 2.157.0 — fixes from the review of 15–16 November; Tor without a VPN only by choice

With kiwi-modules 0.65.1.

- **No account takeover through the network's accounts.** Forgejo no longer hands an existing
  account to a network account of the same name (it asks for that account's password once), and
  Nextcloud no longer joins a network account to a local user of the same name.
- **Tor never leaves on the home line unasked.** A master at home now counts as at home (the first
  run's "at home" marks it): its hidden services need a VPN exit like any machine at home.
  Without one, `kiwi-server onion` refuses, unless the owner chooses `onion: { without_vpn: true }`;
  then it warns that the internet provider can see Tor.
- **Taking in a starter stick checks who answers.** The stick and kiwi-server prove to each other
  that they know the setup code (it never crosses the network), and only well-formed host keys
  are written down. A device that pretends to be the stick gets nothing and gives nothing.
- **The starter's first run is HTTPS.** The stick makes its own certificate at every start, shows
  the start of its fingerprint on its screen, and sends plain HTTP on to HTTPS. The setup code,
  the page password and the hoster sign-in no longer cross the home network in the clear.
- **The setup code's limit holds.** The control page and the sign-up page believe a forwarded
  address only from the machine's own proxy (`KIWI_PROXY`); a wrong code waits a second without
  stopping the page, and after 50 wrong codes from anywhere the stick stops taking them.
- **fail2ban corrected** (kiwi-modules 0.65.0): wrong logins at Immich and Paperless count again;
  "never ban home addresses" only on machines at home; each jail has its own ban list, so one ban
  ending does not end the others; bans keep reaching nginx after many in a row; nginx closes the
  connection of a banned address; images and other bulk files have a larger allowance instead of
  none.
- A master whose public names are all other machines' keeps its admin pages to the VPN.
- docs/getting-started.md: "What the machines need", measured on the test network.

## 2.156.0 — several machines at once; a machine's History with its tasks

- Machines, "Several at once" (after Foreman): tick machines, then Check them, Preview or Apply,
  one after the other. A machine that fails does not stop the others, and each machine's History
  says how it went for that machine.
- Fixed: a machine's History tab (2.153.0) answered with an error once the machine had a task in
  this session; its tasks now say how long ago they started.

## 2.155.0 — Tor behind a commercial VPN without a master; settings say where they come from

- **Hidden services without a master** (kiwi-modules 0.63.0): Tor must never leave on the home line,
  so a machine in a network without a master can run them when a commercial VPN is its exit (a
  `vpn-client` with `vpn_provider: mullvad`, `protonvpn`, …, in its modules). Tor and downloads
  leave there; the home network is never routed into it. `kiwi-server onion` says so when the exit
  is missing. docs/design/onion.md, no-master.md.
- **A machine's settings say where each value comes from** (after Foreman): "set here" on what the
  machine sets itself, one tick to bring it back to what every machine has, and "Only what NAME
  sets itself" to see just those.

## 2.154.0 — the starter stick, ready to download, and it lets you choose the disk

- Every release carries the starter stick: `kiwi-starter.iso`, its `SHA256SUMS` and a Sigstore
  signature made by the project's build (`.github/workflows/starter.yml`, with the release's own
  control image). The newest is always at
  https://github.com/derlocke-ng/kiwi-server/releases/latest/download/kiwi-starter.iso, so a phone
  or Windows user no longer needs kiwi-server to make one. docs/getting-started.md says how to
  check it.
- A machine with several disks: the stick's page shows them, one button each, and installs on the
  one pressed; the others stay as they are. Before, it said "unplug the others".

## 2.153.0 — nobody banned for using a service; a machine's page in tabs; safer install disks

- **fail2ban as others ship it** (kiwi-modules 0.62.0, compared with fail2ban, Debian, YunoHost,
  mailcow, SWAG, Nextcloud's, Vaultwarden's and Forgejo's guides; on the test network every wrong
  ban came from our own rules): no ban for a bad request (400), SSH counts failed logins only,
  private home addresses are never banned, bans start at 10 minutes and grow for repeat visitors
  (up to a week), a week on every port only after five bans a day, the apps' own paths and bulk
  downloads (WebDAV, previews, thumbnails) are left out of the "refused" jail and the rate limit,
  Forgejo takes ten tries. docs/security.md says it all.
- **Nextcloud's push channel** passes the proxy (kiwi-modules 0.61.3): it answered 400 every two
  minutes, and its apps got their computers banned.
- **A machine's page in tabs** (after The Foreman): Overview, Services (with the logins), History
  (what was done to it, kept across restarts, with how each task ended), Backups, and Settings. On
  top, its parts' state at a glance: set up or not, its last apply, its backup, its fullest disk.
- **Install media never erase a USB disk by themselves** (an idea from KIWI NG): with `disk: auto`
  a disk on USB is not a candidate, on CoreOS and Debian alike, so a backup disk left plugged in is
  safe when the machine's own disk is not seen.
- **The starter stick's page shows why an install stopped**: the installer's last lines, for a
  phone that has no console to read them on.
- **The secret store saves one at a time**: two saves at once could leave the older snapshot on
  disk while it counted as the newer, so a secret written in between (a new device's key) never
  reached `secrets.age`. Found by the test 2.152.1 added, failing once in CI.

## 2.152.4 — looking for a waiting disk no longer gets you banned

- Is a machine waiting at boot for its disk key? kiwi-server asked its SSH port for every kind of
  key (six connections, some of a kind the server lacks). fail2ban there (aggressive) counts those,
  and after a few looks banned the computer that asked: in the power-cut drill of 16 November it
  banned the operator's computer from papaya. Only the kinds of key on record are asked for now.
- The power-cut drill logs in first and scans keys only when that fails. Result of its run on
  16 November: every machine back by itself, papaya, lychee, quince, medlar and lime; the slowest
  (quince) in 2.2 minutes; the control node unlocked by itself; all 37 names answer afterwards.

## 2.152.3 — kiwi-modules 0.61.2; the docs know a network without a master

- kiwi-modules 0.61.2: its file writers have a temporary file per writer too.
- docs/getting-started.md: "No master yet" in the questions, and `add … master --address`.

## 2.152.2 — certificates made one at a time

- The fleet's CA and the machines' certificates are made by one command at a time per CA folder
  (a lock there). Two renders at once (the control node's look, an apply, the page) could make two
  CAs, keep one certificate's key with another's certificate, or stop with "No such file".
- Every file kiwi-server writes whole (the fleet file, a machine's known host keys, a sync's
  files) goes through a temporary file of its own per writer, as the store's do since 2.152.1.

## 2.152.1 — two writers never break the store

- The encrypted store (`secrets.age`), its list of keys and the control node's `fleet.yaml.age`
  were written through one shared temporary file. Two commands saving at the same moment (a backup
  and the control node's own look, say) could leave a store that half of each made, which the
  recovery key no longer opened, or stop with "No such file". Each writer has its own temporary
  file now. Found through a test that failed once in CI.

## 2.152.0 — add a master at netcup from the page

- "Add a master" on Machines (a network without a master) offers "Sign in at netcup and pick it",
  as the first run does: the server picked fills in the address, the fleet knows which server it
  is, and the login is sealed with the network's secrets, so "Install it at netcup" needs no
  second sign-in.

## 2.151.0 — check and access without a master

- `kiwi-server check` in a network without a master asks from the machine that answers for the
  names (its Pi-hole) instead of stopping; `access` says that who may reach what comes with a master,
  and the control page's Home leaves its tile out.

## 2.150.0 — add a master, from the page and the app

- A network without a master: the control page's Machines has "Add a master" (its address on the
  Internet); the machines at home go onto its VPN, as `kiwi-server add FLEET master --address A`
  does. The app's "Add a host" does the same when the new host is a master, and a node added
  there without a master is off the VPN and asks for its fixed address.
- A machine at home added on the page in such a network needs its fixed address; a gateway is refused.

## 2.149.0 — a network without a master (yet)

- The first-run questions (control page, app, `kiwi-server init`) have "No master yet: my services
  open at home only". The fleet then has no master: each machine at home gets `vpn: false` and its
  fixed address, the first one runs Pi-hole and answers for every machine's names with home
  addresses. A gateway is refused (it leads into the VPN). kiwi-modules 0.61.1 brings `vpn: false`
  (the home address and the home subnet stand in for the VPN's, so the control page opens at home).
- `kiwi-server add FLEET node` in such a network writes `vpn: false`; `kiwi-server add FLEET master
  --address A` puts every machine at home back onto the VPN, the fleet file's comments kept.
- Drill: `tests/drills/starter-vm.sh alone` (the starter in a local VM, without a master).
- A list written as `- item` lines at its key's indent is replaced in the text now (fleettext).
- Without a master, the page and the app no longer say "the master first", and instead of putting
  a phone on the VPN they say how a phone finds the services at home. Design and what is still to
  build (adding a master later): docs/design/no-master.md.

## 2.148.0 — the status page from the app

- Under the message settings (Defaults), next to "Send a test message": "Open the status page", the
  control node's page of what everyone on the network sees without a login, as the control page
  links it there.

## 2.147.0 — the control node's Activity in the app

- The app's menu has "Activity…": the control node's newest tasks and who did what, as on its
  page. In a terminal: `kiwi-server control activity FLEET`. A computer that joined asks with its
  own key (`/api/activity`); the answer holds names and times, no output and no secret.

## 2.146.0 — sign in at the hoster from the control page's first run

- A machine with nothing on it: its questions now offer "Sign in and pick it" for a master at netcup,
  as the app's wizard does. The setup code guards it; the sign-in at netcup runs on the machine (you
  confirm it in a new tab), the account's servers are listed, and the one picked fills in the
  address. Its login goes into the new network's sealed secrets (`secrets/netcup.token`), so the
  master can be installed from the page without signing in again; nothing of it stays beside them.

## 2.145.0 — the role script on the control page

- A machine's page links to "The role script": what Apply sends to it and runs there, made on
  request in the open store's memory and shown as text, as the app's "Show role script" does. It
  holds the machine's secrets: it is written nowhere, and the activity list says it was shown.

## 2.144.0 — prune, start new and the tools check on the control page

- Backups: "Prune now" on each machine that keeps backups (with its free space), and "Start new"
  on a rebuilt machine whose backups wait, next to "Bring something back". The app had both.
- Help: "Check them" runs `kiwi-server doctor` on the control node itself, as the app's Doctor does.

## 2.143.0 — let a key in from the control page

- Computers, "Let a key in for a while": the control page makes the network's SSH certificate
  authority and signs a pasted public key for 1 to 365 days; the certificate is shown once, to save
  next to the key (`id_ed25519-cert.pub`). The key passes through RAM only; each one let in is in
  the activity list. The app (SSH certificates…) and `kiwi-server sshca` did this already.

## 2.142.0 — leave a machine out of a replacement, in the app

- The app's "A computer was lost or stolen…" says which machines still wait on the old keys or secrets
  and offers "Leave NAME out" for each (`rotate --waive`), with the control page's warning first.

## 2.141.0 — take in a waiting starter from the app or a terminal

- `kiwi-server take-in FLEET ADDRESS --code CODE --preset P [--name N]`, and in the app's menu
  "Take in a waiting machine…": a machine started from the starter stick, waiting at home with an
  address and a setup code on its screen, joins the network and is set up, as the control page's
  "A machine with the starter stick is waiting" does. The handshake (the code, the network's key,
  the machine's host keys) and the fleet file's new machine are one code path for all three.

## 2.140.0 — a test message from the app

- The app's settings, Defaults, "Messages when something is wrong": **Send a test message** sends one
  on every channel that is set, as the control page's button does. Unsaved settings are saved first.

## 2.139.4 — the docs' commands are checked

- A test reads every `kiwi-server …` line in the README and docs/ and checks that the command
  exists and takes the flags shown (57 lines today, all right). The docs are what a newcomer types.
- kiwi-modules 0.60.4: the games catalog says all ten games were started from it and listened.

## 2.139.3 — Minecraft Bedrock as it runs now

- kiwi-modules 0.60.3: Bedrock's catalog entry follows its current networking (TCP 19132 and a UDP
  game port) and can write its folder.
- Drill `tests/drills/game-images.py`: starts games of the catalog on this computer and checks that
  they listen. Terraria, Factorio, Bedrock and Valheim pass.

## 2.139.2 — whole files after a power cut during an apply

- kiwi-stack 0.9.9: each file an apply replaces on a machine is on the disk before it takes the
  old one's place. A power cut in the middle of an apply leaves the old file or the new one, never
  an empty one.

## 2.139.1 — connecting a service works; a silent stop is called one

- `accounts connect` (kiwi-modules 0.60.2): the accounts script lost Kanidm's address after the first
  callback and stopped; Immich's three callbacks found it.
- A command on a machine that stops without a message is no longer reported as "ssh failed": it says
  that it stopped, with its exit status.

## 2.139.0 — Connect in the app; connecting works again

- The app's Accounts… has "Services that sign people in with these accounts", with Connect, as the
  control page has. A test keeps the app, the page and `accounts connect` offering the same services.
- `accounts connect` failed for every service since 2.138.0 (kiwi-modules 0.60.1: the accounts
  script read its words one place off); a client Kanidm refuses is now said, not swallowed.
- README: which services the accounts sign people in to.

## 2.138.0 — Immich signs people in with the network's accounts

- `kiwi-server accounts FLEET connect HOST immich`, and Connect on the Accounts page: Immich
  (kiwi-modules 0.60.0) gets "Sign in with accounts" in its own settings; its admin page stays
  editable, and the phone app signs in the same way. A service can now have several callbacks, and
  Kanidm keeps checking PKCE for a service that sends it (Immich).
- Drills: `sso-browser.py --immich`; `--vault` types the email Vaultwarden asks first (a hint only).

## 2.137.0 — Vaultwarden signs people in with the network's accounts

- `kiwi-server accounts FLEET connect HOST vault`, and Connect on the Accounts page: Vaultwarden
  (kiwi-modules 0.59.0) offers "Use single sign-on". The person still sets a master password; a vault
  user made earlier with an email and password is never taken over by a sign-on.
- Paperless: a person from the network's accounts lands in the group `accounts` and can use it;
  before, the new user could do nothing (kiwi-modules 0.59.1).
- Drills: `sso-browser.py --vault`; `--paperless` clicks Paperless' "accounts" button.

## 2.136.0 — Paperless signs people in with the network's accounts; passwords over Tor work

- `kiwi-server accounts FLEET connect HOST paperless`, and Connect on the Accounts page: Paperless
  (kiwi-modules 0.58.0) offers "Sign in with accounts" after the next apply of that machine.
- Over Tor, setting the password at the accounts' page failed with 403: the browser dropped Kanidm's
  cookie, made for the usual name. Hidden services now hand cookies the hidden address (kiwi-modules
  0.58.1). The sign-up page over Tor offers a password only: a passkey belongs to the usual name.
- Drills: `sso-browser.py --paperless`; `join-tor.py` waits as long as Tor needs and shows where it
  stopped.
















## 2.135.0 — signing up over Tor

- The accounts as a hidden service (`kiwi-server onion <fleet> id.<machine> --anyway`): someone who
  comes to the sign-up page over Tor gets a password link and a way to sign in that stay on Tor
  (kiwi-modules 0.57.0, `kiwi-server signup --id-onion`).

## 2.134.0 — Accounts in the app

- **The app has Accounts…** in its menu, as the control page has: the requests to accept or deny, invite
  codes to make and withdraw, the accounts with a new password link or deletion; for the network's
  accounts and for Jabber's sign-up page.
- Jabber's sign-up page passed its drill on the test network: an invite code on the public name with a
  chosen password, a request on the VPN's name accepted with a password shown once, both taken by ejabberd.

## 2.133.0 — Nextcloud signs people in with the network's accounts

- **`kiwi-server accounts <fleet> connect <host> cloud`** (and Connect under Accounts on the control
  page): after the next apply, Nextcloud shows "Log in with accounts" and a person's first sign-in
  makes their Nextcloud user (kiwi-modules 0.56.x, Nextcloud's own OpenID Connect app). The admin and
  people made in Nextcloud keep their own passwords.
- Drill `sso-browser.py … --nextcloud`: a real browser signs in to Nextcloud with an account (on the
  test network: Kanidm on one node, Nextcloud on another).

## 2.132.0 — where to change what

- **Services** on the control page: under each service, **Settings** opens its module's part of
  the machine's settings (what kiwi-server sets: names, who may sign up, sizes, switches), and
  **Admin page** opens the app's own admin page (what is inside it: users, rooms, repositories).
- A Jabber password made for an accepted request is easy to read out: four groups of five, no 0/O
  or 1/l. Jabber's sign-up page has the server's name (kiwi-modules 0.55.2).

## 2.131.1 — a command word with spaces

- kiwi-modules 0.55.1: each word of a container's command is quoted in its systemd unit; Jabber's
  sign-up container did not start without it. Drill `jabber-join-browser.py`.

## 2.131.0 — Jabber's sign-up page

- **Jabber addresses with invite codes or by asking** (kiwi-modules 0.55.0, `xmpp: { invites: true,
  requests: true }`), beside the captcha or instead of it. The page is `kiwi-server signup` again,
  making Jabber addresses over ejabberd's API: with an invite code the person chooses name and
  password; an accepted request gets a password, shown once.
- The control page's **Accounts** has a Jabber section: its requests to accept or deny, its invite
  codes. `kiwi-server accounts <fleet> --jabber invite|requests|accept|deny …` from a terminal.

## 2.130.2 — start pages without doubles

- A VPN name that sends on to a public name is no service of its own: it is no longer checked,
  listed or shown twice on the start pages.
- The status page is the button at the top of the start pages, not a tile.

## 2.130.1 — a sentence with a colon

- kiwi-modules 0.54.1: the network's words on the start pages may hold ": ".

## 2.130.0 — start pages, inside and out

- **The network's start page** at `status.<control node>` (kiwi-modules 0.54.0): every service people
  use, as a tile with what it is for, its address, its Tor address, whether it works and its last
  30 days. "Get an account" when the network has the accounts module. The status page moved to
  `/status` on the same name.
- **A front page for strangers** at the public status name: the services open to the Internet,
  their web and Tor addresses, whether they work, how to get an account, and the network's own
  name, colour, words and contact (`control: { brand_name, brand_accent, about, contact }`).
- Both pages read only what the control node writes down at every check, so they work while the
  fleet is locked.

## 2.129.0 — Forgejo signs people in with the network's accounts

- **`kiwi-server accounts <fleet> connect <host> git`** (and Connect on the control page's
  Accounts): Forgejo on that machine shows "Sign in with accounts" after its next apply, and a
  person's first sign-in makes their user there (kiwi-modules 0.53.0). The service's secret is kept
  in the fleet's store.
- Drill `sso-browser.py`: in a real browser, a person sets a password with their link, chooses
  "Sign in with accounts" in Forgejo, signs in at the accounts' page and is back in Forgejo as
  themself (on the test network: Kanidm on one node, Forgejo on another).

## 2.128.0 — the network's accounts on the control page

- **Accounts** on the control page: the requests to accept or deny, invite codes to make and
  withdraw, the accounts with a new password link or deletion. `kiwi-server accounts <fleet>`
  does the same from a terminal (`invite`, `requests`, `accept`, `deny`, `create`, `link`,
  `list`, `delete`, `jabber`).
- The sign-up page remembers where Kanidm is, so the control node's calls need only its folder.
- Drill `join-browser.py`: in a real browser, a stranger signs up with an invite code and by
  asking, sets a password with the link and signs in (8 of 8 on a test node).

## 2.127.0 — accounts with a sign-up page, the look of monitoring tools, one name per service

- **Accounts for the public** (kiwi-modules 0.52.0, module `accounts`, [Accounts](docs/roles.md#accounts)):
  Kanidm keeps the network's people; `kiwi-server signup` is its sign-up page at `/join`, with
  invite codes and requests the people who run the network accept, and a link to set the password
  instead of an email. Chosen over Authentik after a test on a node: 59 MB against 800
  (docs/design/public-services.md).
- **The pages look like monitoring tools now** (as Checkmate does): a darker, quieter palette,
  small capitals over the numbers, the services as a table with each one's last 90 days, how much of
  the time it worked, how fast it answers and where it is open (VPN, Internet, Tor).
- **A service with a public name keeps its VPN name**, which sends the browser on to the public one.
- Drills: `accounts-spike.sh`, `accounts-browser.py` (a real browser sets a password and signs in).

## 2.126.0 — a status page like the others, every VPN provider

- **The status page shows each service's last 90 days**: a bar a day, green when it worked all
  day, yellow with gaps, red when it was down most of it, and how much of the time it worked,
  as status pages show it. It says how fast each service answers and how long it has worked;
  what was wrong is a list of cards. On a phone it shows 30 days.
- **Every VPN provider gluetun runs with WireGuard as the master's exit** (kiwi-modules 0.51.0):
  Mullvad, Proton VPN, NordVPN, Surfshark, AirVPN, Windscribe, IVPN, FastestVPN, and any other
  provider's WireGuard config. The first run on the page and in the app offers them all and asks
  each for the lines it needs. Proton VPN and NordVPN were refused before: they give no address.

## 2.125.0 — fail2ban done the way the apps document it

- **Wrong logins, per app** (kiwi-modules 0.50.0): fail2ban reads Forgejo's, Vaultwarden's and
  Nextcloud's own logs for wrong logins and bans who keeps on (Jabber counts its own). A module
  says what a wrong login looks like: module.yaml `fail2ban:` ([Modules](docs/modules.md#fail2ban)).
- **Never for loading a page**: a page's own files no longer count against the rate limit, and
  only a flood is banned. One load of a busy page had locked a home out for an hour.
- **Bans that work on a node behind the master**: there a ban is nginx's (403); a firewall rule
  never saw the visitor. A node whose sites strangers reach gets fail2ban by itself, and the
  master tells it the network's own addresses, which it never bans.
- A master's port 80 answers the mesh again (they left by its internet interface).
- `tests/drills/fail2ban.py`: from a stranger's address (a Tor exit, through a Tor on the master
  for the drill only), a page with 150 files is neither refused nor banned, a scanner is banned
  and let out again, and an app's wrong logins reach its jail.

## 2.124.1 — a master never bans its own network

- **fail2ban on a master leaves the network's own addresses alone** (kiwi-modules 0.49.1): every
  minute it reads where the machines' VPN tunnels come from — a home's public address — and no
  jail bans those. Before, loading a busy public page a few times from home locked the whole home
  out of the public names for an hour.

## 2.124.0 — the app: plain names, less in view, a picture of the network as it is

After the owner's look at the app ("slow, bloated, the settings, the module names, how
they are linked"):

- **Plain names** (kiwi-modules 0.49.0): the modules are called what they do (*Files
  (Nextcloud)*, *Ad blocker (Pi-hole)*, *VPN connection*, *Web addresses (nginx)*…), the
  roles *Master*, *Home server*, *Bare machine* instead of kiwi-master, kiwi-node.
- **Settings, less in view**:
  - what kiwi-server fills in itself (27 settings) is no longer shown as something to type;
  - what is seldom changed (images, ports, certificate files) is folded under *More*;
  - a machine's install-only settings (target, disks, keyboard, language) are folded under
    *For its next install*;
  - Admin, uCore, CoreOS, Debian and the post script are one page, *Advanced*: the list
    beside the settings has 3 system entries instead of 7.
- **"How they are linked"**, in the app and on the control page: the master out on the
  Internet, the machines *At home*, a tunnel from the master to each (green while it
  answers, dashed when not); with many machines and little room, a list.
- **Quicker**: "Who may reach what" opens at once and reads its rules beside the window
  (it waited about a second before); the app asks for its roles and targets at the same
  time when it starts.

## 2.123.1 — Jabber's accounts stay with their name

- kiwi-modules 0.48.1: switching Jabber between one service and two keeps every account
  (before, the public service started without the accounts of its name). Found by the
  owner: his account on the public name could not log in, and his client's tries got a
  Tor exit banned for an hour ("Policy Violation").
- New drill: `tests/drills/onion-browser.py` opens hidden services in a real Firefox, told
  what Tor Browser is told about `.onion` addresses, through Tor on the master; with
  `--login`, logs in with the network's logins.

## 2.123.0 — a second starter machine, taken in from the control page

- **More machines from the starter stick**: start a machine from the stick on the home
  network; its screen shows its address and setup code. On the control page, Machines,
  "A machine with the starter stick is waiting": type both and say what it does. The
  control node hands it the network's key (the code is the proof that you are at that
  machine), keeps its SSH host keys, adds it to the network with the address it has, and
  sets it up; the starter's page and key go away. [control.md](docs/control.md).
- The starter's page answers `POST /api/join-me` (once, with its setup code), and shows
  "This machine joins …" from then on instead of the questions for a new network.
- `kiwi-starter-done joined`: on a machine without a control part of the network's own,
  the starter's control container goes too.
- Tried: unit tests on both sides; a home power cut of the test network (every machine
  back by itself in 2.3 minutes, the control node unlocked by itself).

## 2.122.0 — a game server open to the Internet, through the master

- **`public: true` at a game server** (kiwi-modules 0.48.0): players outside your VPN join
  at the master's address; the master hands the game's ports on to the machine, TCP and
  UDP. Nothing is opened at home. [roles.md](docs/roles.md#game-servers).
- kiwi-server tells the master about a node's ports whether or not the node has a public
  web site, and with their protocol.
- New drill: `tests/drills/game-ports.py` asks a game server the way its client does.
  Tried on the test network: Minecraft (TCP) and Zandronum (UDP) answer at the master's
  public address.

## 2.121.2 — the logins drill and BTCPay

- `tests/drills/logins.py` tries BTCPay through its login page. Its old check (Basic
  authentication) only passed in the first five minutes of an account: since 2.4.2 BTCPay
  switches that off afterwards, and a login that works was called wrong. An account that
  was changed inside BTCPay (its password, two-factor login) is reported as not decided.
- After 2.116.0 to 2.121.1 changed the master's port 443, the access drill was run again:
  203 tries, none other than the rules say; and the logins drill: every login the network
  keeps works.

## 2.121.1 — logins through Tor, tried

- `tests/drills/onion-sites.py --logins` logs in through Tor by a service's own API where
  the network has a login for it. Tried: Nextcloud (its files open, WebDAV), Forgejo and
  Paperless (their APIs take the login), Immich (its login answers; nobody has an
  account there to log in with). [network.md](docs/network.md#which-services) says for
  each marked site what was tried.

## 2.121.0 — a computer at home finds the control node; the master's door counts connections

- **A computer at home that is not on the VPN** stays in step with the control node: when
  the control page's name does not open, kiwi-server reaches the machine at its fixed
  address at home (from the fleet file), its certificate still checked against the
  fleet's CA. Before, such a computer could not sync, and the control node went on with
  an older copy of the network.
- **The master's door counts connections** (kiwi-modules 0.47.1): one address may hold
  four times `rate_limit` connections at once at 443 and the handed-on ports. What the
  master hands on to a node passes the node's limits, which cannot keep an address out.
- Jabber's admin password may start with a dash.
- Tried on the test network: the public status page (`status.dlhost.eu`: the five services
  open to the Internet, asked at the master's address) and the pastebin on a node under
  a public name (`paste.dlhost.eu`), both from the Internet.

## 2.120.0 — hidden services reworked, an authenticator, a public status page

- **Hidden services** (kiwi-modules 0.47.0), after seventeen of them were opened
  through Tor on the test network:
  - **Only sites that work there are offered.** A module marks the sites that were tried
    through Tor; `kiwi-server onion`, the control page and the app offer those. Marked:
    Git, BTCPay, Jabber, the pastebin, the hub, the relay, Nextcloud, Immich, Paperless,
    the status page. `--anyway` makes one of another site; one that existed stays, with
    a warning. [network.md](docs/network.md#which-services) has the table.
  - Fixed: a redirect at a hidden service named a port Tor does not carry (BTCPay's
    login); Nextcloud as a hidden service made nginx refuse the machine's whole config;
    Paperless refused a login sent from its `.onion` address.
  - **https at the address**: `onion: { tls: true }`. The certificate is the fleet CA's,
    or the machine's own when the CA is limited to the fleet's names.
- **Authenticator** (new module `authenticator`): 2FAuth at `auth.<machine>`, the codes
  of your two-factor logins in a page of your own, for the VPN only.
  [roles.md](docs/roles.md#authenticator).
- **A public status page**: `control: { public_status_hostname: status.example.org }`
  shows strangers the services that are open to the Internet, and only those. A public
  name is asked at the master's address, the way a stranger reaches it.
- New drills: `nginx-check.py` (does a machine's proxy config load? Before every apply
  that changes a proxy) and `onion-sites.py` (every hidden service through Tor).
- Not tried: an account and a code in the authenticator; logging in to Nextcloud and
  Immich through Tor (their pages and what their apps are told were).

## 2.119.0 — two Jabber services on a node, tried; two gaps closed

- **A hidden service for a public site**: `onion: { services: { xmpp: {} } }` was refused
  ("it has no site called xmpp") because only names under the machine's own name counted
  as its sites. A public name counts now, by what its module calls the site; `kiwi-server
  onion --porcelain` gives its full name.
- **Jabber at home** (kiwi-modules 0.46.2): the network's DNS at home answered Jabber's
  names with the machine's home address, where Jabber's ports are closed (they are at its
  VPN address). Such names keep their VPN address now.
- Tried on the test node, two services apart (`separate: true`): the public one from the
  Internet (5222, 5223, the page, its captcha) and through Tor; the internal one through
  Tor and its page. [roles.md](docs/roles.md#xmpp-ejabberd).
- New drill: `tests/drills/onion-sites.py` opens every hidden service through Tor and says
  whether the page and its files stay at the address.

## 2.118.0 — hidden-service addresses in the app

- **The app shows a service's hidden-service address** where the service is: on a
  machine's page, under *Open a service*, with who may open it and a button that copies
  it. Before, it was only in the dialog *Who may reach what*.
- Services are named in words there too (*Files (Nextcloud)*), also when they have no
  login: `kiwi-server list --porcelain` carries the names (`site_labels`), the same ones
  the control page uses.
- The app's preview drill runs on a session bus of its own: started beside a running Kiwi
  Server, it handed its made-up network to that window instead of starting.

## 2.117.0 — the control page, grouped; hidden services where the services are

- **The page's menu is grouped**, after a look at how The Foreman lays out its pages:
  Home, Machines and Services first; then *Access* (Devices, Who may reach what, Linked
  networks), *Safety* (Backups, If something breaks, Computers) and *More*.
- **Home** shows what needs a look, the numbers and the picture of the network. The
  machines moved to **Machines** (their cards, Add a machine, Update everything) and
  the services to **Services**.
- **Services**: every service under its machine, with a dot that says whether it
  answered, its login, a mark when it is open to the Internet, and its **hidden-service
  address** with a button that copies it. Before, a `.onion` address was only to be found
  under Who may reach what.

## 2.116.0 — a node's service open to the Internet, through the master

- **A service on a node can have a public name** (kiwi-modules 0.46.1): give it one,
  point the name at the master, and set `reverse-proxy: { public: true }` on the node.
  The master hands the name on through the VPN, still encrypted; the node holds the
  Let's Encrypt certificate and sees each visitor's own address. Nothing is opened at
  home. kiwi-server tells the master which names and ports of which node to hand on.
  [roles.md](docs/roles.md#a-nodes-service-open-to-the-internet).
- **Jabber runs on a node**: the service, its accounts and its certificate stay there;
  the master hands the public name and Jabber's ports on. Tried with a new drill,
  `tests/drills/jabber-doors.py`: logins from the Internet, the VPN and Tor with one
  service, the page for new accounts with its captcha through all three.
- **Connect this computer** when a machine of the network has the computer's name: the
  computer gets a name of its own on the VPN (`lime-pc`) instead of an error the app had
  no answer to.
- A service removed from a machine leaves no failed unit behind (kiwi-stack 0.9.8).

## 2.115.0 — add a computer from the app

- **Add a computer** in the app: menu, **Use another computer…**, **Add a computer**
  makes the invite link itself (`kiwi-server control invite <fleet>`), with a button
  that copies it and a QR code. Before, only the control page could make it.
- The control page shows the link as a QR code too.
- **Join** in the app fills in an invite link that was copied a moment ago.

## 2.114.0 — Firefox Sync

- **Firefox Sync** (kiwi-modules 0.45.0): add `firefox-sync` to a machine and your
  Firefox browsers keep what they sync on it: Mozilla's own sync server with a database,
  at `https://ffsync.<machine>`. The login still goes through a Mozilla account.
  [roles.md](docs/roles.md#firefox-sync) says what to set in Firefox.
- The pastebin was tried through a fleet: a paste stored and read back over the VPN.

## 2.113.0 — a pastebin, rate limits, and fail2ban that acts on them

- **Pastebin** (kiwi-modules 0.44.0): add `paste` to a machine: PrivateBin at
  `https://paste.<machine>`; public with `paste_domain` on a master, a hidden service
  with `onion: { services: { paste: {} } }`. [roles.md](docs/roles.md#pastebin).
- **Rate limits** on sites that strangers reach (public names, hidden services):
  20 requests a second from one address, 80 at once, then "429"; `rate_limit` in the
  reverse proxy's settings. Sites of the VPN are not limited.
- **fail2ban** on a master with public sites also bans who keeps hitting the rate
  limit and who is refused twenty times; who is banned three times in a day is out for
  a week (every machine). A machine's page and `kiwi-server status` say how many
  addresses are kept out right now. [security.md](docs/security.md).
- Tried on the test master: a flood from another server got answers, then 429, then a
  ban, which was lifted afterwards.

## 2.112.0 — Jabber: a registration page, a captcha, three doors

- **Jabber moved to ejabberd** (kiwi-modules 0.43.0), for what was asked: people make
  their own account in the app or at `https://<name>/register`, each after a captcha.
  A server set up with 2.110 or 2.111 starts empty (its accounts were Prosody's), and
  its name on the VPN is `jabber.<master>` now, not `chat.`.
- **One service, three doors**: the VPN (`jabber.<master>`), the Internet
  (`xmpp_domain`) and Tor (`onion: { services: { jabber: {} } }`: the page and port 5222
  at the hidden address, and accounts `@<address>.onion`). Or two apart with
  `separate: true`: an internal and a public service that exchange no messages.
  [roles.md](docs/roles.md#xmpp-ejabberd).
- Hidden services: what a page links to under its usual name leads back to the hidden
  address. `tests/drills/onion.py` also asks a Jabber hidden service on its own port.
- Tried on the test master: login over the VPN, the captcha on the page and in the
  app's form, the page and port 5222 through Tor. Not tried: a public name (the test
  name still points at a web proxy), two apart, an app.

## 2.111.0 — payments with BTCPay Server

- **BTCPay Server** (kiwi-modules 0.42.0): add `btcpay` to a node and take Bitcoin
  payments yourself, with its own Bitcoin node, invoices and a point-of-sale page as a
  shop. `https://pay.<machine>` on the VPN; with `onion: { services: { pay: {} } }` a
  hidden service for strangers. The node reaches the Bitcoin network through the VPN.
  The admin's login is in `kiwi-server logins`. `network: regtest` tries it on a chain
  of one's own. [roles.md](docs/roles.md#btcpay-server).
- Tried on the test network in regtest: the admin logs in over the VPN (the logins
  drill tries BTCPay's login now), an invoice was paid and settled, and the hidden
  service opened through Tor from the master (`tests/drills/onion.py`). Not tried:
  mainnet's first sync.
- The status page and Home call the site by its name.

## 2.110.0 — Jabber, and game servers tried through a fleet

- **Jabber** (kiwi-modules 0.41.1): add `xmpp` to a master and your people have a
  Jabber (XMPP) server: chats, rooms, files, history across devices. For the VPN by
  default (`<name>@chat.<master>`); with a public name it is open to the Internet and
  reaches other servers. The admin's account is in `kiwi-server logins`; everyone else
  comes by invitation from the admin's app. [roles.md](docs/roles.md#xmpp-ejabberd).
  Tried on the test master: the admin logs in from a device on the VPN (the logins
  drill now tries a Jabber login). Not tried: a public name, an app, rooms, files.
- **Game servers were run through a fleet**: a Minecraft and a Zandronum server on a
  test machine. Minecraft answered at the machine's address at home and at its VPN
  address.
- The status page and Home call the Jabber site by its name.

## 2.109.0 — game servers, and the messages tried

- **Game servers** (kiwi-modules 0.40.0): add `games` to a node and list the servers:
  Minecraft (Java and Bedrock), Enshrouded, Abiotic Factor, Zandronum, Valheim,
  Factorio, Satisfactory, Palworld, Terraria, or any other from an image. One
  container and one folder per server; players connect at home or from the VPN, where
  a group can be given one server's port and nothing else. Worlds are in the backup.
  [roles.md](docs/roles.md#game-servers) has the settings.
- **The messages were tried for real** (`tests/drills/notify.py`): a service stopped on
  a machine that stayed fine. The status page said so, a push message and a webhook
  post came after the second look, and "answers again" came when it was started.
- A service that does not answer is asked once more before it counts, and while one is
  down the control node looks again after three minutes, not ten: the drill showed one
  lost question keeping a service "down" for a look longer than it was.

## 2.108.0 — a status page for everyone, and messages

- **Every service is asked for a page.** After each look at the machines the control
  node asks every service over HTTPS, as a device on the network does. A machine that
  says all its containers run while a service answers nobody is found that way. Home
  lists such a service under what needs a look.
- **The status page**: `https://status.<host>`, without a login, for everyone who may
  reach the node's web pages. Which services work, since when one does not, how many
  machines answer, the update window, the last seven days. No admin page, no address,
  no setting. It also answers while the node's keys are locked.
- **Messages**: by mail, as a push message (ntfy) and to a webhook (an SMS gateway, a
  chat room), when something has been wrong for ten minutes and when it is fine again:
  machines, services, problems a machine reports, and what the control node did by
  itself. `notify:` in the settings for every machine; "Send a test message" on the
  settings page, `kiwi-server notify <fleet> --test` in a terminal. `heartbeat` asks an
  address after every look, so a service outside can say when the network falls silent.
- **Nextcloud survives a power cut** (kiwi-modules 0.39.0): its database lost its
  settings file in a power-cut drill, listened on 127.0.0.1 only, and Nextcloud waited
  for ever with every container "healthy". The settings are put back at the next start.
  Apply the machine to get the fix.

## 2.107.1 — the starter finds itself, and the whole run is tried

- **The starter did not list "This machine".** The control image has no `ip` command,
  so the first-run page on a starter could not tell its own address and offered an
  ordinary machine to install. It reads the kernel's own table now. Found by the first
  whole run.
- **Tried for real** (`tests/drills/starter-vm.sh first-node`): the starter in a virtual
  machine, a new network from its page, the master's install media made on the machine
  and installed on a rented server, the master set up from the page, then "Set it up"
  for this machine. It became the node in under a minute, the starter's key, port 80
  and screen message were gone, it reached the master over the VPN, and after a hard
  reset it came back as the node at its fixed address. A quarter of an hour in all.
- `starter-vm.sh code` puts a checkout's code into the VM's control part, for trying
  what is not released.

## 2.107.0 — the starter's machine becomes the first node

- **"This machine" in the questions.** On a machine the starter stick installed, the
  first-run page lists that machine as the first one at home: it keeps the address the
  router gave it, nothing is installed again, and it carries the control part.
- **"Set it up" without install media.** What an install would have written is put in
  place with the starter key (`kiwi-server adopt` now also takes a machine that runs
  Fedora CoreOS: `--as core@address --key FILE`), then the role runs as a unit of the
  machine itself. When it is in, the starter takes its own things away (its key, port
  80, the message on the screen) and the control page moves to
  `https://control.<name>.<domain>`, on the VPN.
- The starter keeps the fleet where a node's control part keeps it, so the node it
  becomes finds it there. A starter image made before this version keeps it elsewhere:
  make the image again.
- Tested in parts (the takeover script, the questions, the page). **Not done yet**: the
  whole run on one machine with a master. Until then, treat it as untried.
- Tried on the test network: the master's server and the whole home off together. The
  home was back by itself after 7 minutes, the master, restarted and unlocked by the
  control node, after 12.

## 2.106.0 — the app shows the network as a picture

- **The app's overview has the picture too**: "How they are linked" draws the master
  and a line to every other machine, green when the machine answers, grey and broken
  when it does not. A click on a machine opens it. Narrow windows get it as a list.
- Every machine's card says what it is for the others (control node, gateway, keeps
  backups) and shows its processor's load beside memory and disks. A new number on
  top: how old the oldest last backup is, and whose it is.
- `tests/drills/app-preview.sh` shows the app in a browser with a made-up network,
  the same one `page-preview.py` uses (`madeup.py`).

## 2.105.0 — the control page's new look

- **A menu at the side, numbers on top.** On a computer the control page has its menu
  at the side, with how the machines are below it; on a phone a bar at the bottom, the
  rest under "More". Home starts with four numbers: machines on, services running, the
  oldest last backup, devices on the VPN.
- **Every machine as a card**: what it is (control node, gateway, keeps backups), how
  busy its processor is, how full its memory and its fullest disk are, and its first
  services. A machine's own page shows the same as numbers.
- **A picture of the network**: the master, and a line to every other machine, green
  when the machine answers and grey and broken when it does not. Drawn by the node
  itself, as a list on a phone.
- **Light and dark**: the page follows the device, and the moon button switches it.
  Nothing is fetched from elsewhere (no fonts, no scripts), so the page looks the same
  with the Internet down.
- `tests/drills/page-preview.py` shows the page on this computer with made-up
  machines: for looking at a change without a real network.
- The starter stick's test checks its scripts with bash, which they are written in.

## 2.104.0 — the starter stick

- **`kiwi-server build --starter`** makes one install image with no secret and no fleet
  in it: for a USB stick, for people with a phone or a Windows PC and no Linux computer.
  It installs to the one blank disk it finds, takes its address from the router,
  answers to `kiwi.local`, and shows on its screen where to open its first-run page:
  the address, a setup code and a QR code.
- **It asks before it erases.** A disk that holds something (the stick says what:
  Windows, Linux, macOS, data) is erased only after a yes: `ERASE` typed at the machine,
  or one button on a small page at `kiwi.local`. Several disks, or a disk under 16 GB:
  nothing is installed. A machine that is installed already is started, not installed
  again, also with the stick left in.
- Tried in virtual machines (`tests/drills/starter-vm.sh`): a blank disk, the same
  machine with the stick left in, two disks, a small disk, a disk with a Windows layout
  answered by the button and by typing. Not tried: real hardware, Secure Boot, and
  `kiwi.local` from another device on a real network.
- A control node whose copy is damaged, or that was installed anew, no longer knows the
  computers that sync with it: `control push` says how to bring this computer's copy
  there over SSH, and so does the node's page.
- kiwi-stack 0.9.7: a machine forces what an apply wrote to its disk.
- Not yet: the stick's machine as the network's first node by one button, and the
  sign-in at the hoster on the page ([design](docs/design/starter.md)).

## 2.103.0 — a power cut right after a change

- **The network's files survive a power cut in the moment they are written.** Found by
  the power-cut drill: a minute after a push to the control node the power went out, and
  when the node was back its whole copy of the network was there as empty files (the
  encrypted store, the fleet file, the federation file, the recipients, the salt). The
  node could not be opened, by its password or by its ring. Nothing forced the new files
  to the disk before they took their names. Every file kiwi-server writes is now forced
  to the disk first, and its folder after: the store, the fleet file, what a push or a
  sync brings, the state files. Update the control node (`apply <its machine> --update`).
- A control node whose copy is damaged says so on its login page, with what to do,
  instead of a lock that no password opens. `/healthz` carries `damaged`.
- The power-cut drill waits for the control node to open by itself (it asks its ring
  every half minute).
- Tried on the test home with a second machine that starts without a ring (a ring on
  medlar besides lime) and a second ring for every encrypted machine: with lime's ring
  away, all four machines were back by themselves in under three minutes.

## 2.102.0 — who starts whom after a power cut

- **"If something breaks" says what a power cut would do.** After a power cut every
  machine starts at once, and a machine whose disk opens through a ring waits for the
  machine with the ring. The report now follows that chain: it names machines that wait
  for each other and would stay locked, and the one machine everything hangs on ("every
  machine comes back by itself, as long as lime starts too. If it is off or broken then,
  lychee, papaya and quince stay locked").
- Tried on the test home, both ways: with every machine, all five were back by
  themselves in three minutes; with the one machine's ring away that needs no ring
  itself, the three encrypted machines stayed locked, and were up 11, 32 and 52 seconds
  after it was back.
- **Save its data first.** A machine that still answers and is installed anew on purpose
  gets back what its last nightly backup holds. "This machine is lost or was replaced"
  now starts with "Save its data now" (page and app) when the machine has backups and
  still answers.

## 2.101.0 — a power cut

- **`tests/drills/power-cut.py`** cuts the power of a whole home: every machine off in
  the same moment, without a clean shutdown, and on again together. On the test home
  (five machines, three with encrypted disks whose rings are on each other) four were
  back by themselves within two minutes, in the right order: the board without disk
  encryption first, then the machine its ring opens, then the one that machine's ring
  opens. The control node opened by itself.
- **The unlock at boot gives a silent ring seconds, not minutes.** Its request to a ring
  had no time limit: a ring machine that was still starting and swallowed the request
  held the unlock up for 133 seconds a round. Measured on a real machine: now it asks
  again every six seconds and was up seven seconds after its rings answered. Debian and
  uCore; from the next boot after an apply.
- The hardware watchdog is active before the disk is open too (uCore): a machine that
  hangs while it waits at boot is reset.
- [docs/design/starter.md](docs/design/starter.md): a network from a phone. One image
  for a USB stick with no secret in it, the first-run page in the phone's browser.

## 2.100.1 — an apply waits for the system's own update check

- On uCore an apply failed with "You can cancel the current transaction with
  `rpm-ostree cancel`" when the system's automatic update check was at work, as it is
  on a machine that was just installed. The step that prepares SSH for the unlock at
  boot now waits for it, ten minutes at most. Nothing on the machine was wrong; the
  apply only said so.

## 2.100.0 — a restart does not take a machine away

Found in one night, with a machine being installed anew while the others ran:

- **No restart for updates while the unlock rings do not answer.** A machine whose
  disk opens through rings asks them before it restarts in the update window. When too
  few answer, it stays up and tries again in the next window. Before, a machine
  restarted for a kernel update while the machine with its only ring was off, and
  waited locked until someone typed its key. Comes with the next apply
  (`/usr/local/sbin/kiwi-rings-answer`, asked by both update reboot units).
- **A hardware watchdog**, where the machine has one: a machine that hangs is reset
  after a minute, one that hangs in a restart after ten. Before, a machine hung in its
  update restart for 39 minutes, with SSH and its services already stopped, until
  someone reset it. `watchdog: false` switches it off; "Hardware watchdog" in the app
  and on the page.
- Proven the same night: a machine installed anew from its media (papaya: encrypted
  system disk opened by two rings, its data disk mounted from the fleet file) came back
  with its services, its logins, its unlock ring's keys and its control node, from the
  backups on another machine. What it lost is what changed since its last nightly
  backup.

## 2.99.0 — a second disk for the data

- **`mounts:`** in a machine's settings ("Data disks" in the app and on the page): a
  second disk and where it goes, like `LABEL=data /mnt/data`. It is mounted at every
  apply, before the services start, and at every boot, and never erased. Until now such
  a disk was mounted by hand after an install, which a machine installed anew did not
  survive without a person.
- `kiwi-server disks <fleet> <machine>` lists a machine's disks and gives the line for
  one that holds data and is not mounted.
- An apply stops when a data disk is not there, instead of letting the services write
  into an empty folder on the system disk.
- A new, empty disk gets a filesystem when its entry asks for one (`xfs`, `ext4`), and
  only when the disk has nothing on it.
- Proven on the test network: papaya installed anew from its media with an encrypted
  system disk (opened by the rings on two other machines, twice, with nobody there),
  its data disk mounted by this setting.

## 2.98.0 — admin pages, and every app

- **Admin pages are a class of their own.** The control page, Portainer, Pi-hole, the
  VPN's device page, the backup server and the cache are the network's controls, not
  apps (kiwi-modules 0.38.0 marks them). A group of the VPN opens them only with its
  admin switch on, or when one is named for it; a linked network only when one is named.
  Until now "everything" and "every node" included them without saying so, and a linked
  network that was given a whole machine got its control page with it.
  `kiwi-server access` lists the admin pages of your network. Apply the machines.
- **Every app**: a new level, `apps`. The web pages of every node and nothing else of
  them: no SSH, no other port, no admin pages. A new network has a group `family` with
  it, for the people of the house.
- "Who may reach what" on the control page and in the app: "Every app" beside
  "Everything", the admin pages of a machine set apart from its apps, and a new group
  starts with nothing, every app, or everything.
- The access drill knows the admin pages and the apps level.
- Fixed: a value changed in the fleet file kept the comments only for some layouts; a
  block of plain words (a machine's `unlock:`) made it write the whole file anew.

## 2.97.1 — a control node that is older says so

- `kiwi-server control push` says when the control node runs an older version than this
  computer, and how to update it. An older control node does not know a part that came
  since, and its page then calls a machine's settings wrong ("unknown module 'onion'")
  though nothing is wrong with them. Seen on the test network.
- Taking away a machine's last hidden service takes the `onion` part off the machine
  too: it does not run Tor for nothing.
- The hidden-service drill asks through a Tor client of its own on the master, with a
  key and with none. Run for real with Forgejo (`git.medlar`): the page opens through
  Tor, another site's name on the address gets nothing.

## 2.97.0 — git hosting, and pictures of what a network can be

- kiwi-modules 0.37.0: a new part `git` for a node: Forgejo at `git.<machine>`, its
  admin made at the first start (the login is in `kiwi-server logins`), sign-up off, git
  over SSH on port 2223. Add `git` to a node's parts. As a hidden service
  (`kiwi-server onion <fleet> git.papaya`) strangers can read and clone what you make
  public, without your VPN.
- **[Example setups](docs/examples.md)**: seven diagrams with their tables: the smallest
  network, a home with a gateway, two homes, who may reach what, two linked networks, a
  service for strangers, and what happens when something breaks. Then the parts, what
  runs by itself, and who can reach what, each with the technical name behind it. The
  diagrams are SVG in `docs/images/`, for the docs, the website and print.
- The logins drill tries Forgejo's login; the hidden-service drill waits for a service
  that was just made or changed to be found.

## 2.96.2 — a hidden service on a real machine

- kiwi-modules 0.36.1: with a hidden service the machine's web server did not start. A
  `.onion` name is longer than nginx's table of names takes by default. Found on the
  first real machine; apply a machine that has a hidden service.
- `tests/drills/onion.py` tries a hidden service for real, and did on the test network:
  the machine's Tor shares the VPN client's network and leaves at the master's exit, not
  through the machine's own connection; the address opens through Tor and another site's
  name on it gets nothing; limited to a named person it opens with that person's key and
  cannot be found without one.

## 2.96.1 — connect does not hang, the app can stop a task

- `kiwi-server connect` (and "Connect this computer…" in the app) waited for minutes
  when the master was off, and could not be ended: the system's resolver waits for a DNS
  server that is not there. It now gives the master 15 seconds, then says that the
  computer is connected as soon as the master answers.
- The app has a Stop button beside the output button while a task runs. One press ends
  the command and what it started; a second press ends it hard.

## 2.96.0 — hidden services

- **`kiwi-server onion <fleet> git.papaya`** makes one service of a machine a Tor hidden
  service: an address that anyone opens with Tor Browser, for people who are not on your
  VPN. `--client anna` limits it to named people and prints the key anna types;
  `--show anna` prints it again; `--remove` takes a name or the service away;
  `kiwi-server onion <fleet>` lists them with their addresses.
- **Tor never leaves through a home connection.** A node's Tor shares its VPN client's
  network: it goes to the master and leaves there, through the master's VPN exit or,
  when it has none, from the master's own address (kiwi-modules 0.36.0, module `onion`).
- The addresses and the keys derive from the fleet's seed: known before the machine is
  set up, kept by a machine installed anew. A person's private key never goes to a
  machine.
- On the control page under "Who may reach what" and in the app's dialog of that name:
  a tick per service, names for the people, a person's key shown on asking (noted in
  Activity). `kiwi-server access` lists the hidden services beside the groups.
- A change of one value in the fleet file (`access`, `onion`) keeps the file's comments.
- The control node looks again after two minutes while a machine is gone, instead of
  after ten: a master that hangs is restarted sooner.
- [docs/design/onion.md](docs/design/onion.md): the design, and what comes next (a
  switch that sends any service's traffic through the VPN, as the download station's
  already goes).

## 2.95.0 — if something breaks

- **`kiwi-server recovery <fleet>`** says, before anything breaks, whether the network
  could be brought back: is there a copy of the network and how old is it, does every
  machine with data save it to another machine, does a disk still open when one machine
  is lost, does the fleet keep the master's VPN state, who can open the network's keys,
  and what happens when the master stops answering. Gaps come first, each with what to
  do. Then the cases, with this network's names: a service's data is wrong, a machine is
  dead, the master is dead, a phone or a computer is lost, the control node is gone, a
  whole home is gone.
- **"If something breaks"** on the control page (from Home and Help) and in the app's
  menu shows the same report, with buttons to the place for each case.
- **"This machine is lost or was replaced"** on a set-up machine's page and in its menu
  in the app: its install media and its set-up again, under the same name. A machine
  with backups brings its data back by itself afterwards.
- `backup` notes where and when the network's copy was stored, so the report can say.
- **A master with an encrypted disk comes back by itself.** After a restart it waits at
  boot for its unlock ring, which lives at home. The control node now forwards the ring
  when it sees the machine waiting, at most six times a day (`recovery: { unlock: false }`
  switches it off; Settings, "Open a disk that waits at boot"). Together with 2.93.0's
  restart, a master that hangs is switched off and on, opened and running again with
  nobody there.
- `kiwi-server gone` is the new name of 2.93.0's `recover` (a look at machines that do
  not answer); `recover` still works. It was one letter from `recovery`.
- Fixed: the control page could read a file of the last look while it was being written,
  and answer with an error once in a while.
- New page: [docs/recovery.md](docs/recovery.md), "When something breaks".

## 2.94.0 — who may reach what

- **`kiwi-server access <fleet>`** lists every group of the VPN and every linked network
  with what it may reach, and changes it: `access <fleet> guests cloud.papaya
  paperless.papaya`. A group or a linked network is given `all`, `nodes`, a machine
  (`papaya`), one service (`cloud.papaya`: its web address only), one port (`papaya:22`)
  or `nothing`. `--add` and `--remove` change single entries, `--new` makes a group,
  `--internet`, `--peers` and `--admin` set the rest. The same words for both, so a
  partner network's `share` is set here too.
- **"Who may reach what"** on the control page (from Home) and in the app's menu: a
  tick per machine and service for every group and linked network, and a new group by
  its name.
- kiwi-modules 0.35.1 enforces it in two places. The master's firewall lets through what
  is given and drops the rest. A node that a group reaches for single services refuses
  that group its other names in its own web server: all services of a node share one
  address and port.
- The change goes into the fleet file's `vpn-server.groups`; the other lines and their
  comments stay. It reaches the machines with the next apply, and the command says
  which machines.
- `tests/drills/access.py` tries the rules with a real VPN client per group, one outside
  every group and one in a linked network: every machine's SSH port, every service's
  page, the admin page, another device and the Internet.
- **Found by that drill and closed:** a group or a linked network that was given one
  service of a node could also open the login of the control page on that node. The
  control page has an allow list of its own, and nginx then ignored the lines that shut
  others out. Apply the node that runs your control page.

## 2.93.0 — the control node restarts a master that is gone

- **A machine that does not answer** is named on the control page's Home, with how long
  it has been gone. `recovery:` in the fleet's defaults (page and app: Settings, "When
  a machine is gone") says what may be done without a person:
  `master: { after: 15, do: restart }` lets the control node switch a master that has
  been gone for 15 minutes off and on at its provider. Nothing on the server is
  touched. The default stays `tell`.
- It holds back when it restarted the same machine within the hour, three times within
  a day, or when the provider does not answer (then the control node is the one that
  is cut off). Every restart is in Activity.
- `kiwi-server recover <fleet> [--dry-run]` does one such look by hand;
  `kiwi-server vps restart <fleet> <host>` is the power cycle alone.
- [docs/design/recovery.md](docs/design/recovery.md): what runs by itself today and
  what is planned, from a dead service to a home that is gone, and the emergency
  channel over Tor.

## 2.92.0 — a clean boot for a machine with its own ad blocker; the app catches up

- kiwi-stack 0.9.6: a machine that runs Pi-hole asked it for every name, also at boot,
  when it was not up yet. The time service could not find its servers, the stack waited
  90 seconds for the clock, and `status` showed "failed units: chrony-wait.service" on a
  machine with no problem (seen on papaya). The machine now asks its own Pi-hole only
  while the stack runs, and the wait for the clock ends without counting as a failure.
  Apply the machines once.
- The app, as the control page has it:
  - "Preview what Apply would change" in a machine's menu (`plan`).
  - "Update everything…" in the main menu (`apply --update`, the control node last).
  - "Add a phone or laptop…" lists the devices on the VPN, each with "Show its code"
    and "Remove".
  - "Save a copy of the network…" asks for no passphrase where the keys are protected:
    the recovery key opens the copy. "Restore a network from a copy…" takes the
    recovery key or, for an older copy, its passphrase.

## 2.91.3 — connect tells the browsers, and only them

- `kiwi-server connect` put the network's certificate authority into every Flatpak app
  that keeps a certificate store, Steam included. It now tells the browsers only:
  Firefox and LibreWolf profiles, Chromium's own store, and the Flatpak browsers of the
  Chromium kind by name (Brave, Chromium, Chrome, Edge, Vivaldi, ungoogled Chromium,
  Opera).

## 2.91.2 — linked networks on the page; every login tried for real

- **"Linked networks"** on the control page (from Home): per partner what is shared
  with it, who of it may come, and the two switches for leaving to the Internet
  through it or letting it out through this network. A change that makes no sense
  (two exits, out through each other) is refused and the file stays as it was.
- `tests/drills/logins.py`: every login `kiwi-server logins` names, tried through the
  service's own API from a device on the network. On the test network, from the dev
  VM: 15 of 15 in (wg-easy, Pi-hole, Transmission, JDownloader, Portainer, SFTP,
  Nextcloud, OpenCloud, Paperless).

## 2.91.1 — "Back up the network now" has somewhere to go

- `kiwi-server backup <fleet>` without a place named (no host given, `backup.hosts`
  empty, which is how a new network starts) sends the copy to every machine that is set
  up. Before, it stopped with "nowhere to back up to", and so did the app's "Back up
  the network now".

## 2.91.0 — a network leaves through its partner over the link they have

- **`kiwi-server federate A B --exit`**: network A leaves to the internet through
  network B (multi-hop), over the federation link that is there. `exit: true` for the
  partner in A's `federation.yaml`, `internet: true` in B's (kiwi-modules 0.34.0). The
  earlier plan made A's master a client of B's VPN server: a VPN client container, a
  second tunnel and a login there. None of that is needed now. B sees A's master only,
  A gets out to the internet only, and with the link down A's devices have no internet
  instead of falling back. `--no-exit` puts it back; `validate` says which way a
  network leaves. docs/network.md, Leave to the Internet through a partner.
- The app's Federation dialog has the two switches per partner: "Leave to the Internet
  through it" and "It may leave to the Internet through this network".
- `kiwi-server backup <fleet> <machine>` reaches the machine where it answers from this
  computer. It used its name, which resolves on the VPN only, so a computer that is not
  on the VPN could not send the network's copy anywhere.
- `connect` stops when a device of this computer's name exists and the computer has no
  connection yet: two computers sharing one device cut each other off. `--existing`
  when it is this computer, `--name` for another one.
- The multi-hop drill knows both ways.

## 2.90.1 — a gateway says how the home uses it

- The logins of a machine with the gateway (or only the ad blocker) and a fixed address
  end with how devices at home use it: which address to set as DNS server and gateway.
  In `kiwi-server logins`, the app's "Logins…" and the page's "Logins" card.

## 2.90.0 — a machine leaves for good; using your network

- **`kiwi-server remove <fleet> <machine>`**: off the VPN (its key stops working), its
  keys and files on this computer gone, its block out of the fleet file with the
  comments of the others kept. It names who still counts on the machine (a backup
  server that lists it, a disk it helps unlock) and refuses the last master of other
  machines. The app's "Remove" does this now, where it only edited the file and left
  the machine its place on the VPN; the page has "Remove this machine".
- **docs/using.md, "Using your network"**: your devices onto the network, opening a
  service and its login, keeping it well.
- kiwi-modules 0.33.2: an empty blocklist database left by a first start is made anew.

## 2.89.1 — the ad blocker blocks

- kiwi-modules 0.33.1: no Pi-hole of the test network had ever loaded its blocklist.
  Pi-hole fetches it when its container starts, before it can resolve a name itself,
  and on a machine that resolves through that Pi-hole the fetch failed for good. A
  timer now looks at the list after every start and once an hour and fetches an empty
  one again. Apply the machines once.

## 2.89.0 — the app leads with what you came for

- **A machine's page starts with "Open a service"**: each service by what it is
  (Files (Nextcloud), Ad blocker (Pi-hole)…), opened with a click, and "Logins…" right
  there. The machine's inner life (backups, kernel, network) follows.
- **"This computer is not on your network yet"** on the overview, with a Connect
  button, when the network's services do not open from the computer the app runs on.
- The status dots use the solid colours: the lighter ones are mixed at run time, and
  one renderer showed the green of "All good" as red.
- `connect` over SSH says why NetworkManager refuses, and where to run it.

## 2.88.0 — the logins of your services, where you look for them

Opening a service led to a login page and nothing said what to type: the passwords are
made from the network's seed, and only a YAML dump showed them.

- **`kiwi-server logins <fleet> [machine…]`**: every service of a machine with its
  address, user name and password, and a note where there is something to know (Immich:
  the first person to open it makes the admin account).
- **On the page**: a machine's page has a "Logins" card. A password is fetched when
  "Show password" is pressed, never part of the page itself, and Activity notes that
  logins were shown, not which.
- **In the app**: "Logins…" on a machine, with reveal and copy.
- Modules say how to log in to them (kiwi-modules 0.33.0, `logins:` in `module.yaml`).

## 2.87.0 — this computer on the network; a board that does real work

An Odroid N2+ became the home's ad blocker and VPN gateway, and the computer the
network is run from got a way in. What that took:

- **`kiwi-server connect <fleet>`** (the app: "Connect this computer…"): this computer
  as a device of the network, with a NetworkManager connection that carries only the
  network and asks its DNS only for the network's names, and the network's
  certificates trusted in the user's browsers. docs/network.md, This computer on the
  network.
- **A machine's address reaches a board.** After an apply the machine is asked what
  address it has; a board on the router's address takes the fixed one from the fleet
  file by itself and falls back when it does not work (kiwi-stack 0.9.x,
  `kiwi-stack address`).
- **The gateway cannot leak any more** (kiwi-modules 0.32.3): a kill switch drops what
  a LAN client sends unless it leaves through the VPN client, and the gateway's unit
  now watches its rule and routes and puts them back. On the Odroid, systemd-networkd
  had dropped the rule and every client went out around the VPN; a v1 gateway needed
  restarts by hand for the same thing. kiwi-stack 0.9.4 also tells systemd-networkd to
  leave the stack's routes and rules alone.
- kiwi-stack 0.9.0 to 0.9.4, found on the same board: the dns module added to a running
  stack starts (podman's resolver let go of port 53 only after a full restart);
  `iptables` is installed where Armbian has nft only; Armbian's own package source no
  longer goes through the LAN's cache, which refused it; `verify` names a container
  whose address the router's DHCP routes elsewhere.
- The toolchain image carries `certutil` (for the browsers' certificate stores):
  `kiwi-server toolchain build` once.

## 2.86.0 — the recovery key brings the network back

Until now nothing a wizard-made network could do saved the network itself: the copy was
encrypted with a passphrase no wizard asked for, "Save it now" failed, and the recovery
key shown at the first run opened nothing once the one computer was lost.

- **The network's copy is the encrypted store plus the fleet file** (design/control-plane.md,
  The secret store): `kiwi-server backup` makes `fleet-<name>-<time>.tar` with
  `secrets.age`, the fleet file encrypted for the same keys, and a manifest. No
  passphrase. A fleet without a store keeps the old `.tar.enc`.
- **`kiwi-server restore <copy>`** asks for the recovery key (`--recovery-file`,
  `KIWI_RECOVERY_KEY`), recreates the folder and gives this computer its own way to
  open the store.
- **On the page**: "Save it now" works for a network made on the page; "Fetch a copy"
  on Backups downloads one; a machine with nothing on it offers "I already have a
  network: bring it back from a copy" (the copy, the recovery key, the setup code, a
  new password).
- The setup code of a fresh page now reaches `podman logs` at once (it sat in a
  buffer), and unpacking a store refuses entries that would write through a link.
- A copy is not signed: someone who can replace the file on a machine could hand back
  another network. Compare the machines' names after a restore (ROADMAP, problem 21).

## 2.85.0 — the page brings data back and unlocks a waiting disk

- **"Bring something back"** on the Backups page, per machine: every part's snapshots
  (when, and which backup machine keeps them), one button to put a part back as it was
  then, one for everything to the newest. It says that what is there now is replaced.
- **"Unlock it"** on the page of a machine whose encrypted disk waits after a restart.
- The page's help on getting things back no longer sends people to the app.

## 2.84.0 — phones and laptops get a tunnel that fits every network

- **A device's config says `MTU = 1280`.** It used to carry the master's `wg_mtu`,
  measured for the home line (1376 here). On a path that carries less (mobile data,
  a tunnel inside a tunnel) pages opened and every upload hung, with no error anywhere.
  `kiwi-server enroll` and the page's "Add a phone or laptop" now write 1280 for a
  device; `enroll --mtu N` sets another size; a machine keeps `wg_mtu`.
  A device made before: `kiwi-server enroll <fleet> <name> --existing --qr` and scan
  it again. docs/network.md, Phones and laptops.
- Found by the users drill: two of three synthetic users, behind a path that carries
  1344, could not upload 30 kB to any machine while 1 kB went through. The drill now
  says which answer failed and for whom (`000/curl28` is a timeout).

## 2.83.0 — settings are changed on the page

- **"Settings" on a machine's page and "Settings for every machine" on Home.** The
  fields the app shows: the machine, its network, updates, what it does (the preset and
  its parts), and every setting of each part. Empty means "as for every machine", and
  the page says what that is. Only what was changed is written.
- A change is checked (`validate`) before it is kept: a mistake it would bring is said
  in plain words and the fleet file stays as it was. Then "Apply" brings it to the
  machine.
- A secret is never shown: its field is empty, typing replaces it, a tick removes it.
- One list of fields for the app and the page (`lib/kiwiserver/form.py`, published as
  `base` in `kiwi-server roles --porcelain`); a test keeps the app's copy the same
  until the app reads it from there.
- Not on the page yet: the VPN groups as a list editor (a text box for now), choosing a
  file, the control node's own unlock ring, removing a machine.

## 2.82.0 — machines are added, installed and set up from the page

- **"Still to set up" on the control page**: every machine that is not running yet, the
  master first, with its next step as one button: make its install media, fetch them,
  install it at the provider, give it its place on the VPN, set it up. The page's
  counterpart of `kiwi-server next` and of the app's buttons.
- **Install media from the page.** Made in memory (they hold the machine's keys, and
  nothing of the network rests on a control node's disk in the clear), fetched by
  someone who is logged in, gone after a restart and once the machine is set up.
  kiwi-modules 0.32.2 gives the control module 2048 MiB for that (`ram_mb`, a limit).
- **"Add a machine at home"** on Home: what it does, its address, name and system.
- **A forgotten password**: the login page takes the recovery key and a new password.
- A task that waits for a sign-in at a hoster shows the page to open as a link.
- Fixed: a command that wrote the fleet file on a control node (it is a link into
  memory there) left a plain copy on the disk beside the link. Files behind a link are
  written where the link points (kiwi-modules 0.32.2).
- `next <fleet> <host> --yes` without a terminal ends with an error when the machine
  does not answer, instead of printing the steps for a person and saying it went well.
- Home is quiet until the first machine runs: no checking loop, no service tiles.

## 2.81.0 — a network can be started from a machine's page

- **The first run on the control page.** A machine with nothing on it (`serve --wait`,
  no store, no fleet file) shows the questionnaire of `kiwi-server init`: the same
  questions as the terminal and the app, checked where they are asked, machines at home
  added with a button. It asks for a setup code that `serve` prints (the container's
  log), so the first person to open the page is not the owner by accident, and for a
  password. The network is made in memory and reaches the disk encrypted only; the
  recovery key is shown once. docs/control.md, Start a network from the page.
- The page takes time zone and language from the browser and the home network from the
  address it was opened at, when the machine (a container) cannot tell.
- `notes/REVIEW-page-parity.md`: what the app can do and the page cannot yet, and the
  other way round. Next: adding and installing machines from the page, then settings.

## 2.80.2 — system updates work behind the LAN's image cache

- kiwi-stack 0.8.3: a uCore machine that fetches its images through the LAN's cache (the
  cache module on a node at home) never got a system update. The update checks the system
  image's signature where it fetches it, and the cache counted as a place without
  signatures; `status` showed `failed units: rpm-ostreed-automatic.service`. Apply the
  machines once: the cache is then named as a place that carries signatures.
  Found by a two-hour soak after the drills (quince, papaya).

## 2.80.1 — a master whose SSH port moved is found from a computer off the VPN

- After `admin.ssh_port` moved a machine's sshd, a computer that does not resolve the
  VPN's names lost it: `status` and `watch` said "unreachable" although its address was
  on record. ssh keeps no separate line for the new port, and the lookup wanted one.
  Found when a RAM master was put back on a spare server.
- `watch` puts a RAM master's own key on record for its addresses before each look,
  so a computer that never built the image finds the booted, blank machine.

## 2.80.0 — the drills of the first run, backups and the gateway; what they found

Four drills on real machines, kept in `tests/drills/`, and the fixes for what they met.

- **`kiwi-server next` installs a master at a provider by itself**: it signs in when
  needed, asks once ("everything on that server is erased"), uploads, installs and
  switches the server on. Without a terminal it wants `--yes`.
- **A backup server with a new client is named.** A machine added to
  `backup-server.clients` was refused (401) until the server had its role again, and
  nothing said so. `apply` now warns with the command, and `next` does it.
- **kiwi-stack 0.8.2**: a first apply on a fresh Debian waits for apt's lists lock
  (the system's own first update held it and the apply failed).
- Drills (each prints PASS or FAIL per check; results of 13 November 2026):
  `master-vps.sh` (a master from wizard answers on a spare server at the provider:
  build, install, set up, a phone enrolled), `first-run-vm.sh` (a machine from an empty
  disk, CoreOS with unlock rings and Debian; restarts with the rings up, one off, all
  off), `regenerate-vm.sh` (a file restored from a snapshot; the machine wiped and
  installed anew brings its data back by itself), `uplink-change.sh` (a client behind
  the gateway: nothing leaks while the home's connection is gone, back 0 s after 90 s
  without it; with the old path dead for good the gateway came back from a new port
  by itself after 41 s, nothing restarted).

## 2.79.0 — the rest of the first run: the server from a list, a reinstalled machine

The three items the first-run review had left open.

- **Hosters are providers.** `providers.py` is a small registry; netcup is its first entry,
  and another hoster is one class there (how to sign in, how to list the account's
  servers, where its token rests). The wizard, the commands and the fleet file
  (`vps: { provider, server }`) speak of the provider.
- **The master's address is picked, not typed**, when it runs at a provider: sign in from
  the wizard (the terminal prints the page, the app opens it), pick the server from the
  list. The login becomes the network's own. Typing the address still works.
- **A machine that was installed anew** shows another SSH key than the one remembered.
  A first setup (the app's, and `next`) forgets the older key by itself;
  `kiwi-server next <fleet> <host>` takes a named machine although it was set up before;
  the app asks "I installed it anew" or stops; `apply --ssh … --new-host-key` by hand.
- **No card name needed** for a fixed address together with disk unlock: the boot-time
  setting applies to the machine's wired card. `network.interface` is for a machine with
  several.

## 2.78.1 — a locked machine is told what really opens it

Reboot tests on an encrypted uCore node with two rings (either one is enough): with both
up and with one off it came back by itself; with both off it waited, and opened by itself
ten seconds after one ring was back.

- `status` said "kiwi-server unlock" for such a machine, and that command could only
  answer that there is nothing to forward. Both now say which machines serve its rings,
  that it opens by itself when one of them is back, and where its key for the console is.

## 2.78.0 — the first run, for someone who has never done this

Both wizards were run from an empty home as a beginner would (notes/REVIEW-first-run.md
lists what that showed). The questionnaire is still one definition for the terminal and
the app; it now asks three things instead of fourteen.

- It opens with what you need (a master, a machine at home, a USB stick, an hour) and
  what it found on this computer. Then: where the master runs, its address on the
  Internet, what the machine at home does. Names, the system, the disk, the name ending
  and the key have answers that work and sit under **More settings** (`init --all`).
- It looks before it suggests: a home address that does not answer a ping and is not in
  the neighbour table, the language from this computer.
- `disk: auto`, the new default: the install media take the machine's one disk and stop,
  with the disks listed, when there are several. Nobody has to know `/dev/nvme0n1`
  before the install.
- Every answer is checked where it is asked, by one check for both (`init --check`): an
  address inside a home network is not a master's address, a machine cannot have the
  router's address. The terminal asks again; the app does not go on.
- A machine at home starts as the one that keeps files and passwords, not as the gateway
  that takes over the home's DNS and DHCP.
- The keys are always encrypted (no question), and the terminal waits until the recovery
  key is written down.
- `kiwi-server init` writes into `~/kiwi`, says so without a terminal instead of writing
  the example, and ends with one command instead of ten.
- `kiwi-server next <fleet>`: the terminal's guide. It does the next step for the next
  machine, the master first, and says what a person has to do where one must (it names
  the USB stick that is plugged in).
- `validate` calls a machine that is not on the VPN yet a step to do, not an error.
- The install that follows, found by installing a VM from such a network:
  - An apply waits until a fresh uCore machine has finished its switch from Fedora CoreOS
    (two steps, a restart each); before, it was cut off by the restart.
  - Both switch steps retry: one failure used to leave the machine on the unverified image
    for good.
  - An encrypted machine with a fixed address resolved no name after booting: the
    connection made for unlocking at boot stays, and it had no DNS servers. It carries them
    now.
- The master is called the master everywhere; "hub" stays the word for hub software.

## 2.77.2 — the app has "When the install is done"

- A machine's settings in the app have **When the install is done**: power off (the
  default: pull the stick, switch it on) or reboot (a virtual machine, or a disk that comes
  first in the boot order). The setting `install.on_done` existed, the app did not show it.
- The guide's install step says what to wait for by that setting.

## 2.77.1 — the list says whose turn it is

- `kiwi-server rotate <fleet>` names the admin logins of the services apart from the other
  secrets that keep their value: an admin password is the owner's to change in the service
  itself (it was only the first password, and may have been changed since).
- kiwi-modules 0.32.1 and kiwi-stack 0.8.1: no change to what they do, both have a
  `docs/` folder now.

## 2.77.0 — Nextcloud's database password changes with the seed

kiwi-modules 0.32.0.

- A secret can have several steps that change it where it lives; `rotate seed` runs them
  in order, each in its container, and the secret counts as changed when all worked.
- Nextcloud's database password: `config.php` through occ, then the two roles in its
  Postgres. Its containers then restart with the new value.

## 2.76.1 — the app protects the keys itself

Save a copy and Restore were run the way the app runs them: both work, with and without a
store. What they showed:

- A restored network had its keys as plain files, and the app only said so in a tooltip
  with a command. Now the overview has a step **Protect your network's keys** with a
  button, the app does it by itself right after a restore, and the recovery key is shown
  once with a button to copy it. The foot's button says **Protect** as well.
- A wrong passphrase said so with a line of OpenSSL's own words after it.

## 2.76.0 — two sides that both changed become one copy

Found with the key rotation: the control node learned a host key while this computer made
new keys, and the only way on was `--force`.

- `control push` and `control pull`, over the control node's API and through a synced
  folder: when both sides changed since they last agreed, each file is taken from the side
  that changed it, the host keys of both are kept, and the result goes to the other side.
  Only a file that changed on both sides stops it, by name.
- What both sides held at the last sync is kept as `control/base.age`, encrypted for the
  store's keys.
- The app: a push that merged shows what came; when both changed the same thing it asks
  which computer's change counts, instead of a line about `--force`.

## 2.75.1 — the backup server password follows the seed

kiwi-modules 0.31.1.

- backup: the password a machine signs in with at its backup servers follows a new seed
  (the machine reads it at every backup, the servers keep a hash of the same value).
  Between the two applies of one `rotate seed` that machine's backups to that server are
  refused; when the run is through, both sides agree again.
- A secret that an older release pinned because it could not change it yet loses its pin
  at the next `rotate seed`, once its module says it can follow.

## 2.75.0 — database passwords change with the seed: Immich and Paperless

kiwi-modules 0.31.0.

- A module can say how a generated secret is changed where it lives (`rotate: { in, run }`).
  `kiwi-server rotate <fleet> seed` runs that on the machine before its apply: the new
  value goes in on stdin, and only when the command worked does the pin go and the files
  follow. One that does not work keeps its value; the next rotation tries again.
- First: the database passwords of Immich and Paperless. A password written in the fleet
  file by hand is left alone.

## 2.74.2 — the app's home-server setup, run for real

The dialog **A home server that looks after it…** was run on a real machine for the first
time (a copy of the test fleet, lychee as the server): all four steps work, the server
holds only encrypted files and waits for the first login.

- It crashed when it had finished: the closing text had two blanks and one value.
- The choices for "After a power cut" were cut off before the machine's name, and a machine
  was offered its own ring (which was then silently not used). Now "papaya opens it", and
  a machine's own rings are not offered for it.

## 2.74.1 — rotation, after clicking through the page

- The app's **A computer was lost or stolen…** offers both steps: the keys and the secrets.
- `kiwi-server apply --update`: after the apply, the containers a newer image came for
  restart (`kiwi-stack update`). The page's **Update everything** does that now: an apply
  alone fetched newer images and left the old ones running (found: the control node
  stayed on its old version).
- The page: a rotation that leaves machines waiting no longer reads as "did not work", and
  its task leads back to Computers; the password change is confirmed at the top of the
  page, where it is seen; the hint for a machine that is gone names the **Leave out** button.

## 2.74.0 — a new seed: the secrets inside the services

design/controllers.md, step 3, second part. kiwi-modules 0.30.1, kiwi-stack 0.8.0.

- `kiwi-server rotate <fleet> seed`: a new seed, then every machine is applied. The secrets
  that containers read at every start follow it (ten kinds: Nextcloud's Redis, OnlyOffice,
  Imaginary, whiteboard and Talk-internal secrets, Pi-hole's and wg-easy's admin password,
  Paperless's session key, the sftp and downloader passwords) and those containers
  restart.
- Every other generated secret (database and admin passwords, the backup passwords, Talk's
  TURN and signaling secrets, the federation secret) is pinned to the value it has, in
  `secrets/pins.json`, before the seed changes: nothing a database knows changes under it.
- A machine takes a changed seed only from a bundle that names the seed it runs
  (`KS_SEED_FROM`); any other changed seed is refused as before. The old seed stays as
  `secrets/seed.old` until every machine has changed.
- The control page, **Computers**: **Replace the secrets**, with **Leave NAME out**.
  `kiwi-server rotate <fleet>` counts what follows the seed and names what stays.

## 2.73.1 — rotate: machines outside the fleet, leaving one out

Found on the test network right after 2.73.0.

- A machine outside the fleet that had the fleet's key by hand (a desktop VM here) was locked
  out by `rotate ssh`: the list, the command's last line, the page and the docs now say that
  such machines need the new public key.
- The control page offers **Leave NAME out** for each machine that still waits (a machine
  that is gone, or will be installed anew); the command's message names `--waive`.

## 2.73.0 — a computer was lost: new SSH keys, a new control password

design/controllers.md, step 3, first part: what a removed computer knew can be replaced.

- `kiwi-server rotate <fleet>` lists what a computer that managed the network could read,
  when it was last replaced and how.
- `kiwi-server rotate <fleet> ssh [hosts…]`: a new admin SSH key (the fleet's own, under
  `secrets/`) and a new SSH CA. Each machine takes the new key, a login with it alone is
  tried, and only then the old key is taken out. The old keys stay beside the new ones
  (`.old`) and ssh tries both until every machine has changed; a machine that was off is
  done by the next run, `--waive HOST` leaves one out for good. Nothing restarts.
- The control page, **Computers**: **Replace the keys** runs it as a task and says which
  machines still wait; **Change the password** replaces the page's password (the old one's
  key leaves the store, the unlock ring is armed again).
- The app: **A computer was lost or stolen…** in the menu.
- Not yet: the seed (service passwords), WireGuard keys, the boot-unlock key, the CA.

## 2.72.0 — several computers through a synced folder

design/controllers.md, step 2: a network without a control node is shared through a folder
that Nextcloud, Syncthing or the like syncs.

- `kiwi-server control push|pull <fleet> --dir FOLDER`: the encrypted store and the fleet file
  (encrypted for the store's keys) in that folder, with a manifest written last; a folder
  caught in the middle of syncing is refused. The folder is remembered: later syncs need no
  `--dir`.
- A computer asks to join through the folder (`control join <fleet> --dir FOLDER`: its own
  key, the public half left in `requests/`); a computer that has the network accepts or denies
  (`control requests|accept|deny`). Whoever runs the syncing never sees a secret.
- The app: **Keep it in a synced folder…**, a folder field in **Join**, and a question
  "… wants to join: Accept / Not now / Deny" when it syncs. A request that was made continues
  where it stopped; it is not asked twice.

## 2.71.1 — the docs reach kiwi-network.eu

- `docs/kiwi-docs.yml`: the pages in menu order. kiwi-network's site lists kiwi-server as a
  source already and skipped it for want of this file; its build script now takes the folder
  (21 pages under the kiwi-server reference), at the next release tag.
- The kiwi-docs guide is in `.claude/skills/kiwi-docs/` (a copy from kiwi-network, with its
  checker: 0 errors), and `.gitignore` lets it be committed.
- The handoff notes and the 2.1.0 review are internal: they moved from `docs/` to `notes/`,
  so they are not shown on the site.

## 2.71.0 — the QR code needs nothing installed

- kiwi-server draws QR codes itself (`lib/kiwiserver/qr.py`: byte mode, level L, up to 858
  bytes), checked module for module against qrencode in the tests. So:
- the app's **Add a phone or laptop** shows the code on any computer (it needed qrencode);
- `kiwi-server enroll … --qr` prints it in any terminal, light or dark;
- `kiwi-server qr <file> [--png|--svg]` makes one of a device's config;
- the control page no longer depends on the qrencode program.

## 2.70.2 — the first setup finds the machine

- The first **Set it up** of a machine failed for a newcomer: before its first setup a machine
  has no name on the VPN, and the app tried that name. It now asks where the machine answers,
  with the hub's address or a home machine's fixed address filled in.
- A machine's own page shows its next step as the same sentence and button as Getting started,
  where it had a command line.
- Apply's question says what it does in plain words.

## 2.70.1 — the app's device dialog asks who it is for

- Add a phone or laptop in the app had no "Who is it for?" choice: the app dropped the groups
  it had been told. Found by clicking the dialog through on a real fleet.

## 2.70.0 — a first run without hurdles

Walked through as a newcomer, start to finish, and fixed what stood in the way:

- **Start a new network** goes straight to the questions; it no longer asks where to save a
  file first (the network goes into ~/kiwi).
- The questions are in plain words, in the app and in `kiwi-server init`: Your network, The
  hub, At home, Keys and passwords, with what each is for and suggestions that work.
- A question with only one possible answer is not asked; the choices show what is selected.
- The last page shows the recovery key with a Copy button and one sentence on what comes
  next; the command output is folded away under Details.

## 2.69.0 — the control node unlocks by itself

- `unlock: { control: <ring> }` on the control node: after a restart or a power cut it asks a
  Tang ring on another machine and opens its keys with nobody there. After a login it keeps
  the key its password made encrypted for that ring (clevis, `control/auto.jwe`). The ring's
  machine off: it stays locked, and the login page says which machine it waits for. A stolen
  disk alone opens nothing.
- The app's control dialog offers it: "After a power cut: by itself, with the help of …".
- The control image has clevis and jose.

## 2.68.0 — a lost phone

- Control page, Devices: **Remove** takes a device off the VPN at once (the master forgets its
  key), with what to do when a phone is lost or stolen.
- `kiwi-server enroll <fleet> <device> --remove` does it from a terminal.

## 2.67.0 — update everything

- Control page, Home: **Update everything** brings every machine to the current settings and
  the newest versions of its services, one after the other, the control node itself last.

## 2.66.0 — copies, restoring, another computer

- App: **Save a copy of the network…** (one encrypted file, a passphrase typed twice),
  **Restore a network from a copy…** (also on the welcome page: choose the file, type the
  passphrase, it opens), and **Use another computer…**, which says which of the two ways
  fits: a link from the control page, or a copy.
- Control page, Backups: **Save now** on every machine that is backed up.

## 2.65.0 — a control node from one dialog

- **A home server that looks after it…** (menu, and What next): pick the home server, type a
  password twice, and the app does the rest by itself: protects the keys if they were plain
  files (and shows the recovery key once), adds the control part, sets the password, applies
  the machine and sends it the network. Each step is ticked off; a step that fails says why.
  It replaces four terminal commands.

## 2.64.0 — the app guides

- A **welcome** page says what Kiwi Server is and offers three ways in: start a new network,
  join one with an invite link, open one from a file.
- **Getting started** replaces the list of command lines: one machine after the other, the hub
  first, one sentence and one button each (Make install media, Set it up, Connect it, Open its
  settings). A machine that was never installed is a step there, no longer a wall of red
  "unreachable" and "invalid" lines.
- **What next**, once the machines run: put your phone on the VPN, set up backups, let a home
  server look after the network. Steps that are done are not listed.
- **Add a phone or laptop** (menu, and What next): a name, then the QR code (with qrencode) or
  the file to save, and the way to the control page's QR code.
- **Back up the network now** in the menu.

## 2.63.0 — a control page that explains itself

The owner's verdict on the control page: it could do nothing and explained nothing. Rebuilt:

- **Home** says in one line how the network is ("All 6 machines are fine"), lists what wants
  a look with what it means and what to do, shows every machine, and has a tile for every
  service (Files, Photos, Passwords, …) that opens it.
- **A machine's page** says what it is, what runs on it, when it was last saved, and what each
  button does ("Changes nothing." / "Services that changed restart for a moment.").
- **Devices**: add a phone or laptop to the VPN; the page shows the QR code for the WireGuard
  app and a file to download, with the three steps to take.
- **Backups**: when each machine was last saved and where, and the network's own backup.
- **Help**: how do I…, and what the words mean. **Activity**: tasks and the log.
- Tasks say what happens in words and keep the command output folded away; the first check
  after unlocking starts by itself; the login page says why it is locked.
- `list --porcelain` names the master's client groups.

## 2.62.0 — join a fleet: paste one link

- Joining was a code, a command, an accept step and a pull. Now: the control page's
  **Add a computer** gives an invite link; Kiwi Server's new **Join a fleet** takes it, and
  the fleet is there. The invite is the approval (made by someone logged in, once, fifteen
  minutes); the Accept and Deny steps are gone, Remove stays.
- The app keeps a joined fleet in step by itself: it fetches when the fleet is opened and
  sends after a save, and says when two computers changed it.
- `kiwi-server control join <fleet> <link>` does the same in a terminal, fetch included.
- The first computer syncs through the control page too after its next push, no SSH needed.
- A computer that already has a key for the fleet is refused before anything is sent: its
  keyring's key is not overwritten.

## 2.61.0 — controllers join through the control node

- The control page has **controllers**: the computers that can open the fleet, a join code
  for a new one (fifteen minutes, once, void after three wrong guesses), and Accept, Deny,
  Remove. Accepting or removing re-encrypts the store and the fleet file for the keys there
  are.
- `kiwi-server control join <fleet> --url https://control.<host>`: the computer makes its own
  key (keyring, or `--identity FILE`), checks that the code is from that fleet (the code
  names its CA), and sends the public half.
- A joined computer syncs through the control node's API, with no shell on it: it proves its
  key by reading a token encrypted to it, then `control pull` and `push` work by revision
  and refuse to overwrite another controller's change.
- design/controllers.md: step 1 of 4. Every controller is fully trusted for now; rotation
  and scopes follow.

## 2.60.1 — the control page takes a browser's login

- No browser could log in to the control page: under the reverse proxy's no-referrer policy
  a form carries `Origin: null`, which the page took for another site. Forms of a session now
  carry that session's token instead (and the cookie stays SameSite=Strict); the login needs
  no such check, it needs the password.
- A host's page answered with an error.
- The password is taken without spaces around it.
- A test asks the pages over a socket the way a browser does; CI installs FastAPI for it.

## 2.60.0 — the control node

- `kiwi-server serve <fleet>`: web pages and an API over the CLI (FastAPI, Jinja, no build
  step): every machine's state, a host's page, jobs with a live log (status, plan, apply,
  check), an audit log. It looks at the fleet every ten minutes and sends the role to RAM
  masters by itself.
- Its secrets: the control node holds the fleet only encrypted (`secrets.age`,
  `fleet.yaml.age`). `serve --set-password` makes the password one more key of the store
  (an age key from scrypt and a salt; no hash, no key file). Logging in opens store and
  fleet file into RAM; a restart or **Lock** closes them. Five wrong tries from an address
  wait ten minutes; sessions are signed per process; posts from other sites are refused.
- The `control` module (kiwi-modules 0.29.1) runs it on a node at `control.<host>`, for the
  mesh only; image `ghcr.io/derlocke-ng/kiwi-server-control` for amd64 and arm64.
- `kiwi-server control push|pull <fleet>`: the encrypted store and the fleet file (encrypted
  on the way) to the control node and back; a side that changed since the last sync is not
  overwritten.
- The control node applies itself detached (`kiwi-self-apply` on the machine), since the role
  may restart the container the job runs in.
- Nodes take SSH on their mesh address (vpn-client `mesh_ssh`): the control node and admin
  devices reach them from anywhere in the VPN.

## 2.59.1 — the N2+ image checks clean

- An Armbian image gets only the directories it lacks: debugfs's mkdir of an existing one
  left a wrong link count, and the Odroid N2+ image failed its check.

## 2.59.0 — Armbian images

- `target: armbian` with `armbian: { board: odroidn2 }`: `build` takes the board's Armbian
  image from dl.armbian.com (checksum checked) and writes the first boot into it with debugfs,
  no root needed. Flash, boot: the admin user with the fleet's keys, root locked, no console
  autologin, then the role. Proven with the uefi-arm64 image in QEMU, then `apply` made it a
  mesh node.
- The toolchain image has xz and e2fsprogs.

## 2.58.0 — boards

- `kiwi-server adopt <fleet> <host> --as user@address`: a machine that already runs Debian or
  Armbian (an Odroid, a Banana Pi from its SD card or eMMC) becomes the host without a
  reinstall: the admin user, the fleet's keys, sshd and update settings, then its role. The
  board's login may use a password; the fleet is checked before the board is touched.
- `debian.arch: arm64`: the arm64 netinst for UEFI machines, and the right kernel.
- An apply over a forwarded SSH port (a VM, a router's port forward) no longer takes it for a
  moved sshd and switches to port 22.
- kiwi-stack 0.7.1 (nftables for podman on minimal Debian, Docker on Ubuntu-based Armbian),
  kiwi-modules 0.28.1 (tang and strfry for arm64).
- Proven on an arm64 VM: adopted, a node of the mesh through the master's exit.

## 2.57.0 — a cache for the LAN

- kiwi-modules 0.28.0 and kiwi-stack 0.7.0: the `cache` module on a node keeps container
  images (a mirror per registry at `cache.<hostname>`) and Debian packages (a proxy on 3142)
  for its LAN. Every node of the fleet on the same LAN uses it without a setting; the master
  and nodes elsewhere do not (over the mesh every byte would cross the master). When the
  cache is off, podman and apt go to the source by themselves.
- docs/design/local-first.md: the plan for the cache, netboot and a control node that starts
  from a Raspberry Pi; what ublue-os/forge has that is worth taking.
- Tried: papaya as the cache, lychee pulling an image and updating through it, and both again
  with the cache stopped.

## 2.56.3 — watch on a copy of its own

- `watch` with a locked store decrypts it into a copy for itself alone and writes back what it
  changed (unless `secrets.age` changed meanwhile): the store's link is never touched, so the
  owner can open and lock the store while a look runs. Before, a look locked a store the owner
  had just opened, and a lock during a look made it write a new seed (2.56.2 stops that too).
- `admin.ssh_port` on a host with SELinux and no semanage (Fedora CoreOS): the port's label as a
  small policy module (`semodule`).

## 2.56.2 — never a new seed beside a locked store

- A command that needed the fleet's seed while its secret store was locked made a new seed in
  a plain `secrets/` directory — different from the store's, so every generated secret would
  have differed, and the next `secrets unlock` refused the directory. It says the store is
  locked now. Seen once on the kiwi2 test fleet with the watch timer; nothing was applied with
  the stray seed. `watch` also checks that the store really opened.

## 2.56.1 — fail2ban for public sites

- kiwi-modules 0.27.1: on a master with public sites fail2ban also bans scanners (requests for
  wp-login.php, .env, cgi-bin and the like), bad requests and failed basic logins, from the
  host's port forwarding. Tried on sorbet: four probes from crumble, then a ban.

## 2.56.0 — SSH off port 22, fail2ban

- `admin.ssh_port` (22 unless set), also in the GUI: an apply moves sshd there without a
  lockout — 22 and the new port first (firewall and SELinux told, `sshd -t`), 22 dropped only
  after kiwi-server logged in over the new one. kiwi-server reaches every host on its port
  (`ssh://user@address:port`), and on 22 while a move is under way.
- kiwi-modules 0.27.0: the `fail2ban` module, in the master preset: an sshd jail and a rate
  limit of new SSH connections per address, on whatever port sshd listens.
- Tried on sorbet: port 41022, 22 closed; crumble banned after six failed logins.

## 2.55.3 — watch opens a locked store

- `kiwi-server watch` opens a locked secret store from this computer's keyring for each look
  and locks it again after; a store the owner opened stays as it is. The timer went on
  working only while the store happened to be open (it locks itself after 8 hours).

## 2.55.2 — synthetic users

- `tests/drills/users.py`: WireGuard clients of the master run here, doing every minute what a
  person does (names, every service, a file to Nextcloud and back), with failures and response
  times per name; across a backup, a restart or an update.
- kiwi-modules 0.26.3: nodes keep their tunnel alive every 10 s (was 25): after the master's
  WireGuard server restarted, lychee's services were gone until its next keepalive.

## 2.55.1 — federation and SSH certificates in the app

- GUI menu: *Federation…* lists the partner networks with what each may reach here (Shared
  here, From) and links another network's fleet file; *SSH certificates…* makes the CA, trusts
  it on this computer and signs a key for a number of days.

## 2.55.0 — a check after an update

- `kiwi-server check <fleet>`: from each master's Pi-hole container, every name of the fleet
  over HTTPS (a redirect, a login or a refusal counts as an answer), a fleet name and an
  outside one in DNS, and the exit's address. Read-only; exits 1 when something fails.
- kiwi-modules 0.26.2: a master's containers found its own names at an address where nothing
  listens (the proxy lives in the WireGuard server's namespace); `check` found it on sorbet
  and crumble.

## 2.54.1 — an apply waits for the containers that follow

- kiwi-stack 0.6.2: the check after an apply asks again for a minute; an apply that restarted
  the WireGuard server failed it while the containers in its network were still following.

## 2.54.0 — federation

- `kiwi-server federate <fleet> <other fleet>` links two networks: each master gets the
  other's link key, address, mesh and DNS in `federation.yaml` next to its fleet file. What a
  network shares is its own `share` (a node, `node:port`, or `service.node`) and `from` (the
  partner's groups or addresses) there; nothing is shared until written.
- kiwi-modules 0.26.1: the masters' WireGuard link (`wg-fed`, UDP 51822), its firewall, the
  partner's domain in the Pi-hole, and per-name partner access in the nodes' nginx. A partner's
  connections reach the nodes from one address of this mesh (`as`, 10.x.255.N).
- `tests/drills/federation.py`: a client of the partner reaches the shared service, gets 403
  on another name of the same node, and nothing from a node that is not shared.

## 2.53.2 — multi-hop, tried

- kiwi-modules 0.25.2: a master whose VPN client leaves through another network's master
  keeps its own mesh address; its Pi-hole answered its names with the other network's.
- `enroll` and `mtu` reach the master the way `apply` does, not only by its name, which does
  not resolve off the mesh.
- `tests/drills/multihop.py`: a client of one master leaves at another network's master,
  resolves the first master's names, and the second network's mesh stays closed. Passed with
  sorbet exiting through crumble.

## 2.53.1 — VPN groups in the app

- GUI: the WireGuard server's client groups are a list to edit, not YAML: each group with
  its addresses, what it may reach, other VPN clients, the internet exit and the admin pages;
  a new group gets the next free /24.

## 2.53.0 — a master in RAM

- `target: coreos-ram`, a prototype for masters that live in RAM only: the Fedora CoreOS
  live ISO with the master's live Ignition, booted every time, touching no disk. The image
  carries no role, only the machine's SSH host key (`secrets/ram/<host>/`, signed by the SSH
  CA when the fleet has one, pinned in `known_hosts`).
- `kiwi-server watch <fleet>`: sends the role to a RAM master that booted blank, putting
  back its WireGuard identity and Let's Encrypt state from the fleet's copies, and refreshes
  those copies hourly while it runs. `--timer on`: a user timer that looks every minute.
- `ram.copy_to_ram` (off: copying the image into RAM needs 3 GiB, a 2 GiB machine stops in
  emergency mode), in the GUI under RAM. Design and the answer to the roadmap's objection:
  docs/design/ram-master.md. Tried in a local VM without a disk.

## 2.52.0 — a plan before an update

- `kiwi-server plan <fleet> [host...]`: what an apply would change on each running machine
  (the stack's files, quadlets and units, by hash) and which containers it would restart, by
  kiwi-stack's own rule. Read-only; run it before an update. Right after an apply it says
  "nothing changes".

## 2.51.1 — the night's backup runs

- kiwi-modules 0.25.1: a backup by hand in the evening no longer skips the nightly run (seen
  on all three test machines the night of 11 November).
- `tests/drills/soak.py`: a read-only watch over hours, noting problems, restarts, reboots
  and backups.

## 2.51.0 — an SSH CA

- `kiwi-server sshca <fleet> init` makes the fleet's SSH CA (`secrets/ssh_ca`). Every apply
  then signs the machine's host key for its names and addresses and lets its sshd take user
  certificates; `sshca sign KEY [--days N]` lets a key in on every machine for N days,
  `sshca trust` adds the CA to `~/.ssh/known_hosts`.
- A machine at an address the fleet never met is reached when it shows the CA's certificate,
  still never by trusting the first key it shows.
- GUI: text too long for its row is cut, the rest behind an (i); "?" stays for what a field
  means. Role and module descriptions are behind an (i).

## 2.50.0 — backups in the app

- `kiwi-server backups <fleet> <host>`: what each backup server keeps of a machine;
  `--now` backs up, `--restore [MODULE...] [--at TIME]` brings modules back (all without
  names), `--new` starts a new history on a rebuilt machine.
- GUI, on a host's page: Backups (last backup, copies, Back up now, Snapshots with Restore,
  a rebuilt machine's Restore all / Start new, Prune now on a backup server) and Unlock for a
  disk that waits at boot.
- kiwi-modules 0.25.0: what prune keeps is the backup server's `keep_daily`, `keep_weekly`,
  `keep_monthly`; the flags still override.

## 2.49.0 — settings in pages

- The GUI's settings have a sidebar: machine, role, one page per module, then the system
  sections; a host shows only its target's. Help sits behind a plain "?" (as in the other kiwi
  apps), no longer in the rows.

## 2.48.0 — every setting explained

- kiwi-modules 0.24.2: help for the 94 module settings that had none.
- Every field in the GUI's settings has a (?) with what it is for and a link to its
  documentation: a module's `module.yaml`, a role's `role.yaml` or the fleet file's section of
  the README. The 16 base fields without help have it now, and tests keep a new setting from
  coming without one.

## 2.47.1 — machines that already run are not new

- `status` remembers every machine it finds with its role applied, so `list` no longer tells
  a machine an older release (or another computer) applied to install itself from its ISO.
- `list` shows an ISO outside the working directory from `~`, not as `../../..`.

## 2.47.0 — a guided start

- `kiwi-server init fleet.yaml` asks a few questions in the terminal (domain, the admin
  key, the master and where it runs, the exit, the machines at home, a secret store) with
  what it found on this computer as the suggestions, and writes a fleet that validates and
  waits only for its master. `init --questions` and `init --answers FILE` are the same for
  the app, `init --example` keeps the commented example.
- The GUI's *New fleet* is a wizard on those questions, each with a (?) that explains it and
  links the documentation.
- Machines are named after fruits and masters after fruit dishes: `kiwi-server add fleet.yaml
  node|master|bare [name]` appends a host with the next free one and what its role needs,
  `kiwi-server names` prints the suggestions; the GUI's *+* asks for the role and suggests
  the name.
- `list` says where each host stands (enroll, build, install, applied) and what comes next;
  `apply` records which host it applied. A node whose WireGuard config is missing is "not
  enrolled yet", with the command that enrolls it, no longer "file not found". The GUI shows
  the next step on every machine not installed yet.

## 2.46.1 — an apply leaves a data directory's owner alone

- kiwi-stack 0.6.1: an apply no longer gives a container's data directory to the stack user
  when the container owns it as another (Tang could not read its keys after an apply of
  2.46.0), and an image that cannot be pulled no longer stops an apply when the machine has a
  copy.

## 2.46.0 — an apply restarts only what changed

- kiwi-stack 0.6.0: on a running podman stack an apply restarts only the containers whose
  quadlet or files changed and starts what is new; the rest goes on serving. Every container
  restarted before (problem 55), on a master every VPN client's tunnel with it.

## 2.45.0 — one fleet, several computers

- `kiwi-server secrets join <fleet> <name>` on another computer makes it a key in its own
  keyring and prints what to run on a computer that can open the store:
  `secrets add <fleet> <name> <key>` encrypts the store for it too, `secrets remove` takes a
  computer out again. The store keeps its id in `secrets.recipients` once the first key goes,
  so the other computers' keyrings still find theirs.
- A computer no longer saves over a `secrets.age` that another one saved since it opened the
  store: it refuses, says so and keeps its changes in memory.

## 2.44.0 — rendered secrets stay in memory

- While the secret store is open, `render`, `apply` and `build` write the rendered files into
  its tmpfs beside it, as design/control-plane.md always said: the role scripts, the stacks with
  their env files and the installer configs hold the fleet's secrets and are made again by
  every command. Only the ISOs stay on disk in `output/<host>/`; a render removes the plain
  copies an older release left there. Without a store nothing changes.
- A bare ISO says so beside itself (`<host>.iso.bare`), so `vps install` no longer needs the
  rendered role to know it may upload one. An ISO built by an older release has no such mark:
  build it again before `vps install`.

## 2.43.1 — the automatic restore finishes

- kiwi-modules 0.24.1: a restore no longer restarts kn-backup.service, which killed the
  automatic restore running in it, and that unit has no start limit any more, which kept the
  night's run from starting after a few applies; its retries back off from an hour to eight.

## 2.43.0 — two copies, and a rebuilt machine brings itself back

- kiwi-modules 0.24.0: a machine backs up to every server in `backup.servers`, each with a
  full copy of its own; a rebuilt machine restores every module by itself at its first run;
  a commercial VPN exit stuck on a bad server is started anew with another.
- `kiwi-server status` lists each backup copy's age and warns when one falls behind while
  the others are fine.
- `kiwi-server prune <fleet> --every week|day|off`: a systemd user timer on this computer that
  prunes the fleet's backup nodes; a missed run comes at the next login. `status` says on each
  backup node when it was last pruned from here, and warns after three weeks.
- `tests/drills/`: drills that break the test machines on purpose, refusing every host not in
  `drills.yaml` next to the fleet file. The first: a commercial VPN exit stuck on a bad server.
- The roadmap has netboot (PXE and Wake-on-LAN), more hosters, masters without LUKS by
  default, the RAM-only master (parked) and testing updates before they reach live machines.

## 2.42.0 — every disk in sight

- `kiwi-server status` shows every machine's disks (how full, how big), the stack's own
  among them.
- A backup node says what it keeps for each machine (size, snapshots), how much is free and
  how long that lasts at last week's rate; less than 30 days is a problem, less than a week a
  bad one, and both say to prune. The figures are in `--porcelain` for the app.

## 2.41.0 — a restore from before

- kiwi-modules 0.23.0: `kiwi-stack restore --at TIME MODULE...` puts back the newest snapshot
  of each module made at or before TIME, and `kiwi-stack snapshots MODULE...` lists only those.

## 2.40.0 — what shares a network comes back with it

- kiwi-modules 0.22.0: a container in another's network is bound to it and wanted by it, so
  Pi-hole, Tor and nginx come back when the VPN container does, after a stop or a crash. The
  master's public sites stayed down after its WireGuard server had been stopped and started.

## 2.39.0 — a rebuilt machine does not back up its empty self

- kiwi-modules 0.21.0: a machine that has made no backup but finds snapshots of itself on the
  server holds its backups until `kiwi-stack restore` or `kiwi-stack backup --new`. A rebuilt
  master had backed up its empty self during its first apply, and `restore` put that back.
- `kiwi-server status` says when a machine's backups are held, and why.

## 2.38.0 — a reinstalled machine can open its disk

- `unlock --manual` opens a reinstalled encrypted Debian machine. Its initramfs shows a new
  host key, which ssh refused against the old one on record, and the key on record was the
  old disk's: `unlock` retried for ten minutes and said no initramfs had answered. A host key
  that is not on record now gets the one-time key of the new ISO and nothing else.
- No ring is forwarded to an initramfs whose host key is not on record, and `unlock` says so
  at once instead of waiting out its timeout.
- A timeout says what ssh said last.

## 2.37.0 — what a module leaves behind goes with it

- kiwi-stack 0.5.0: an apply removes the files a module rendered once it has left the stack,
  as it already did with its host units. A backup script left behind kept `status` reporting a
  backup that would have turned late after a day and a half.

## 2.36.0 — a full disk costs one module

- kiwi-modules 0.20.0: a backup repository that cannot take a frozen database ends the run
  instead of pausing each module in turn, a database is paused for at most ten minutes, a file
  that goes away during a backup no longer fails the run, and a stale exclusive lock no longer
  stops a run before it can be removed.

## 2.35.0 — what a night of pulling plugs found

- `kiwi-server status` says when a machine is waiting at its locked disk, and with which
  command to open it, instead of calling it unreachable. On CoreOS the initramfs answers on
  the system's own SSH port, where a command used to suggest removing the host key.
- `status` shows how long the public certificates are good for, and calls it a problem when a
  certificate should have been renewed by now: the job that renews them does not fail.
- `prune` removes the locks of dead restic processes first. One left by a machine that lost
  power stopped it for good.
- kiwi-stack 0.4.0: a podman machine switches off a Docker daemon that runs nothing. It kept
  the published ports from the network after a reboot while every container looked healthy.
- kiwi-modules 0.19.0: a backup that dies or hangs lets its databases go, tries again an hour
  later and clears dead locks; a machine restored with two ACME accounts can renew again.

## 2.34.0 — the certificates come back too

- kiwi-modules 0.18.0: the backup holds a public site's Let's Encrypt certificates and
  ACME account, so a rebuilt machine does not have to ask again.

## 2.33.0 — status knows about backups and disks

- `kiwi-server status` says when a machine with the `backup` module last backed up, warns
  after a missed night and calls a week without one bad, and says whether the disk is
  unencrypted or opens only with a typed key. The app shows the same.
- A machine keeps its reboot window when rings it reaches by itself are enough to open
  its disk, even if another ring has to be forwarded in.

## 2.32.0 — a ring on this machine

- The ring named **`operator`** is served by kiwi-server itself, from the operator's machine,
  only while it is needed and only on that machine's loopback, with its keys in the secret
  store. It is for what no other machine can open: a fleet with one master, the machine
  that serves the other rings. `unlock.via` forwards it in.
- `kiwi-server vps install` gives every upload a name of its own: netcup booted the previous
  ISO of the same name, so a machine came up without the encryption it was built with.
- It also refuses to encrypt a CoreOS root on a server with too little memory. The first
  boot copies the whole root into memory, about 4 GiB is needed, and with 2 GiB it stops in
  emergency mode with nothing to see from outside.

## 2.31.0 — a master comes back with its identity

- A master's WireGuard state is kept with the fleet's secrets, refreshed by `apply` and
  `enroll`, and put back on a machine that has none before its stack starts. A rebuilt
  master keeps its server key and every peer, with nobody re-enrolling. Its data backup
  could not do that: it goes over the mesh, and the mesh is that identity.
- kiwi-modules 0.17.0: `kiwi-stack restore vpn-server` says why it will not, and a
  restore starts the whole stack again afterwards.

## 2.30.0 — an encrypted install with no console

- A Debian host with `unlock.ssh` and `debian.encrypt` has SSH in its initramfs from the
  first boot on, so a machine at a provider needs no web console: `kiwi-server unlock
  <fleet> <host> --manual` hands the one-time key over. The host key is taken at that
  first contact, for a key that dies at the first apply, and is pinned from then on.
- `kiwi-server unlock --manual` tries again when the connection fails: only a key the
  initramfs refused counts as a try.
- A machine whose ring has to be forwarded in does not reboot by itself any more: it
  would wait at boot until someone opened it.

## 2.29.0 — the relay

- kiwi-modules 0.16.0. **`vpn-server.unlock_relay`** lets a machine behind NAT ask the
  master's public port for its ring, past a gate that holds only the addresses enrolled
  machines last connected from: an `unlock.via` of `http://<master>:<port>`. The `tang`
  module's rings are reachable at the node's mesh address for it.

## 2.28.0 — the initramfs key can do one thing

- The initramfs has a key of its own, `secrets/unlock_ed25519`, which opens no running
  machine, and its line in `authorized_keys` allows what unlocking needs and nothing else:
  a forced command, and on CoreOS one forwarded port and `unlock.ssh_from`. Dropbear has no
  `from=` and ignores a key that names one, so `ssh_from` is refused on Debian.
- CoreOS's initramfs sshd takes forced commands only and forwards inwards only.

## 2.27.0 — CoreOS through the tunnel too

- `unlock.ssh` works on CoreOS: `dracut-sshd`, layered, with a host key of its own, and
  `kiwi-server unlock` forwards a ring in through it. Its host key goes on record at the
  apply, and the reboot after that apply is the first with SSH in the initramfs.
- A CoreOS machine whose ring is only reached through a forwarded port can install:
  Ignition sizes the root partition, because the growing at the first boot takes a ring
  that is not there yet, and the ring is forwarded in to add the key for the console.
- `kiwi-server unlock` knows it got in from what the session prints, not from how long
  it lasted; `--port` is for an initramfs reached through another port.

## 2.26.0 — a disk that opens by itself

- kiwi-modules 0.15.0: the **`tang`** module serves rings.
- A host's **`unlock:`** block names the rings that may open its disk. On Debian `apply`
  binds the disk with Clevis and gives the initramfs network; its key stays in another
  keyslot for the console. On CoreOS Ignition binds it at install, and the first `apply`
  adds a key for the console.
- `unlock.via` names the way to a ring that is not on the LAN. `unlock.ssh` puts an SSH
  server in the initramfs (Debian), with its host key pinned while the machine can vouch
  for it. **`kiwi-server unlock <fleet> <host>`** forwards a ring in through it, and
  `--manual` hands over the disk's key instead.

## 2.25.0 — old backups go

- **`kiwi-server prune <fleet>`** removes old snapshots from the backup nodes and frees
  the space: seven days, four weeks and six months are kept, and `--keep-daily`,
  `--keep-weekly` and `--keep-monthly` change that; `--dry-run` only says what would go.
  It runs from the operator's machine because a machine can only add to its backups and
  the node has no keys. The password reaches the node on stdin, for that one run.

## 2.24.0 — backups of a machine's data

- kiwi-modules 0.14.0 and kiwi-stack 0.3.0. The module **`backup`** keeps a machine's
  data with restic, encrypted, on a node running the new module **`backup-server`**:
  every night and with `kiwi-stack backup`. `kiwi-stack restore MODULE...` puts the
  newest back and stops only those modules; `kiwi-stack snapshots` lists what is stored.
- Each machine has its own repository and can add to it but not delete. Passwords come
  from the fleet's seed, so the seed brings the backups back.
- A module says what it wants kept in a `backup:` block (docs/modules.md).

## 2.23.0 — folders the apps share

- kiwi-modules 0.13.0. **`cloud.shared_folders`** and **`cloud.read_only_folders`** put
  folders into every user's Nextcloud that other apps on the host can use.
  **`immich.external_dirs`** mounts one read-only for an External Library.
  **`paperless.user_id`** lets Paperless share a consume folder with Nextcloud, and
  **`paperless.filename_format`** gives its archive readable names.
- kiwi-modules 0.12.1: Paperless's login page no longer answers 403.

## 2.22.0 — OpenCloud, Immich and Paperless-ngx to try out

- kiwi-modules 0.12.0: three new modules for a node, `opencloud`, `immich` and
  `paperless`, each behind the reverse proxy with a setting for where its data lives.
  None is in a preset: add them to `modules:`.
- A new Nextcloud installs end-to-end encryption by default.

## 2.21.0 — a calendar's way to Nextcloud

- kiwi-modules 0.11.0. **`hub.caldav`** lets a hub's calendar reach a Nextcloud through
  the hub, from the mesh only, on a public hub too. **`cloud.cors_origins`** lets hubs on
  other addresses, such as Armory, use CalDAV from the browser.
- **Nextcloud sees who its clients are.** It recorded every client as `127.0.0.1`, so
  brute-force protection counted nothing. The gateway no longer hides LAN clients of
  published ports behind the bridge address.
- A master's containers can reach the mesh: the answers were being dropped.

## 2.20.0 — local traffic stays local

- **A node's Pi-hole and hosts file answer with the LAN address of the nodes on its
  own LAN**: machines with a static address in its subnet, worked out from the fleet
  file. A client at home went through the tunnel to the master and back to reach a
  machine on its own switch; on the test network a page went from 176 ms to 48 ms.
  Mesh clients still ask the master's Pi-hole and get mesh addresses.
- kiwi-modules 0.10.0, and with it 0.9.1: **the `gateway` module works for LAN
  clients**. Two of its rules were invalid and firewalld refused forwarded traffic, so
  it had never carried a real LAN client, and the rule keeping LAN clients off the
  container network was missing. A health check of the form `[CMD, ...]` now runs
  without a shell, so Collabora no longer reports unhealthy while working.

## 2.19.0 — a public relay knows its members

- kiwi-modules 0.9.0: `nostr-relay` authenticates connections (NIP-42), and who
  counts as a member is a setting, `members: approved | registered`. A signed-in
  member may post what other keys signed, as a hub's boards, groups and gift wraps
  are; anyone may send a gift wrap to a member or sign up with proof of work; bans
  beat membership. It runs our own strfry image, release 1.1.3 with a small patch,
  because stock strfry does not tell the write policy who a connection is.
- kiwi-stack 0.2.4: behind chrony a stack waits with `chrony-wait.service`.
  `systemd-time-wait-sync` sat out its 90 seconds at every boot there and failed.

## 2.18.0 — the app shows what the machines say

- **The app has an overview**: machines online, services running, what needs a
  look, a card per machine with memory and disk. Each host has an *Overview* tab
  beside its settings: system, load, memory, disks, every service, the tunnel, the
  web interfaces, when the role was applied. The sidebar row says whether the
  machine answers, how long it has been up and how many services run. It asks once
  a minute while it has the focus, and opens the fleet you had last.
- **`kiwi-server status --porcelain`** returns `state`, `problems`, `notes` and
  `facts` per host, from one read-only probe, for every host at once. What counts as
  a problem is decided there: a service down, a tunnel missing, a VPN client that
  does not forward, a disk filling up, a clock that is off. A machine that booted a
  moment ago is late, not broken, and a healthcheck still starting is not a failed
  unit.
- **`apply` and `status` find the machine**: its name, its static address, the
  master's public address or its mesh address, whichever answers. Only addresses
  whose host key is already on record count, so a stranger at the same address on
  another LAN never gets a role script; `--ssh` still says exactly where.
- `kiwi-server secrets status --porcelain`, with when the timer locks the store;
  the app has *Unlock* and *Lock*. `list --porcelain` adds the web names of a host,
  its update window and the fleet's domain and mesh.
- The app showed no help for settings whose text has `<hostname>` in it: fixed.

## 2.17.0 — secrets/ as one encrypted file

- **`kiwi-server secrets init|unlock|lock|status <fleet>`**: `secrets/` becomes
  `secrets.age`, encrypted with `age` to one key in the GNOME Keyring and one
  recovery key shown once. `init` checks that both open the file before it
  removes the plain files.
- `unlock` opens it into memory, in `$XDG_RUNTIME_DIR`, with `secrets` a link
  there, so everything else works as before. A timer locks it again after 8 hours
  (`--for`). A command that changed something saves it before it exits, so a
  power cut cannot take a new disk key with it.
- **A locked store stops every command that reads the fleet**, so nothing can
  make a new seed in place of the one locked away.
- Stores nothing by itself: a fleet stays plain files until `secrets init`.
- Not yet: `output/` in memory, an encrypted fleet file, adding a way of
  unlocking to an existing store, and the fleet backup in `age`.

## 2.16.0 — a public hub, and nothing else public with it

Carries kiwi-modules 0.8.0.

- **`reverse-proxy.public`**, for a master, publishes 80 and 443. A site whose
  name is outside the fleet's domain (`hub_domain`, `relay_domain`) is public;
  every other site, the admin pages among them, answers the mesh only, enforced
  in nginx per site.
- **Let's Encrypt** certificates for the public names, renewed by a host timer.
  nginx starts on the fleet's certificate until the first one is issued, and
  `acme_staging` tries it out on the test service.
- **A public relay is not an open one**: anyone may read, the mesh may post, and
  from the internet only the keys in `nostr-relay.write_pubkeys`. `open_writes`
  is the old behaviour, by name.
- **The relay reads the client's address from `X-Real-IP`**, not
  `X-Forwarded-For`, which a client can pre-fill.
- Run on a test master with real names. From outside: the hub and relay answer
  with a trusted certificate, `wg.` and `pihole.` answer 403, a signed post from
  a stranger is refused even with a forged address, and only 22, 80 and 443 are
  open.

## 2.15.0 — hubs live on masters

- **`hub` and `nostr-relay` are for masters now** (kiwi-modules 0.6.0): a hub may
  be public, and a master is the machine made to face the internet. A node that
  lists them is refused, and the node role's `hub` preset is gone; a master
  lists them in its `modules:`.
- Run on a test master: a device on the mesh gets the hub's page and config, the
  relay's NIP-11 document and a websocket, with the fleet CA verifying.
- Public hubs are not here yet: they need mesh-only rules on the master's other
  sites before 443 can be published (ROADMAP).

## 2.14.0 — measure the MTU instead of guessing it

- **`kiwi-server mtu <fleet> <node|device|address>`** sends don't-fragment
  pings through a tunnel and finds the largest multiple of 16 that arrives
  whole. A node measures from its own VPN client, because the client's firewall
  drops pings coming in; a device is measured from the WireGuard server.
- A reply that had to be reassembled does not count as fitting: WireGuard's
  outer packets may be split on the way even when the ping comes back.
- It says what to set. For a device, that device's own `MTU =`, with nobody
  else affected. For a node, `wg_mtu` on it and on its master; `--write` puts
  that in the fleet file, changing only those lines.

## 2.13.0 — a server at netcup without the web panel

- **`kiwi-server vps`** drives netcup's Server Control Panel API. `vps login`
  signs in through the device flow, so no password passes through here, and
  keeps a refresh token in `secrets/netcup.token`. `vps list` shows your
  servers, and `vps probe` what one really is, the `disk:` it needs among it.
- **`vps install <host>`** does what the first hardware round did by hand:
  upload the built ISO, boot it, wait for the installer's power-off, detach it,
  put the disk first again, remove the ISO from netcup's store, power on, and
  forget the machine's old SSH host keys. It asks before wiping, and refuses
  an ISO that carries the role's secrets or a `disk:` that is not the server's.
- A host names its server with `vps: { server: ... }`; a master is found by its
  `wg_host`.

## 2.12.0 — service passwords no longer have to be written down

- **Service passwords left out of the fleet file are generated** from
  `secrets/seed` (kiwi-modules 0.5.0): `wg_password`, `pihole_password`,
  `transmission_password`, `sftp_password`, and the cloud's and Portainer's
  `admin_password`. A password that is written down is used as before. Portainer
  left empty used to wait on its first-run page; it now starts with a generated
  password.
- **`kiwi-server secrets show <fleet> <host> [setting]`** prints a host's
  password, or the names of those it has. It reads the fleet on this machine.
- **`validate` warns** about passwords written in the fleet file that need not
  be, and about `admin.password`. A warning for now: refusing them waits for the
  secret store.
- `kiwi-server init` writes a fleet file with no passwords in it.
- Taking a password out on a running machine changes it. Nextcloud's and
  Portainer's are only read at their first start, so there the old one stays
  in force.

## 2.11.0 — a disk key that outlives nothing

- **`debian.encrypt` needs no passphrase**: kiwi-server makes a short one-time
  key per install (`secrets/luks/<host>.once`), typed at the first boot, and
  the first `apply` replaces it with a generated one
  (`secrets/luks/<host>.key`) before the role's secrets reach the machine. The
  keys travel on stdin and live on tmpfs on the way. A run that is cut off can
  be repeated.
- **A master also gets a new volume key** at that apply (`cryptsetup
  reencrypt`, some minutes; `debian.reencrypt` for any host). Replacing a
  passphrase keeps the volume key, so someone who held the ISO and the disk
  during the install could otherwise still decrypt later snapshots.
- A literal `debian.passphrase` still works, unchanged, and `validate` now
  warns that it is in the fleet file and on every ISO.

## 2.10.0 — install media carry no stack unless asked to

- **`build` and `script` make the base system by default**: hostname, network,
  the admin user and the update policy, with `apply` bringing the role and its
  stack afterwards over SSH. Before, a plain `build` put every secret of the
  stack on the ISO. `--bare` is still accepted and now only says the default.
- **`--offline` asks for the old behaviour by name**, for a machine that
  cannot be reached over SSH, and says when it is used that whoever holds the
  ISO or script holds those secrets.
- The GUI's Build makes base-system ISOs and says so; its script preview still
  shows the whole role.
- Not yet: a Debian host with `encrypt: true` still has its LUKS passphrase in
  the ISO's preseed, until the one-time key lands (ROADMAP, November wishes).

## 2.9.1 — what a reboot exposed

- **A master's mesh clients have internet after a reboot** (problem 61): the
  VPN client's namespace copied the host's `ip_forward` while it was still 0,
  so nothing could leave through it until the stack was restarted.
  `vpn-client` sets the sysctl itself. A master applied with an earlier
  version needs one re-apply.
- **Tor no longer races the tunnel** (problem 59): where it shares the
  WireGuard server's namespace, it may bind the mesh address before `wg0` has
  it.
- **The stack waits for the clock at boot** (problem 60): a machine that came
  up with its clock ahead and opened its tunnel before NTP stepped it back
  was shut out of the mesh until real time caught up. `kiwi-stack.service`
  starts after `time-sync.target`, bounded at 90 seconds where there is a VPN
  client.
- Carries kiwi-modules 0.4.3 and kiwi-stack 0.2.3 (`VENDORED`).

## 2.9.0 — a hub and its relay

- **A hub and its relay** (kiwi-modules 0.4.2): the `nostr-relay` module
  (strfry behind the reverse proxy at `relay.<host>`, a mesh name the
  fleet's DNS resolves and the fleet CA signs) and the `hub` module (a
  distribution built with kiwi-framework's `container/Dockerfile`, Armory's
  `ghcr.io/derlocke-ng/armory` by default, behind the proxy at
  `hub.<host>`; its relays, policy and public area set from the module's
  settings and written to the page's `hub.local.json` at start). The node
  role's `hub` preset is the two behind the VPN client: a private hub as it
  comes, semi-public with `public_relays` and `public_mounts` under `hub`.
  `hub` also has `account_mounts` and `require_account` (mounts that ask for
  an account, a username and password, not a key alone; for kiwi-framework
  0.19) and `space_relays` (a space's own relays).
- **`tests/check-version.sh` also compares the vendored kiwi-modules** with
  the package's own version: kiwi-modules 0.4.0 and 0.4.1 went out with the
  two disagreeing, and vendoring either would have carried that here.

## 2.8.0 — the stack network and the tunnels get an MTU each

- **The stack network and the tunnels have an MTU each** (problem 40):
  `bridge_mtu` (default 1500) for the stack's bridge and `wg_mtu` (default
  1376) for gluetun's `WIREGUARD_MTU`, wg-easy's `WG_MTU` and the server's
  own `wg0`. One `mtu` of 1412 for all three split every full-size tunnel
  packet in two on the bridge, which carries the encrypted packet, 60 bytes
  bigger over IPv4 (80 over IPv6) — TLS stalls and stuttering streams through
  the VPN on the v1 fleet.
- **WireGuard's padding counts**: a packet is padded to a multiple of 16 as
  far as the sending peer's MTU allows, so a peer with a bigger MTU (the
  commercial exit) grows it; on the v1 master 1352 became 1360 and 1420
  bytes on a 1412 bridge. `validate` refuses a `wg_mtu` whose padded packet
  plus 80 bytes does not fit `bridge_mtu` (at most 1408 under 1500), or one
  below 1280. 1376 is a multiple of 16: 1436 bytes over IPv4 fits a
  1452-byte DS-Lite path, 1456 over IPv6 a 1460 one.
- **The old `mtu`**: a fleet that still sets it gets it as `wg_mtu`, the
  bridge at 1500, and a warning to rename it; `mtu` and `wg_mtu` together
  are an error, and so is the usual `mtu: 1412`, which no longer fits once
  padded — drop it.
- **The WireGuard server's `wg0` is set to `wg_mtu`** in `start.sh`, after
  the iptables-nft shim: wg-quick sized it from the bridge (1332 under a 1412
  bridge) while the clients were told another MTU.
- **The MSS is set, both ways**: wg-easy's `start.sh` and the VPN client's
  post-rules set every forwarded SYN to `wg_mtu - 40` (`--set-mss`, which
  never raises a smaller one) instead of `--clamp-mss-to-pmtu`, which reads
  only the interface a SYN leaves by — on the v1 master the way back was
  wider than the exit and every first full-size upload segment bounced.
- **A node with the gateway module sets the TCP MSS** in its VPN client by
  default (`vpn-client.mss_clamp`, as on a master): LAN clients routed
  through it advertise MSS 1460, more than the tunnel carries. The host's
  own `mss_clamp: false` still wins.
- **Namespace sharers are never recreated alone**: a test keeps `--no-deps`
  out of kiwi-stack, lib.sh and the rendered stack (compose 2.21 gave a
  sharer the literal network mode `service:kmvpn-server`, and the v1
  master's Pi-hole stayed down ten minutes); the README and the runbook say
  how to recreate one by hand.
- **Upgrading a running master**: the new `wg_mtu` recreates wg-easy, and
  Pi-hole, Tor and nginx in its namespace with it (the apply restarts the
  whole stack). Client configs already issued keep their old `MTU =` until
  downloaded again from wg-easy; apply the nodes too, and re-run
  `kiwi-server openwrt` for a router.
- `kiwi-server openwrt` writes the master's `wg_mtu` as the router
  interface's MTU, not whatever an older client config says.
- tests/golden: the MTU lines of every stack, `ip link set dev wg0` in the
  master's `start.sh`, the clamp in m1's `post-rules.txt`.
- Carries kiwi-modules 0.3.0 (`VENDORED`), where the renderer and module
  side of this change is developed.
- Applied to the test fleet's two masters and a node before the release: no
  packet split through the mesh and the exit. The numbers are in ROADMAP
  problem 40, with problems 59 and 60, found on the way.

## 2.7.1 — the enroll tunnel beside an operator's ssh multiplexing

- **`enroll` works on an operator whose `~/.ssh/config` multiplexes sessions**:
  the tunnel to wg-easy is a channel-less `ssh -N -L`, and through an
  existing ControlMaster it ended at once with "Broken pipe" and exit 0, so
  `enroll` reported "the tunnel to port 51821 failed: ssh exited" while
  `apply` worked. Every connection kiwi-server opens now says
  `ControlMaster=no` (problem 54, found on the first device enrolment).
- **Clients in a group get their answers**: inside the WireGuard server the
  whole mesh is routed into `wg0`; before, only the server's own /24 was,
  and a device in the `devices` group received nothing back (problem 56,
  found with the first device). tests/golden/gate: one line of `start.sh`.
- **A node with only Portainer behind its proxy gets the mesh DNAT too**
  (`portainer.needs_vpn_dnat: true`, problem 58). Found with the same
  device: on uCore a mesh client's connection to a node's proxy died on the
  host's conntrack, which saw only the reply of the DNAT'd flow and dropped it
  as invalid — netavark's forward chain does that on every podman host,
  firewalld on top of it (problem 57). The role now tracks bridged container
  traffic (`br_netfilter`, `bridge-nf-call-iptables`) on every podman host
  with a mesh, and where firewalld runs trusts the mesh subnet like the stack
  network, so the client's own address still reaches nginx; the gateway
  module's masquerade for LAN clients leaves the stack network's and the
  mesh's traffic alone, which the tracking had exposed it to.
- **The split's flip**: kiwi-modules and kiwi-stack are developed and
  released in their own repositories; this tree carries them as vendored
  copies pinned by tag in `VENDORED`. `tools/vendor.sh` brings a release in
  (from a checkout next to this one or from github.com), `--check` reports
  a tree that differs from its pins and runs in CI; `tools/split-sync.sh`,
  which copied the other way, is gone.
- Runbook step 5 passed on a node: a module added and removed again, the
  runtime switched to docker and back, every time with `verify` green and
  the old stack stopped first; noted that a re-apply restarts every
  container of the stack, not only the changed one (problem 55).

## 2.7.0 — install media without the stack

- **`kiwi-server build --bare`** (and `render --bare`): the ISO carries the
  base system only — hostname, network, the admin user and keys, the update
  policy — and the machine comes up as `bare`; its role and every secret of
  its stack arrive afterwards with `kiwi-server apply` over SSH and stay
  0600 on the machine. For media that leave the house: a provider's ISO
  store, a stick in the post. Only the base system is validated, so a node's
  media can be built before the node is enrolled (its WireGuard config comes
  with `apply`, which checks the role's settings then). The per-host ISO with
  the stack embedded stays the offline path.
- **The install media power the machine off when the install is done**
  (`install.on_done: poweroff`, the default; `reboot` keeps the old
  behaviour): remove the stick or the provider's ISO, then power on. Media
  left first in the boot order would otherwise reinstall on every boot.
  Debian: `debian-installer/exit/poweroff`; CoreOS: the live ISO skips its
  reboot (`coreos.inst.skip_reboot`) and a post-install script turns the
  machine off. The install guard with a `--reinstall` override (ROADMAP,
  problem 14) stays open.
- **The first podman apply on a fresh machine no longer fails in the quadlet
  cleanup**: a grep over globs that matched nothing exited 2 and `pipefail`
  stopped the role (problem 41, found on hardware). `role.failed` and the
  error line now name the function the failing command sat in, not only
  the last step announced.
- **The master's WireGuard server comes up on an nf_tables host**: its
  `start.sh` uses `iptables-nft` where the image has it — inside the wg-easy
  container the legacy xtables fail with "Permission denied" on Debian 13 and
  Fedora hosts whatever modules are loaded (problem 42, found on the first
  master) — and `WG_POST_DOWN` is a no-op instead of wg-easy's legacy
  default. tests/golden/gate changes accordingly: two lines of `start.sh`
  and one environment line; nothing a client sees.
- **An encrypted Debian loads the console keymap into its initramfs**
  (`KEYMAP=y`, `update-initramfs -u` in the late command), so the LUKS
  prompt reads the keyboard the fleet file says, not US (problem 43, found
  on the first encrypted VM).
- **Containers without a fixed address no longer take the fixed ones**: the
  stack network has an `IPRange` (172.128.0.128/26 of a /24; the compose
  file's `ip_range`) for them, and a fixed address inside it is refused. On
  the first gateway+cloud node the Nextcloud AIO containers had taken .2,
  .4, .6 and .7 before the VPN client, Pi-hole, apache and Vaultwarden
  asked for them (problem 48). A changed `.network` quadlet now has its
  podman network recreated at apply (problem 49). tests/golden: the
  network unit and the compose network of every preset gain one line.
- **NAT out of the VPN client, at last**: in `post-rules.txt.j2` an inline
  `{% if %}` at the end of a comment line swallowed the newline before the
  masquerade rule, which became part of the comment in every rendered
  stack. gluetun's own traffic worked, everything forwarded through it —
  the mesh's internet on a master, the LAN's on a gateway node — left with
  a private source and never came back (problem 51, found on the first
  master with `wget` from the WireGuard server). tests/golden: the rule on
  its own line in every preset.
- **Pi-hole and podman's own resolver no longer fight over port 53**: with a
  resolver in the stack the role sets `dns_bind_port = 5533` in
  `containers.conf.d`, where podman moves aardvark-dns (problem 50).
- **The live installer ISO has a shell and shows the disks**: its own
  Ignition gives root and the admin user the fleet's console password and
  keys, and prints `lsblk` before the installer looks for `disk:`; a VPS
  whose disk is not where the fleet file says can be read at its console
  instead of guessed (problem 47).
- **A gateway node's VPN client can finish its handshake**: the gateway
  module's host rule that keeps LAN clients off the containers' addresses
  dropped every reply to what the containers started, the master's
  WireGuard answers among them, and every LAN connection to a published
  port; it now drops new, non-DNAT connections only (problem 52, found on
  the first gateway node). tests/golden/m1's gw.sh changes accordingly.
- **Pi-hole no longer answers a node's own names with a container address**:
  the `AddHost=` entries for the containers stay out of Pi-hole's container,
  which serves the fleet's records with `no-hosts` (problem 53, found on the
  first gateway node: LAN clients were sent to 172.128.0.5, then to the
  host's 127.0.0.1 entries podman had copied in).
- **The first boot waits for name resolution** (two minutes at most) before
  its first apt or pull: on the first machine booted from this tree, a
  Debian VPS, `network-online.target` was satisfied before the resolver
  was, and apt went on without updates (problem 38, found on hardware).
- **`apply`, `status`, `enroll` and the backup use the fleet's own key**:
  an `admin.ssh_keys` entry that is a `.pub` with its private key next to it
  (`secrets/admin_ed25519.pub`) is offered to the machines, and no other
  key then (`IdentitiesOnly`). Before, ssh offered whatever the operator's
  agent held, and the first apply to a VPS failed with "Permission denied
  (publickey)" because the fleet's key was not in the agent (problem 39,
  found on hardware).
- `tests/cli.sh` keeps the caller's Python user site, so a Jinja2 from
  `pip install --user` (the README's own line) is found.
- docs: the design after the October talks — the control node and the
  replaceable master, the bootc image (phoenix-server), names, the unlock
  with Tang rings and a netfilter relay, managed masters — in
  docs/design/control-plane.md; the test network and its machines in
  docs/HANDOFF.md; problems 32 to 36 and the owner's module wishes in
  docs/ROADMAP.md.

## 2.6.0 — the renderer and the machine side as repositories of their own

- **The renderer is its own package, `lib/kiwimodules`** (modules, quadlets,
  the settings schema, the profile loader, settings resolution, the stack
  manifest), the third step of the split (docs/ROADMAP.md). kiwi-server
  imports it; nothing in a rendered stack changed (tests/golden). The secret
  derivation and the seed id live there now, shared with the fleet.
- **`python3 -m kiwimodules render machine.yaml -o DIR`** renders one
  machine's stack from a one-machine file, without a fleet, into a bundle
  directory that `sudo kiwi-stack apply DIR` installs; `modules` and
  `profiles` list what there is. The same seed and settings give the same
  bundle kiwi-server renders for that host (tested byte for byte).
- The installer copies `lib/kiwimodules`; CI compiles it and shellchecks
  `roles/common/kiwi-stack`.
- **kiwi-modules 0.1.0 and kiwi-stack 0.1.0 exist** as repositories of their
  own, populated from this tree by `tools/split-sync.sh` (`--check` reports
  drift): the renderer with `kiwi-modules render` and the machine side with
  `kiwi-stack apply DIR`. kiwi-server stays the place both are developed
  until the first hardware round; the subtree flip comes after it.

## 2.5.0 — the stack is trustworthy before anything is built on it

The first bug round of the roadmap (docs/ROADMAP.md), on the rendered stacks
and the first boot; nothing here has booted on hardware yet.

- **The first boot can fail now.** The role script pulls every image one by
  one with retries before the first start, then `kiwi-stack verify` checks
  that every container runs; a stack that is not up fails the apply with the
  names, instead of "applied" with nothing running. A failed step leaves
  `/var/lib/kiwi-server/role.failed` (step, command, last log lines), which
  `kiwi-server status` shows. Quadlets have no start limit and pause 15 s
  between restarts, so a slow pull recovers without a reboot.
- **Secrets stay out of the unit files**: a secret-typed setting goes into a
  root-only `kiwi/env/<service>.env` referenced by `EnvironmentFile=`; the
  quadlets themselves are written 0600 now.
- **The master's Pi-hole moves to port 8081** inside the WireGuard server's
  namespace, which nginx shares and whose 80/443 it owns (`dns.web_port`,
  `FTLCONF_webserver_port`); the renderer refuses two modules binding the
  same port in one namespace (`network.listen_ports`, `derived:` values in
  module.yaml).
- **A node's own names resolve to the reverse proxy inside its containers**
  (`AddHost=`), the containers use the stack's Pi-hole as resolver (`DNS=`),
  the fleet CA is mounted into Nextcloud (`kiwi/ca/kiwiCA.crt`, the
  `TRUSTED_CACERTS_DIR` AIO reads), and the Nextcloud data directory carries
  its SELinux label. Collabora, Talk and notify-push can reach
  `https://cloud.<host>` from inside now.
- **No masquerade on DNAT'd mesh traffic** where the host routes the mesh back
  through the VPN client: services see the real client address, so rate
  limits and logs work per client.
- **Port ranges** (`27000-27100/udp`) in `extra_dnat_rules`, `open_ports` and
  published ports: iptables, firewalld and ufw spellings, overlap detection.
- **Re-apply hygiene under podman**: a container whose module left the stack
  is stopped and removed, and a changed `runtime:` or `docker_dir` stops the
  old stack before the new one takes its ports. Debian gets `catatonit` with
  podman (every `init: true` container needs it) and a podman older than
  4.4, which has no quadlets, is refused with the alternative named.
- **SSH host keys** live in `secrets/known_hosts`: accepted on first contact,
  a changed key is refused with the line to drop; a device name given to
  `enroll` must be a DNS label.
- **Generated secrets derive from hostname, module and key** — no longer from
  the fleet's host key and the role name, so `node-cloud` → `node` or a
  standalone render keeps every password (nothing had been applied with the
  old derivation). `secrets/seed` announces its creation, its id travels with
  the role script, and a machine refuses an apply under a different seed.
- **A misspelled fleet key is an error** (`rol:`, `netwrok:`, `admin.shh_keys`)
  with a suggestion; `kiwi-server <command> -h` shows that command's own
  usage and options.
- The role script is left 0600 on the machine after a run.
- **`auto_update: registry | off`** as a stack setting (default registry, as
  before); the images this project is sure about are pinned to a line:
  `weejewel/wg-easy:7`, `qmcgaw/gluetun:v3`, `nginx:1`,
  `portainer-ce:lts`. The others still follow `latest` until a verified pin
  list exists (ROADMAP, problem 13).
- **The host resolves through its own Pi-hole** on CoreOS and uCore
  (systemd-resolved: the stack's Pi-hole first, Quad9 behind it), so the
  fleet's names and the blocklist hold for the host itself, not only for its
  containers. Debian without systemd-resolved keeps its resolver.

## 2.4.0 — the fleet talks to its machines

- **A kiwi-updater app, properly**: the icon is kiwi-icons' kiwi-server
  (`svg/classic`, plus the PNG renders at 48 to 512 px), installed into the
  hicolor theme under the app id and shown by `kiwi-gui`, the app grid, the
  window and a new About dialog in the GUI's primary menu; `kiwi.manifest`
  lists `ssh` among the commands the app needs and describes what the app
  does now. Releases are version tags (`v2.4.0`), as kiwi expects.
- This release carries main's 2.2.0 (the Mullvad SOCKS5 records) on the
  podman runtime: the hosts directory is a read-only quadlet volume, the
  refresh timer is a host unit a re-apply removes again when
  `mullvad_socks` is turned off. From the review of that work: the refresh
  service is sandboxed (`ProtectSystem=strict`, one writable directory, no
  new privileges) and belongs to its timer, so an apply no longer waits for
  the download; the list URL is https (or a local file) only;
  `mullvad_socks_url` is required only while the records are on; the
  unchanged check uses coreutils alone; a directory that holds rendered files
  is made root's again on every apply. `kiwi-server doctor` reports the ssh
  client; a hand-installed Debian gets curl with podman.
- Fixed: the gateway preset's host unit (`kn-gateway.service`) required
  `docker.service`, which a podman node does not have, so systemd refused to
  start the LAN routing on every boot and apply; it now follows the runtime.
- **`kiwi-server apply <fleet> <host…>`**: the role script re-rendered and
  run on a running machine over SSH, as root, with `--force` — settings,
  modules and certificates change without a reinstall. `--no-run` only puts
  it at `/var/lib/kiwi-server/role.sh`; `--ssh USER@ADDR` reaches a machine
  whose name does not resolve yet.
- **`kiwi-server status`**: when the role was applied, the uptime and
  `kiwi-stack status` of every machine; `--porcelain` for the GUI.
- **`kiwi-server enroll <fleet> <host|name>`**: a WireGuard client on the
  master's wg-easy through its API, over an SSH tunnel to the master. A
  fleet host's config lands in `secrets/<hostname>.conf`, a device's in
  `secrets/devices/<name>.conf`; `--group` places the client in a client
  group's range, `--address` sets one, `--split` keeps a device's own
  internet, `--qr` prints the code for a phone, `--existing` fetches a
  config again.
- **`secrets/<hostname>.conf` is found by itself**: `vpn-client.wireguard_config`
  falls back to it (`fallback_file` on a file setting), so a node's block
  needs no line for it and its mesh address comes from the config.
- **`validate` renders the stack**: a module's `validate:` rules, a missing
  mesh address, two services on one port are reported by `validate` instead
  of first by `render` or `apply`. vpn-client checks that a custom provider
  has its config and a commercial one its key and addresses.
- GUI: Apply and Status on the host page.
- `lib/kiwiserver/remote.py` is the one place that talks SSH (the fleet
  backup uses it too); `lib/kiwiserver/wgeasy.py` speaks the weejewel
  wg-easy API.

## 2.3.0 — podman, one node role, Nextcloud without the master container

- **Podman quadlets** are the default runtime (`runtime: podman`): the
  rendered compose file is translated into `.container` and `.network` units
  under `/etc/containers/systemd`, started through `kiwi-stack.target`,
  updated by `podman auto-update`; `kiwi-stack` drives systemd instead of
  compose. `runtime: docker` keeps docker compose. Images are fully
  qualified; nginx resolves through the network's DNS; Portainer talks to the
  podman socket; gw.sh finds the bridge by the route.
- **Nextcloud from AIO's own containers**, no AIO master container, no docker
  socket: apache, nextcloud, database, redis, notify-push, and Collabora,
  OnlyOffice, Talk, recording, Imaginary, ClamAV, full-text search and the
  whiteboard as settings. Database and service secrets are generated from
  `secrets/seed` (a `secret` setting with `generate: true`), the same at
  every render. The AIO interface, its updater and its borg backup are gone;
  kiwi-stack and the coming backup module take their place.
- **One `node` role with presets** (`preset: gateway | cloud | minimal`;
  `modules:` replaces the list); `node-gw` and `node-cloud` stay as aliases.
- **The master's admin pages by name**: nginx runs inside the WireGuard
  server's namespace, `wg.<hostname>` and `pihole.<hostname>` answer on the
  mesh address only.
- **Client groups** (`vpn-server.groups`: subnet, reach, peers, internet,
  admin) replace the single isolated subnet, which stays as a legacy group.
- The renderer refuses two services on the same host port; `validate:` checks
  in module.yaml; an `object` setting type for structured settings.
## 2.2.0 — Mullvad's SOCKS5 proxies by name

- **`dns.mullvad_socks`**: Pi-hole answers for every Mullvad SOCKS5 proxy, as
  `de-fra-wg-socks5-001.relays.mullvad.net` and the short
  `de-fra-001.mullvad.<domain>` (`mullvad_socks_domain` to change it). gluetun
  refuses these private-range answers, so the names only resolved through the
  fallback resolvers until now. **On in the master preset**, whose exit is
  Mullvad; nodes ask the master. Set `mullvad_socks: false` in the master's
  `dns:` block to keep it off; the next apply removes the timer again.
  A master that got these records by hand from the mullvad-socks5 README
  (`pihole-mullvad-socks.timer`, `FTLCONF_misc_etc_dnsmasq_d`,
  `etc-dnsmasq.d/90-mullvad-socks.conf`) should undo that first: its
  [upgrade steps](https://github.com/derlocke-ng/mullvad-socks5#upgrading-from-the-earlier-instructions);
  kiwi-server does not remove units it did not install.
- A host timer (`km-mullvad-socks.timer`, every 6 hours) fetches the list from
  [mullvad-socks5](https://github.com/derlocke-ng/mullvad-socks5)
  (`mullvad_socks_url`) and swaps the file in `<docker_dir>/km-pihole/mullvad-socks/`,
  which Pi-hole sees **read-only** at `/etc/mullvad-socks` (`hostsdir`) and
  reloads without a restart. The directory is root's and outside Pi-hole's
  writable `/etc/dnsmasq.d`, so nothing in the container can swap a file under
  the refresh, which runs as root. Only `*.relays.mullvad.net` names at 10.x
  addresses are taken from the list, so it can never redirect another name; a
  download that is not such a list keeps the current records.
- **A re-apply removes host units it no longer renders**: a module dropped from
  a role, or a setting turned off, no longer leaves its units running outside
  `kiwi-stack`'s control.
- Modules: `when:` on `outputs` entries (templates and file settings) and on
  `storage.bind_mounts`, like the nginx blocks have; `pattern:` on a setting
  checks a string value against a regular expression at validate time.
- `kiwi-server roles -v` shows a role's preset value (`module_defaults`) where
  it has one, not the module's own default.
- `dns.extra_env: { FTLCONF_misc_dnsmasq_lines: … }` is added to the module's
  own dnsmasq lines; before, it replaced them (and with them `strict-order`
  and the fleet's `local=`/`server=` line), since one variable is set once.

## 2.1.2 — one resolver chain for the whole network

- **Nodes resolve through the master.** A node's Pi-hole asks the master's
  Pi-hole first, so the network shares one blocklist and every lookup leaves
  through the master's exit; Quad9 follows in strict order and only answers
  while the master is unreachable (`dns.fallback_dns`). Names under the
  fleet's domain are forwarded to the master and never leave it; the master
  marks the domain local. The master's address comes from the fleet's master
  host or the new stack setting `master_ip`.
- **A route into the mesh on every host.** `kiwi-stack start` routes the mesh
  subnet (`mesh_subnet`, default 10.8.0.0/16) through the VPN client, or
  through the WireGuard server on a master, so the host and its containers —
  the Pi-hole among them — reach the other nodes. The master masquerades that
  traffic as its mesh address.
- **The fleet's names in /etc/hosts** on every stack host, its own names
  pointing at itself, so backups and renewals resolve without a Pi-hole.
- gluetun's DNS-over-TLS provider defaults to Quad9; the gateway module's
  mesh subnet defaults to the stack's.
- **Names are `service.hostname.home`.** The example fleet moves from
  `.kiwi`, a real public TLD anyone can register names under, to `.home`,
  which ICANN will not delegate; the CA is constrained to it. No place label.
- **The domain is a choice, `home` the fallback.** `kiwi-server init
  --domain`, a question in the GUI's new-fleet dialog, and `validate` warns
  about public TLDs and `.lan`, and refuses `.local`.
- **The fleet backs itself up to its nodes.** `backup: { hosts: [...],
  passphrase_file: ... }` sends the fleet directory (fleet file, secrets, the
  CA — never output/ or ISOs), encrypted with openssl, to
  `/var/lib/kiwi-server/backups` on those nodes after every render or build;
  `kiwi-server backup` by hand or `--local` to a disk; `kiwi-server restore
  --from user@node` gets it back on a fresh machine over plain SSH.
- **`kiwi-server openwrt`** writes the uci script that joins an OpenWrt router
  to the mesh: a WireGuard client with the mesh routed (or everything, with
  `--full`), the firewall zone, and the dnsmasq forward of the fleet's names
  to the master's Pi-hole; or, with `--via`, a static route to a gateway
  node. [docs/routers.md](docs/routers.md) covers FritzBox and other routers.

## 2.1.1 — the review fixes

What the 2.1.0 review ([notes/REVIEW-2.1.0.md](notes/REVIEW-2.1.0.md)) found,
fixed. Nothing changes in the fleet file format; new settings have defaults.

- **First boot** (`roles/common/lib.sh`): `kiwi-stack start` no longer
  restarts the host units from inside its own service (a node-gw first boot
  hung forever); the docker group is copied from `/usr/lib/group` on Fedora
  CoreOS before `usermod`; a re-run restarts the stack instead of a no-op
  `enable --now`; the rendered files stay root's and only the data
  directories belong to the service user; `kiwi-stack vpn-restart` also
  restarts the containers in the VPN client's namespace; the timers' services
  wait for docker and the stack.
- **Renderer**: container addresses are computed inside the network (any
  subnet, not only /24), `container_ip` overrides are checked, a missing
  `vpn_ip` is reported as the setting to set — and read from the WireGuard
  config's `Address` when it is empty; `$` in settings survives compose
  interpolation; `key:` with no value means the default; `post_script` is
  pasted as written; the reverse-proxy `hsts` setting works; module.yaml
  mistakes are errors with a place, not tracebacks.
- **Stacks**: nginx resolves backends per request (`resolver` + variable), so
  it starts before Nextcloud AIO's containers exist; Pi-hole gets the fleet's
  names as `FTLCONF_dns_hosts` (Pi-hole 6 ignores a written `custom.list`),
  no `hostname:` together with `network_mode`, a DHCP server (`dhcp_*`) and
  a local-only web UI by default; the master's isolation rules come before
  the wg0 accept-all and isolated clients never reach the admin pages
  (`admin_from_mesh`); gw.sh's DROP is really first; gluetun's post-rules no
  longer accept every new forwarded flow; `label:disable` on the containers
  that mount the docker socket (SELinux); the AIO port and Pi-hole UI bind to
  127.0.0.1; JDownloader's web UI has a login; Portainer's admin password can
  be set before the first start; the SFTP password moved from the command line
  to `users.conf`; `extra_env` on every service module.
- **CLI / targets**: `script` prints only the script; TLS settings that cannot
  work fail `validate`; the fleet CA exists before the first script is
  rendered; host certificates last 825 days (`tls.cert_days`) and the CA can
  carry name constraints (`tls.name_constraints`); ISOs and the preseed copy
  are private; `updates.days: []` means every day inside the window;
  `debian.release` other than the current stable needs `debian.iso_url`; the
  preseed honours `admin.groups`; `service_user` defaults to the admin user.
- **GUI**: the module list applies on Enter, the fleet file keeps its mode,
  a failed save keeps the changes, the build dialog shows the disk from the
  file, the narrow layout shows the form, host names are checked, the script
  renders off the main thread, the missing-CLI dialog is visible.
- **Docs and tests**: firewall `scope` semantics documented, migration and
  mesh-SSH notes, bash completion for `ca`/`modules`; tests for the fleet
  scan (DNS records, CA, warnings), the kiwi-stack helper, the example fleet
  and every fix above.

## 2.1.0 — the kiwi-v2 modules, and GPL-3

- **Modules**: the kiwi-v2 module system lives in `modules/` and the renderer
  is part of the library (`kiwiserver.modules`): compose fragments are merged
  as YAML, the reverse proxy aggregates the blocks the other modules announce,
  module firewall rules flow into gluetun's post-rules, and a *bundle* of
  files, directories, ports, sysctls and host units is embedded into the role
  script. The host needs docker, nothing else.
- **Roles are module presets**: `master` (vpn-client, vpn-server, dns, tor),
  `node-gw` (vpn-client, dns, dhcp-relay, reverse-proxy, downloader, gateway,
  portainer, sftp), `node-cloud` (vpn-client, reverse-proxy, cloud, vault,
  portainer) — the live kiwi-master, kiwi-node-gw and kiwi-cloud, module by
  module. `modules:` in a host's block changes the list.
- **Settings from one place**: each `module.yaml` carries a `settings:` schema;
  validation, `kiwi-server roles -v` and the GUI's per-module groups come from
  it. Presets seed module settings with `module_defaults:`.
- **Filled in from the v2 TODO**: `start.sh` (double hop, isolated-client
  subnet) and `torrc` for the master, nginx server blocks per module, the
  gateway script with the live routing rules (table 128 with `throw`, LAN
  kept off the docker subnet), Pi-hole 6 variables, conditional WireGuard
  env vars for a custom config, DNAT to the proxy's real address.
- **New modules** the live setups ran but v2 lacked: `portainer`, `sftp`,
  `dhcp-relay`.
- **Fleet-wide knowledge**: every Pi-hole serves every host and service name
  at its mesh address (split-horizon DNS), the master's `start.sh` lets
  isolated clients reach every node, and one fleet CA (`kiwi-server ca`)
  issues `*.<hostname>` certificates for the reverse proxies and is trusted on
  every machine built.
- **On the host**: `kiwi-stack` (start, stop, restart, update, status, logs,
  vpn-restart), `kiwi-stack.service`, the daily VPN restart and weekly update
  timers the v1 cron jobs did, systemd-resolved's stub listener turned off
  where Pi-hole needs port 53, `docker compose config` validation at render.
- **License**: GPL-3.0-or-later, like the rest of the Kiwi Network apps.


## 2.0.0 — the kiwi-updater rewrite

A new tool under the old name. The 1.x script generated Fedora CoreOS ISOs from
a YAML file; 2.0 builds the machines of a Kiwi Network.

- **kiwi-updater app**: `kiwi.manifest`, `install.sh` (user scope, no root),
  `kiwi-server` CLI with bash completion and `kiwi-server-gui` (GTK4/libadwaita,
  app id `eu.kiwinetwork.KiwiServer`). `kiwi install kiwi-server` once it is in
  the catalog.
- **Three targets**: Fedora CoreOS (stable), uCore (CoreOS that rebases itself
  onto a `ghcr.io/ublue-os/ucore*` image on first boot) and Debian stable
  (trixie netinst, preseeded).
- **Roles** instead of a flat server list: `bare`, `node-cloud` (the kiwi-cloud
  stack: Nextcloud AIO, Vaultwarden, Portainer, nginx behind a gluetun
  WireGuard client) and `master` (wg-easy + Pi-hole baseline). A role is a
  directory with a `role.yaml` settings schema and an `apply.sh`; the schema
  validates the fleet file and builds the GUI form, so the reworked
  kiwi-node/kiwi-master drop in without GUI changes.
- **One role script per host**: self-contained bash, secrets embedded, run by
  `kiwi-role.service` on first boot — or by hand on any installed machine.
- **Unattended install media**: `coreos-installer iso customize --dest-device`
  for CoreOS/uCore; for Debian the preseed goes into the installer's initrd and
  the boot menus start the unattended entry, with `xorriso -boot_image any
  replay` keeping the stock BIOS/UEFI boot setup.
- **Automatic updates with a reboot window** on every target: Zincati
  `periodic` on CoreOS, staged rpm-ostree updates plus a reboot timer on uCore,
  unattended-upgrades plus a reboot-if-required timer on Debian.
- **Toolchain** runs natively when butane, coreos-installer and xorriso are
  installed, otherwise in a podman/docker image (`kiwi-server toolchain build`)
  — nothing is layered onto an ostree desktop.
- **Checks**: `validate` (exit 2 on errors), `doctor`, `show` (effective config,
  secrets masked), `--porcelain` JSON for the GUI; tests shellcheck every
  rendered script, validate every Butane config with `butane --strict`, and
  rebuild a mock Debian ISO.

Dropped from 1.x: the `global:`/`servers:` file format, the `kiwi-server-gen.sh`
wrapper and `iso ignition embed` (which only embedded a live config and still
asked you to run the installer). The per-server Butane extras (`files`,
`directories`, `units` (was `systemd_units`), `services`, `kernel_arguments`,
`luks`, `boot_device`) live on under `coreos:`.

## 1.0.0

Initial release: Fedora CoreOS / uCore ISO generator from a YAML file.
