# Install at other hosting providers (design, 29 December 2026)

**One way for all.** netcup boots the machine's install media (its ISO) from a drive. These companies have no such drive, so the ISO is started from the server's own disk:

1. The company's API reinstalls the server the person picked with a stock Linux and a **start configuration** (user data).
2. Kiwi logs in over SSH, checks the host key and the server, and copies the machine's ISO there. It is the same file as at netcup, about 1 GB, checked by its sum.
3. That system starts the ISO's installer from RAM (kexec). The installer writes the disk and powers the server off.
4. Kiwi sees "off" in the API, powers the server on and checks the installed system's host key. Set up goes on as at netcup.

The stock Linux only starts the installer and is erased by it. So any Linux of the company does (cloud-init); at Amazon it is Fedora's own CoreOS image (Ignition). No image upload, no FTP, no snapshot.

## 1. The first login
The start configuration holds a one-time public SSH key and a one-time number. The server answers with HMAC-SHA256(number, its SSH host key). Only who read the start configuration can make that. Kiwi sends nothing before the answer fits, then accepts only that host key. The installed system does the same with a second number, which travels in the ISO over that checked connection.

**The record of the install** (`secrets/first-login/NAME`) is written right before the erase: the number, whether the disk got a one-time password, and how far it is (erasing, erased, installed, proven). From then on it counts, not today's settings.
- Until "proven", no command logs in to that machine (`remote.target`). Set up asks for the proof again. A record that is gone or cannot be read stops everything too: the network's state says that there was one.
- Proven: all of the server's host keys are on record for all its addresses, and `--new-host-key` does not forget them. An address given later gets the same keys.
- The first apply puts the lasting LUKS password in place, takes away the file on the boot partition, Kiwi's own kernel argument and what the first login needed, looks that they are gone, and then the record goes. Cut off anywhere, the next apply goes on.
- A provider that did not confirm the erase, and the system before still answers with its old key: it was not erased, and the record goes.

| Way | Protects against | Not against |
|---|---|---|
| Proof with a one-time number (chosen) | Anybody on the way between Kiwi and the server. The number opens nothing and is worthless after the first login | The company: it reads user data |
| Host key pair made by Kiwi in the user data | The same | The company, and later anybody who reads the user data: it stays readable there |
| Console output through the API | The same | The company. Only Amazon has it |
| Image written twice | Nothing by itself: the first login is as open as before | |

No way protects against the company itself: it runs the hypervisor and can read the memory. That is so at netcup too.

## 2. Encryption
- CoreOS encrypts at its first start. These servers have no TPM, and a new network has no Tang server they reach. So the ISO carries a **one-time LUKS password**, as Debian's does at netcup today. Until the first apply it also lies on the boot partition, because uCore restarts twice before it.
- The first apply replaces it with the machine's own LUKS password, makes a **new volume key** and removes the file, before any secret of the network gets there. The new volume key means the whole disk is written anew, so the first apply takes longer the bigger the disk is. A unit of the machine does it (`kiwi-reencrypt`): a broken connection or a killed Kiwi does not stop it, and the next apply waits for it (cryptsetup cannot go on with an open disk once its process has died; the lab, 29 Dec 2026). A copy of the disk from before opens nothing afterwards. The company never sees the lasting password on a disk or in its API.
- **A hard stop during the first set-up:** once the one-time password is replaced and until the machine has restarted properly once, its boot system has no Boot SSH. After a power cut in that time it waits for its LUKS password at the company's console, as every CoreOS master does after its first apply. The password is on record in Kiwi Server. Where a company's console takes no input, the server is installed again: nothing is on it yet.
- No plain disk: `encryption: false` stays a person's setting.

**Before the erase**, one list (`reinstall.ready`): the system, an x86-64 processor, 4 GB of memory with or without encryption, a public address, an SSH key of the admin, `install.on_done: poweroff`, one disk or a named one, the static address where the company has no DHCP, and the company's own reasons (`reinstall_ready` in the plug-in). `next` goes through it before its question, the install again, and once more on the company's newest answer right before the erase. The install media have to carry what the settings say, with the number and the password that are here.

## 3. Per company (their pages, read 29 Dec 2026)
| | Existing server anew | Stock Linux | Source |
|---|---|---|---|
| Hetzner | yes: `rebuild` takes `image` and `user_data` (32 KiB) | debian-13 | docs.hetzner.cloud/cloud.spec.json |
| Contabo | yes: PUT instance takes `imageId` and `userData`. No DHCP: its API names address, prefix and gateway, and `next` writes them into the settings before the media are made | its Debian image | api.contabo.com; help.contabo.com, article 103000341711 |
| IONOS | yes: server off, a new boot volume with `userData`, the old one detached and deleted. Both cost money for some minutes, and the question says so | its Debian image | api.ionos.com/docs/cloud/v6; docs.ionos.com: ionosctl volume delete ("detach it first") |
| Amazon | yes: stop, set user data, start, replace the root volume by an AMI | Fedora CoreOS AMI, from Fedora's stream file | docs.aws.amazon.com: replace-root, user-data |
| DigitalOcean | **no**: "You cannot modify user data after a Droplet is created", and `rebuild` takes only an image. Only a new droplet | debian-13-x64 | docs.digitalocean.com: provide-user-data; its OpenAPI file |

**Money.** With four of five Kiwi orders nothing: the person rents the server there and picks it in the list, as at netcup. DigitalOcean would need an order by Kiwi: size, place and monthly price in the same question, and a yes. **Not built**: Kiwi has never ordered anything, and that is the owner's decision. Its row says "No install yet".
Amazon: the public address changes at every stop without an Elastic IP, so Kiwi asks for one first. An instance set to "terminate" at shutdown would be deleted: Kiwi refuses it. The new root volume has the size of the old one or more, never less. The old system starts once more with the new user data: cloud-init runs such a script only at an instance's first launch, so it does nothing there. It could read the public key and the number, as the company can.

## 4. What a person sees
- The row says "Installed for you", with the mark (untested). The question before erasing is netcup's.
- Every step is one line in the log, as at netcup.
- A failure names what is there: "Server 4711 at Hetzner Cloud runs a temporary system and costs money until you delete it there. Install again starts from the beginning." The record of a started install stays until one finishes.
- No SSH answer: it says to open port 22 in the company's firewall.

## 5. Systems
- CoreOS and uCore: yes. uCore's install and its first apply are tried in the lab (30 Dec 2026, 1 run).
- Debian: possible the same way with its network installer (netboot.py has the parts). Not in this step. First-run setup writes Debian for a rented master today; at these companies it writes CoreOS.
- A master in RAM: no. It needs its image at every boot, and there is no drive that keeps it.

## What stays untested
Everything at the companies: no account. The lab proves start configuration, proof, kexec, encryption and first apply with the real CoreOS image; stand-ins prove the API calls against the companies' own descriptions.
