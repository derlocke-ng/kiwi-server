# Install at other hosting providers (design, 29 December 2026)

**One way for all.** netcup boots the machine's install media (its ISO) from a drive. These companies have no such drive, so the ISO is started from the server's own disk:

1. The company's API reinstalls the server the person picked with a stock Linux and a **start configuration** (user data).
2. Kiwi logs in over SSH, checks the host key and the server, and copies the machine's ISO there. It is the same file as at netcup, about 1 GB, checked by its sum.
3. That system starts the ISO's installer from RAM (kexec). The installer writes the disk and powers the server off.
4. Kiwi sees "off" in the API, powers the server on and checks the installed system's host key. Set up goes on as at netcup.

The stock Linux only starts the installer and is erased by it. So any Linux of the company does (cloud-init); at Amazon it is Fedora's own CoreOS image (Ignition). No image upload, no FTP, no snapshot.

## 1. The first login
The start configuration holds a one-time public SSH key and a one-time number. The server answers with HMAC-SHA256(number, its SSH host key). Only who read the start configuration can make that. Kiwi sends nothing before the answer fits, then accepts only that host key. The installed system does the same with a second number, which travels in the ISO over that checked connection.

| Way | Protects against | Not against |
|---|---|---|
| Proof with a one-time number (chosen) | Anybody on the way between Kiwi and the server. The number opens nothing and is worthless after the first login | The company: it reads user data |
| Host key pair made by Kiwi in the user data | The same | The company, and later anybody who reads the user data: it stays readable there |
| Console output through the API | The same | The company. Only Amazon has it |
| Image written twice | Nothing by itself: the first login is as open as before | |

No way protects against the company itself: it runs the hypervisor and can read the memory. That is so at netcup too.

## 2. Encryption
- CoreOS encrypts at its first start. These servers have no TPM, and a new network has no Tang server they reach. So the ISO carries a **one-time LUKS password**, as Debian's does at netcup today. Until the first apply it also lies on the boot partition, because uCore restarts twice before it.
- The first apply replaces it with the machine's own LUKS password, makes a **new volume key** and removes the file, before any secret of the network gets there. The new volume key means the whole disk is written anew, so the first apply takes longer the bigger the disk is. A copy of the disk from before opens nothing afterwards. The company never sees the lasting password on a disk or in its API.
- No plain disk: `encryption: false` stays a person's setting. Under 4 GB of memory the install stops before anything is erased.

## 3. Per company (their pages, read 29 Dec 2026)
| | Existing server anew | Stock Linux | Source |
|---|---|---|---|
| Hetzner | yes: `rebuild` takes `image` and `user_data` (32 KiB) | debian-13 | docs.hetzner.cloud/cloud.spec.json |
| Contabo | yes: PUT instance takes `imageId` and `userData` | its Debian image | api.contabo.com |
| IONOS | yes: a new boot volume with `userData`, then the old one is deleted | its Debian image | api.ionos.com/docs/cloud/v6 |
| Amazon | yes: stop, set user data, start, replace the root volume by an AMI | Fedora CoreOS AMI, from Fedora's stream file | docs.aws.amazon.com: replace-root, user-data |
| DigitalOcean | **no**: "You cannot modify user data after a Droplet is created", and `rebuild` takes only an image. Only a new droplet | debian-13-x64 | docs.digitalocean.com: provide-user-data; its OpenAPI file |

**Money.** With four of five Kiwi orders nothing: the person rents the server there and picks it in the list, as at netcup. DigitalOcean would need an order by Kiwi: size, place and monthly price in the same question, and a yes. **Not built**: Kiwi has never ordered anything, and that is the owner's decision. Its row says "No install yet".
Amazon: the public address changes at every stop without an Elastic IP, so Kiwi asks for one first. An instance set to "terminate" at shutdown would be deleted: Kiwi refuses it.

## 4. What a person sees
- The row says "Installed for you", with the mark (untested). The question before erasing is netcup's.
- Every step is one line in the log, as at netcup.
- A failure names what is there: "Server 4711 at Hetzner Cloud runs a temporary system and costs money until you delete it there. Install again starts from the beginning." The record of a started install stays until one finishes.
- No SSH answer: it says to open port 22 in the company's firewall.

## 5. Systems
- CoreOS and uCore: yes. uCore is not tried in the lab yet.
- Debian: possible the same way with its network installer (netboot.py has the parts). Not in this step. First-run setup writes Debian for a rented master today; at these companies it writes CoreOS.
- A master in RAM: no. It needs its image at every boot, and there is no drive that keeps it.

## What stays untested
Everything at the companies: no account. The lab proves start configuration, proof, kexec, encryption and first apply with the real CoreOS image; stand-ins prove the API calls against the companies' own descriptions.
