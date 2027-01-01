# Managed desktops

A managed desktop is a computer that the network looks after: an office PC or a company laptop. Its people log in with their account of the
network, the same one that opens Nextcloud, and are no administrators on it. The network keeps its VPN, its certificates, its disk's
password and its updates.

For a computer whose person looks after it themselves, choose **Desktop** instead: [Add a phone or PC](add-devices.md).

## Before the first one

1. **Accounts.** A machine of yours runs the app *Accounts*: [Accounts for people](accounts.md). Without it nobody can log in.
2. **Single sign-on.** Under **Accounts → Single sign-on**, press **Enable single sign-on** for each app, then apply its machine.
3. **Login rights.** Turn on **Desktop login** for each person. **Admin** grants `sudo` on managed desktops
   and admin rights in Nextcloud, Forgejo and Immich with single sign-on.

## Install it

**By default the installer erases every disk.** The computer needs Internet access to download the OS image.

1. On the [control page](control.md), choose **+ → PC or laptop → Managed desktop**. Give it a name and a
   [group](network.md#access-control).
2. Open **Settings → Installation**. To erase only one disk, set **Install disk** to its device name,
   such as `/dev/nvme0n1`, instead of `all`. Choose **Operating system**, **Keyboard layout** and
   **Network-managed LUKS password**. Without a cable, set **Wi-Fi SSID** and **Wi-Fi password**.
3. Under **Disk**, select a Tang server at the site for automatic unlock. For a first start away from
   your sites, turn on **Install over VPN** under **Installation**. Press **Save**.
4. In the desktop's ⋮ menu, choose **Make install media…**. When the job finishes, press **Download**
   on **Overview** and write the file to a USB stick. In Kiwi Server, **Write stick…** on **Overview** writes it.
5. Start the computer from the stick. When it switches off, remove the stick and start the computer
   again within 14 days of making the media to enrol it. Delete the ISO and wipe the stick. They contain the LUKS password
   and, with **Install over VPN**, a one-time VPN key with the desktop's group access.

Phoenix Desktop can use Tang servers from the first boot. On Bluefin Classic, Bluefin Classic DX and
Fedora Silverblue, have the LUKS password ready until the machine agent binds the disk to the Tang servers.

## User rights

| | |
|---|---|
| log in with their network account, also away from the network once they have logged in there | yes |
| open the services their group may reach, without a warning about certificates | yes |
| keep files and settings of their own on it | yes |
| use a terminal and run their own shell scripts | with **Tech** or **Admin** on desktops with `fapolicyd` |
| install or remove software for the whole computer | no, only the network's admins |
| change full or split tunnel | only where an admin allows it (*User choice*) |
| turn the kill switch off | no |

## Look after it

On its page under **Devices**:

- **Update OS** fetches the newest system now. It counts from the next start, and the old system stays on the disk.
- **Restart** starts it again. Whoever is logged in sees a notice and has five minutes to save.
- **Settings**, *Apps*: a new one has Firefox and LibreOffice. Tick others, or name any app of Flathub. They are installed for everyone
  on it, and uninstalled when you take them off. *Apply profile* brings it at once.
- **Apply profile** sets the VPN, the certificates and the logins up again.
- On the control page, open **Overview → LUKS password → Show** if you need to type the password at boot.

If a new system does not work, choose the older entry in the boot menu, or run `sudo bootc rollback` and restart. The person's files are not
touched either way.

## Limits

- The network's accounts are for desktops with Fedora Silverblue, Bluefin Classic, Bluefin Classic DX or Phoenix Desktop. Windows and macOS are not managed.
- At its first start the computer has to reach the control node. At a site of yours it does. For a person's home, switch on
  **Install over VPN** in its settings before you make its install media.
- When the connection is lost while the login screen is up, the first try may be refused. The second one works.
- A Wi-Fi with a login page, as in hotels and trains: in full tunnel the kill switch blocks that page. Log in to the Wi-Fi with a phone and
  share its connection over USB (*USB tethering*). Many Android phones share their Wi-Fi that way, an iPhone only its mobile data.
- Firefox gets the network's certificates. Other browsers from Flathub have lists of their own and may warn.
- Firefox sends no telemetry and runs no studies, and takes no extensions but the admins' (Firefox policies; one a person added is removed).
