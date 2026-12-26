# Managed desktops

A managed desktop is a computer that the network looks after: an office PC or a company laptop. Its people log in with their account of the
network, the same one that opens Nextcloud, and are no administrators on it. The network keeps its VPN, its certificates, its disk's
password and its updates.

For a computer whose person looks after it themselves, choose **Desktop** instead: [Add a phone or PC](add-devices.md).

## Before the first one

1. **Accounts.** A machine of yours runs the app *Accounts*: [Accounts for people](accounts.md). Without it nobody can log in.
2. **Single sign-on.** On **Accounts**, press **Enable single sign-on** at Nextcloud and the others, so people need one password for all.
3. **Login rights.** At a person's account, turn on **Desktop login**. With **Admin** they may also use `sudo` on the managed desktops.

## Install it

The computer's disk is erased.

1. On the [control page](control.md), press **+**, choose **PC or laptop**, then **Managed desktop**. Give it a name and a group. The group
   sets its access: [Access control](network.md#access-control).
2. Open its **Settings**. Choose the operating system, the keyboard layout, and **Network-managed LUKS password**. At *Disk*, tick a Tang
   server at the computer's site: the disk then unlocks automatically at every start. Will it start at a person's home, with no machine of yours
   near it? Then switch on **Install over VPN**. Its install media then carry a one-time VPN key, so keep the stick safe until it is used:
   until then the key reaches what the desktop's group reaches.
3. Press **Make install media…** on its page, then **Download**, and write the file to a USB stick.
4. Start the computer from the stick. It installs without a question and switches itself off.
5. Take the stick out and switch the computer on. It joins the network automatically, within two weeks after the media were made.

*Phoenix Desktop* is made for this: it has everything for the logins and the disk in its image. Bluefin and Silverblue restart once to add it.

## User rights

| | |
|---|---|
| log in with their network account, also away from the network once they have logged in there | yes |
| open the services their group may reach, without a warning about certificates | yes |
| keep files and settings of their own on it | yes |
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
- **LUKS password** shows the disk's password, for a start where no Tang server answers.

If a new system does not work, choose the older entry in the boot menu, or run `sudo bootc rollback` and restart. The person's files are not
touched either way.

## Limits

- The network's accounts are for desktops with Fedora Silverblue, Bluefin or Phoenix Desktop. Windows and macOS are not managed.
- At its first start the computer has to reach the control node. At a site of yours it does. For a person's home, switch on
  **Install over VPN** in its settings before you make its install media.
- When the connection is lost while the login screen is up, the first try may be refused. The second one works.
- Firefox gets the network's certificates. Other browsers from Flathub have lists of their own and may warn.
- Firefox sends no telemetry and runs no studies, and takes no extensions but the admins' (Firefox policies; one a person added is removed).
