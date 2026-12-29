# The control page

The control page is where you look after your network, in a browser. It shows how every machine is, says what needs a look, and has a
button for what to do about it. It runs on a machine at your own site, the *control node*, and opens only on your VPN.

![Overview on the control page: a red line says that 2 of 9 machines are critical or unreachable; below it are the numbers of machines, containers, backups and devices, and a list of problems, each with a button](images/control-home.png)

## Open it

1. Use a phone or PC that is on your network's VPN. None yet? [Your first network](first-network.md) adds the first one.
2. Open `https://control.<domain>`, for example `https://control.home`.
3. Log in with the network password you chose at setup or with your admin account.

The page locks after 5 minutes without a click or a key, in every tab. Unlock it with what you logged in with: it goes on where it was, and
what you typed is still there. **Switch user** logs you out and shows the login page. **Lock now** is in the ☰ menu. 12 hours after the login
you are logged out. Another time, or never: **Network settings**, *Security*, **Lock after**.

If you lost the password, choose **Forgot the password?** on the login page or
**Controllers → This controller → Network password → New…** in Kiwi Server. Use the recovery key to set a new password.
If you lost both, use an admin controller. In Kiwi Server choose **Controllers → This controller → Credential reset → Ask…**.
The wait is 24 hours unless a second admin controller confirms the request
([how it works](control-reference.md#the-password-and-the-recovery-key-are-both-lost)).

The Android app [Kiwi](https://kiwi-network.eu/docs/server/kiwi/) and the Linux app [Kiwi Server](gui.md) do the same work with the same
words.

## Where to find what

| You want to | Go to |
|---|---|
| see whether everything is well | **Overview** |
| add a phone, a PC, a machine, an app or a person | **+**, beside the network's name |
| open an app, or look up its password | **Services** |
| see one machine, its apps and its settings | **Machines**, then its name |
| take a lost phone off the network | **Devices** |
| invite someone, or reset a login | **Accounts** |
| set access per group | **Access rules** |
| back up now, or bring something back | **Backups** |
| know what to do when something is lost | **Recovery plan** |
| see how each machine's disk is unlocked at boot | **Disk unlock** |
| see who changed what | **Activity** (the audit log) |
| change what every machine takes | **Network settings** |
| add or remove a computer or phone that manages the network | **Controllers** ([Controllers](controllers.md)) |
| check that every name of the network answers | **Services**, **Check names** |

## When something is wrong

Overview lists every problem with what it means and a button that helps. A red dot means that something does not work now. A yellow one means
that you should look at it soon.

Some warnings are there on purpose, for example about a disk you decided not to encrypt. Press **Mute**, and it becomes a note on the
machine's page. Something that is broken cannot be muted.

You can also be told by email or on your phone. Set that up under **Network settings**, *Notifications*.

## Change something

Change a setting on the machine's page under **Settings** and save it. The page checks it first. If the machine needs it, Overview shows
**Not applied yet** with the button **Apply**. An app may restart then, so you choose the moment.

## Update the network

Machines install their updates automatically and restart for them only in the hours you allow; **Update network** restarts a machine at once when its update needs it. When a new release of kiwi-server changes
something on your machines, Overview offers **Update network**. It updates the control page too, so the page is away for a moment.

## After a power cut

The control page keeps your network's passwords and keys encrypted, and opens them when you log in. Closing the secret store with **Close** stops automatic jobs until it opens again. When the control node restarts:

- **Its disk is encrypted**: it opens them automatically.
- **Its disk is not encrypted**: log in once, unless a Tang server on another machine opens them (its settings, *Disk unlock*). Until then the machines keep running, but nobody looks after them.

## You have no control node yet

The starter stick gives you a control node when you set up its machine. On Linux the usual presets leave it out.
After setup use *Next steps → Set up control node → Set up…* in Kiwi Server, or go to **Controllers**, *Kept on*, **Change…**, and choose
**Control node…**. Pick a machine at your own site, never the rented server: whoever breaks into the control node has every password of the network.

## More

- People who only use the network have a page of their own, without a login: `https://status.<machine>.<domain>` shows whether each app works.
- The details, and the API for programs: [The control node in detail](control-reference.md).
