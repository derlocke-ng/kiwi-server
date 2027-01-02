# Recovery

Something is lost: an app's data, a machine, a phone, a whole site. For each case this page lists what happens automatically and what you do.

## Before anything happens

Open **Recovery plan** on the control page. It tells you whether you could bring everything back today, and what is missing. You need:

- your **recovery key**, on paper or in a password manager that runs on none of your machines
- a **network backup** away from your machines ([Backups](backups.md#the-file-you-keep-yourself)). Check that the offsite copy includes it
- **backups** of every machine with data, best with a copy at another place
- with an offsite copy, its **address, user name and password**, kept like the recovery key. If everything at home is lost,
  the new machine asks you for all three

## An app's data is wrong or was deleted

For one file, look in the app first: Nextcloud, Immich and others have a trash and older versions.

For the whole app, open **Backups**, press **Restore…** at the machine, and choose the app and the day. What the app has now is replaced.
If the restore stops partway through, press **Restore again**. **Start anyway** can cause phones and computers
that sync with the app to delete their files.

## A machine is lost or was replaced

The other machines keep running. Install a new one under the same name: open the lost machine's page, choose **Rebuild…**, and follow the steps.
When it is set up, it finds its backups and restores its data automatically unless its *Restore after rebuild* is *hold*.

Is it only *Waiting for unlock*? Then nothing is lost. Press **Unlock disk** on its page.

Do you need one of its apps right now? Another machine can take it from the backups:
[From a lost machine](backups-reference.md#from-a-lost-machine).

## The master is lost

The machines at your sites keep running and keep their data, but nothing reaches them from outside until the master is back.

- **At netcup**, first set `vps.server` to the replacement server's number. Update the master's public address if it changed.
  Open the master's page, choose **Rebuild…**, then **Install at netcup**. Check the number and address before you confirm.
  An install on disk erases everything on that server. A master in RAM starts from its OS image and only erases a configured scratch disk.
- **Anywhere else**: choose **Rebuild…** and start the server from the install media it makes.

The network remembers the master's VPN, so your devices and machines connect again without new codes. That works automatically if the master's address
is a name, or if the new server has the same address. Otherwise each device needs a new code.

A second server can take over within minutes: [A standby master](recovery-reference.md#the-master-is-lost).

## A device was lost or stolen

Open **Devices** and choose **Remove…** in the device's ⋮ menu. From then on the phone or laptop cannot come in any more. If it could also manage the network,
go on with [the case after the next](#a-controller-was-lost-or-stolen).

## A machine was stolen

An encrypted disk normally stays locked away from its Tang servers. If *Self-unlock* is armed, the TPM can
unlock it at the next restart. Anyone with the machine can read unencrypted disks.

1. Choose **Remove…** in the machine's ⋮ menu, then **Remove** to revoke its Tang keys.
2. Open **Recovery plan**, *Machine stolen*, **Rotate…**, and rotate the *Tang keys*, the SSH keys and the service secrets.
3. Install a new machine under its name. It brings the data back from the backups.

## A controller was lost or stolen

A controller is a phone or computer that manages the network, so it knows the network's keys.

1. Open **Controllers**, the ⋮ at the lost one, and **Lost or stolen…**. *Rotate keys* opens: rotate each kind of key there. Then **Remove…** in the same ⋮ takes it off.
2. Change the network password if the network has one and the controller knew it.
3. If you have an offsite copy, change the password at that provider too.

## The control node is lost and there is a spare

Open `https://control-spare.<domain>` on the VPN, enter the network password (the recovery key where admins have accounts) and press
**Take over**. The steps after it:
[Take over](control-reference.md#take-over). Without a spare, go on with the next case.

## The controller or control node with the network data is lost

The machines keep running and keep backing up. Only changes have to wait.

If you lost both the network password and the recovery key, an admin controller can request new ones in
Kiwi Server under **Controllers → This controller → Credential reset → Ask…**, or on a phone in Kiwi under
**More → Controllers → Credential reset → Ask…**.
[The reset](control-reference.md#the-password-and-the-recovery-key-are-both-lost) takes 24 hours unless another admin controller confirms it sooner.

1. Start a new machine from the [starter stick](getting-started.md#without-a-linux-computer-the-starter-stick) and choose **Restore network…**
   on its page. For each way back you need the setup code on its screen and the recovery key that goes with the backup.
2. Choose where the network backup comes from.

   - **Address of one of its machines**. Enter the address. Where admins had accounts the recovery key is enough. A network with
     one password also needs that password, as it was last: the page asks for it and keeps it. The new machine can fetch the backup only if the other one got a login for that when it
     received the backup. A network managed from Linux alone may lack it.
   - **From a file…** Choose the network backup you kept.
   - **From offsite copy…** Give the Offsite URL, user name and password. If asked, compare the SFTP host
     fingerprint with the provider's before sending again.

   When asked for a **New network password**, enter at least 12 characters twice. Keep it.

3. Check on Overview whether all your machines are there. Untick the controllers you removed since that network backup, then press **Publish network**.
4. Put the phone or PC you hold on the VPN. If it is already on, switch it off and on again. If it is not one of the devices in the network
   backup, add it under **Devices** first.
5. Press **Set up** on the card *This machine takes the place of …*. Never switch the lost machine on again after that.

If it was stolen, rotate the keys as for a stolen controller. If the machines say **Newer service secrets**, the network backup is older than
your last rotation: open **Rotate keys** and rotate the service secrets.

## A whole site is gone

Go in this order:

1. The network, from the network backup you kept elsewhere or from the offsite copy: the case above.
2. The addresses, if the new connection has others: change them in each machine's settings before you install it.
3. The master, if it was lost too.
4. The backup servers of that site, and its machines that unlock others.
5. All other machines of that site. Each brings its data back if its backups were kept elsewhere.

## More

The commands for every case, and what the report checks: [Recovery in detail](recovery-reference.md).
