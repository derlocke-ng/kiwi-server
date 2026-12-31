# Add a phone or PC

Your services open only on devices that are on your network's VPN. Each phone, tablet and computer is added once. It then reaches the
network from anywhere, at the office and away.

Open the [control page](control.md), press **+** beside the network's name, and choose **Smartphone** or **PC or laptop**. Kiwi Server has
the same steps under *Devices*.

![Add device: the first step asks for the kind, Smartphone or PC or laptop](images/add-device.png)

## An Android phone

1. Install Kiwi on the phone: [how](https://kiwi-network.eu/docs/server/kiwi/install/).
2. On the control page, give the phone a name and choose its group. The page says what each group may reach.
3. If the network has groups, *Controller* picks one with *Admin services* and offers only such groups.
   Untick it if the phone should only use the VPN.
4. Scan the QR code with Kiwi. A controller invite works once, within 15 minutes. [Put a phone on the network](https://kiwi-network.eu/docs/server/kiwi/join/) shows where to press.

With a split tunnel, leave Android's *Block connections without VPN* off or the phone loses Internet access.

The very first controller phone needs a minute more: the page prepares the machines for it and then asks you to make the code again.

## An iPhone, a tablet, or a laptop that only needs the VPN

1. Install the [WireGuard app](https://www.wireguard.com/install/) on the device.
2. On the control page, choose *Smartphone* without *Controller*, or *PC or laptop* and then *VPN only*.
3. Choose what goes through the VPN. With *Full tunnel* everything does, the Internet too. With *Split tunnel* only your network does, and
   the device keeps its own Internet.
4. Scan the QR code with the WireGuard app. On a computer, import the config file instead.
5. Under **Devices → CA certificate**, press **Download**. Install and trust `kiwiCA.pem` on the device.

## A Linux PC that the network looks after

The network can keep a computer's VPN, certificate, disk encryption and updates in order. Choose *PC or laptop*, and then one of these:

| | Who decides |
|---|---|
| **Desktop** | its person is the admin, the network helps |
| **Managed desktop** | the network sets its settings, and people log in with the network's accounts: [Managed desktops](managed-desktops.md) |

The page shows an enrolment code. Type it into [Kiwi Agent](https://github.com/derlocke-ng/kiwi-agent) on that computer, under *Enrol…*.
The code works once, within a day. [Desktops](machines-reference.md#desktops) has the details.

## Say whose it is

**Person** at *Add device* takes the name of who uses the device. It may stay empty. With the accounts app it is an account, without it a
name you type once. Without Accounts, a network where nobody was named yet does not ask. Use **⋮ → Person…** at the device.
The name gives no rights. It tells [**Offboard…**](control-reference.md#offboard-a-person) which devices to take off the VPN.

Admins can choose **Person → New account…** and must choose a role for a new controller.
Copy the reset link beside the QR code, installer or invite before leaving the page.

## Change or remove a device

**Devices** lists all of them. The ⋮ at a device shows its QR code again, changes its tunnel or its VPN groups, or
removes it.

Choose **VPN groups…** in the device's ⋮ menu, tick its groups and press **Save**.
A desktop has the same list at the top of **Settings**. The device keeps its VPN address and config.
The groups' permissions add up. **Blocked** in [Access rules](network.md) wins over any other group's **Allowed**.

A new device without a group reaches nothing. An older device marked **No group: everything** keeps that access
until you change its groups and apply the change. **Waits for Apply** tells you what the previous rules still allow
or block. Press **Apply** for each machine listed.

Is a phone lost? Press **Remove…** at once. Its connection ends immediately, and nobody can come in with it. If it also managed the
network, remove it under **Controllers** too. [Recovery](recovery.md#a-device-was-lost-or-stolen) says what else to think of.

## A whole site, without an app

A printer, a desk phone or a meeting-room screen cannot run a VPN app. If a machine at the site is a *gateway*, set its address as the DNS
server and default gateway on the device or in the site's router. This sends Internet traffic through the VPN too.
To send only VPN traffic that way, use a [static route](routers.md).
