# The status page and notifications

The network tells people whether everything works, and tells you when it does not.

## The status page

`https://status.<machine>.<domain>` is for everyone on the network and needs no login. The machine is your control node, for example
`https://status.papaya.home`. The page shows:

- every service, what it is for, and whether it works now
- how often each was reachable in the last 90 days
- when machines restart for updates, and what went wrong in the last seven days
- the game servers, and how to get an account

It shows no settings and no admin pages. The name of a single machine, such as `https://lychee.home`, opens the part about that machine.

### For people outside your network

You can show the same page on the Internet, with only the services that are open to the Internet. Open your control node's *Settings* and
give it a public name for the status page. Nothing about your machines, games or VPN appears there.

## Get told when something is wrong

Open **Network settings** on the control page and fill in one or more of these under *Notifications*:

| Field | What it does |
|---|---|
| *Mail to*, *SMTP server* | sends an email. Your mail provider tells you the server's name |
| *ntfy topic* | shows a message on your phone, with the free app [ntfy](https://ntfy.sh). Choose a topic name that nobody can guess |
| *Webhook* | sends the message to another program, such as a chat room or an SMS service |

Press **Send test notification** to try it.

You hear about something once it has been wrong for ten minutes, and again when it is well. If a machine that others depend on is
unreachable, you hear after two minutes, and then every 15 minutes until someone presses **Acknowledge** on Overview or in the message.

### When the control node itself is off

Then it cannot tell you. Enter an address from a service such as [healthchecks.io](https://healthchecks.io) under *Heartbeat*. Your network
calls it after every check, and the service tells you when the calls stop.

## More pages it can serve

- **Games**: people can start and stop game servers themselves, without being admins: [The game page](control-reference.md#the-game-page).
- **A website**: a few pages of your own under your own name: [A website for strangers](control-reference.md#a-website-for-strangers).
