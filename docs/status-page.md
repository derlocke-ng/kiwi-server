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

The public page shows only public services. [Point a name at the master](public-services.md) and enter it in
*status.<machine> from the Internet* under **Settings → Exposure** for the control app. Save and apply the master first, then the control node.

## Get told when something is wrong

Open **Network settings** on the control page and fill in one or more of these under *Notifications*:

| Field | What it does |
|---|---|
| *Mail to*, *SMTP server* | sends email. If the server requires a login, fill in *SMTP user* and *SMTP password* |
| *ntfy topic* | shows a message on your phone, with the free app [ntfy](https://ntfy.sh). Enter the full topic URL, such as `https://ntfy.sh/your-private-topic` |
| *Webhook* | sends the message to another program, such as a chat room or an SMS service |

Press **Send test notification** to try it.

You hear about something once it has been wrong for ten minutes, and again when it is well. If a machine that others depend on is
unreachable, you hear after two minutes, and then every 15 minutes until someone presses **Acknowledge** on Overview or in the message.

### When the control node itself is off

Then it cannot tell you. Enter an address from a service such as [healthchecks.io](https://healthchecks.io) under *Heartbeat*. Your network
calls it after every check, and the service tells you when the calls stop.

## More pages it can serve

- **Games**: people with the **Game page** right can start and stop game servers: [The game page](control-reference.md#the-game-page).
- **A website**: a few pages of your own under your own name: [A website for strangers](control-reference.md#a-website-for-strangers).
