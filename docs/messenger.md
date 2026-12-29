# Your own messenger

With the app **XMPP**, your people chat on your own server: single chats, groups, files and calls, with the history on every device. Nobody has
to give a phone number.

## Set it up

1. On the [control page](control.md), open a machine, then **Settings**, and tick **XMPP (ejabberd)**.
2. Choose its exposure:
   - **Only your network**: leave *Public domain* empty. People need your VPN.
   - **The whole Internet**: point a DNS record such as `chat.example.org` directly at the master, without an HTTP proxy.
     On a node, enter the name under **Exposure** in *jabber.<machine> from the Internet*. On a master, set *Public domain* and turn on *Public* for the reverse proxy.
3. Save and press **Apply**. For a public service on a node, [apply the master first](public-services.md).

## Bring people in

Everyone opens `https://<your chat's name>/join`:

| | |
|---|---|
| **Invite code** | you make a code under **Accounts**, *XMPP invite code…*, and the person chooses a name and a password |
| **Sign-up request** | the person asks, and you press **Review**, then **Accept**, under **Accounts**. The person returns to `/join` with the request code to see the password once |
| **Registration** | anyone can make an address. Off unless you switch it on |

These addresses are separate from the [accounts](accounts.md) for your other services.

## Apps to chat with

| On | App |
|---|---|
| Android | Conversations |
| iPhone, Mac | Monal |
| Linux, Windows | Dino, Gajim |

People enter their address, like `anna@chat.example.org`, and their password.

## More

Two separate servers, Tor, and every setting: [XMPP in detail](roles-reference.md#xmpp-ejabberd).
