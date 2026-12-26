# Your own messenger

With the app **XMPP**, your people chat on your own server: single chats, groups, files and calls, with the history on every device. Nobody has
to give a phone number.

## Set it up

1. On the [control page](control.md), open a machine, then **Settings**, and tick **XMPP (ejabberd)**.
2. Choose its exposure:
   - **Only your network**: leave *Public domain* empty. People need your VPN.
   - **The whole Internet**: enter a domain of yours, such as `chat.example.org`, under *Public domain*. Let that name point at your rented
     server, and [open the machine to the Internet](public-services.md). People can then also write with other XMPP servers.
3. Save, and press **Apply**.

## Bring people in

Everyone opens `https://<your chat's name>/join`:

| | |
|---|---|
| **Invite code** | you make a code under **Accounts**, *XMPP invite code…*, and the person chooses a name and a password |
| **Sign-up request** | the person asks, and you press **Review**, then **Accept**, under **Accounts** |
| **Registration** | anyone can make an address. Off unless you switch it on |

These addresses are separate from the [accounts](accounts.md) for your other services.

## Apps to chat with

| On | App |
|---|---|
| Android | Conversations |
| iPhone, Mac | Monal |
| Linux, Windows | Dino, Gajim |

People enter their address, like `anna@chat.example.org`, and their password.

Logging in from the Internet, over the VPN and through Tor has been tried. Groups, files, calls and writing with other servers have not been tried yet.

## More

Two separate servers, Tor, and every setting: [XMPP in detail](roles-reference.md#xmpp-ejabberd).
