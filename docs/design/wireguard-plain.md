# The master's VPN server

The network keeps each master's WireGuard key, address and peers in
`secrets/wg-easy/NAME.json`. The network backup includes this file.
When you set up the master again, devices keep their addresses and keys.

Kiwi Server writes `secrets/wg-easy/NAME.conf` for the master and each
[standby master](standby.md). Each gets the same file as `wg0.conf`.
[Two masters in use](two-masters.md) each have their own key and address.
A device on both uses the same key on both. A [phone](phone-vpn.md) can
make its own key and give the network just the public key.

## When a device joins or leaves

Kiwi Server sends the new `wg0.conf` to each master that answers.
The VPN server starts with `wg-quick` and loads changes with `wg syncconf`.
The other peers stay connected. A master that was off gets the file with
its next update.

The server checks the file every ten seconds. A signal (`USR1`) asks it to
load the file at once. It writes the file's SHA-256 to `/run/kiwi-wg0.loaded`.
When a phone joins, `enroll` waits up to five seconds for each master that
answers. Its `--porcelain` output says which masters have the key.

A master skips the peers listed in `cut-keys` beside `wg0.conf`. Each entry
has the peer's ID and public key. This keeps a device that was [cut off](controllers.md)
off the VPN even after a restart. A new place has its own ID.
