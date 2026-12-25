"""The port sshd listens on, `admin.ssh_port` (22 unless set). Fewer bots knock on another
port; fail2ban and a rate limit (the fail2ban module) deal with the rest.

Moving the port never locks the fleet out: sshd listens on 22 and the new port at first, the
host's firewall and SELinux are told, `sshd -t` checks the result; only once kiwi-server has
logged in over the new port is 22 dropped. Back to 22: `ssh_port: 22` and one apply with
`--ssh ssh://user@address:PORT`, the port it listens on now. Over the VPN 22 answers all the time, a redirect on the machine to
sshd's own port (kiwi-modules, mesh): there sshd takes 22 too first, this apply's rules let the redirect go, and the first
apply that comes in on sshd's own 22 closes the old port.
"""
from . import remote, util

DROP_IN = "/etc/ssh/sshd_config.d/30-kiwi-port.conf"

_SCRIPT = r"""
set -e
port=%(port)d
keep22=%(keep22)d
conf=%(conf)s
svc=$(systemctl is-active -q sshd.service 2>/dev/null && echo sshd || echo ssh)
if [ "$port" = 22 ]; then
    [ -f "$conf" ] || exit 0          # never moved: the port in the target is a forward in front of 22
    rm -f "$conf"
    echo moved-back
    if command -v semodule >/dev/null && semodule -l 2>/dev/null | grep -qx kiwi-ssh-port; then semodule -r kiwi-ssh-port; fi
else
    if command -v getenforce >/dev/null && [ "$(getenforce)" != Disabled ]; then
        if command -v semanage >/dev/null; then
            semanage port -l | grep -qE "^ssh_port_t .*[ ,]$port(,|$)" || semanage port -a -t ssh_port_t -p tcp "$port" \
                || semanage port -m -t ssh_port_t -p tcp "$port"
        elif command -v semodule >/dev/null; then
            # Fedora CoreOS has no semanage: the port's label as a policy module of its own. Only when it is not there
            # yet: semodule builds the whole policy anew (16 s on a small master, and what it forwards stalls meanwhile)
            want=$(printf '(portcon tcp %%s (system_u object_r ssh_port_t ((s0)(s0))))' "$port")
            if [ "$(cat /etc/selinux/kiwi-ssh-port.cil 2>/dev/null)" != "$want" ] || ! semodule -l 2>/dev/null | grep -qx kiwi-ssh-port; then
                printf '%%s\n' "$want" > /etc/selinux/kiwi-ssh-port.cil
                semodule -i /etc/selinux/kiwi-ssh-port.cil
            fi
        else
            echo "SELinux is on and neither semanage nor semodule is here: port $port left out" >&2; exit 3
        fi
    fi
    if systemctl is-active -q firewalld 2>/dev/null; then
        firewall-cmd -q --query-port="$port/tcp" || { firewall-cmd -q --permanent --add-port="$port/tcp"; firewall-cmd -q --add-port="$port/tcp"; }
    elif command -v ufw >/dev/null && ufw status | grep -q '^Status: active'; then
        ufw allow "$port/tcp" >/dev/null
    elif command -v nft >/dev/null && nft list table inet kiwi >/dev/null 2>&1; then
        # the network's own firewall (baseline.py; not on uCore): until its next apply writes the port into its file
        nft add element inet kiwi ssh_ports "{ $port }"
    fi
    { [ "$keep22" = 1 ] && echo "Port 22"; echo "Port $port"; } > "$conf.new"
    # as it was, and sshd listens there: nothing to reload (an apply that changes nothing touches nothing)
    if [ "$(cat "$conf.new")" = "$(cat "$conf" 2>/dev/null)" ] && ss -Hltn "sport = :$port" 2>/dev/null | grep -q .; then same=1; fi
    mv "$conf.new" "$conf"
fi
if ! sshd -t; then
    rm -f "$conf"; echo "sshd refused the port setting: left out" >&2; exit 1
fi
[ -n "${same:-}" ] || systemctl reload "$svc"
"""


_BACK = r"""
set -e
conf=%(conf)s
[ -f "$conf" ] || exit 0              # never moved
# the port sshd itself sees for this login (sudo drops SSH_CONNECTION: read from the session above)
came="" p=$$
while [ -z "$came" ] && [ "${p:-0}" -gt 1 ]; do
    came=$(tr '\0' '\n' < "%(proc)s/$p/environ" 2>/dev/null | sed -n 's/^SSH_CONNECTION=.* //p')
    p=$(sed -n 's/^PPid:[^0-9]*//p' "%(proc)s/$p/status" 2>/dev/null)
done
if [ "$came" = 22 ]; then echo alone; exit 0; fi
if ! grep -qx "Port 22" "$conf"; then # 22 leads to its other port: it takes both, until nothing leads there any more
    cp "$conf" "$conf.was"
    { echo "Port 22"; cat "$conf.was"; } > "$conf.new"; mv "$conf.new" "$conf"
    if ! sshd -t; then mv "$conf.was" "$conf"; echo "sshd refused port 22 beside its own: left as it was" >&2; exit 1; fi
    rm -f "$conf.was"
    if command -v nft >/dev/null && nft list table inet kiwi >/dev/null 2>&1; then nft add element inet kiwi ssh_ports "{ 22 }"; fi
    svc=$(systemctl is-active -q sshd.service 2>/dev/null && echo sshd || echo ssh)
    systemctl reload "$svc"
fi
echo both
"""


def _run(tgt, port, keep22):
    return remote.run(tgt, _SCRIPT % {"port": port, "keep22": 1 if keep22 else 0, "conf": DROP_IN})


def ensure(h, tgt):
    """Bring sshd to admin.ssh_port over the connection `tgt` (which may still be port 22).
    Returns the target to use from now on."""
    port = int(h.admin.get("ssh_port") or 22)
    if port == 22:
        if remote.port_of(tgt) == 22:   # there already, or over the VPN's redirect while sshd is on another port
            state = remote.run(tgt, _BACK % {"conf": DROP_IN, "proc": "/proc"}) or b""
            if b"both" in state:
                util.say("%s: sshd listens on port 22 again; its other port closes with a later apply" % h.name)
            elif b"alone" in state:
                _run(tgt, 22, False)
                util.say("%s: sshd listens on port 22 only" % h.name)
            return tgt
        if b"moved-back" in (_run(tgt, 22, False) or b""):   # back to 22, over the port it is on now
            return remote.with_port(tgt, 22)
        return tgt                      # sshd was on 22 all along, behind a forwarded port
    if remote.port_of(tgt) == port:
        _run(tgt, port, False)          # there already: keeps the firewall and SELinux told
        return tgt
    _run(tgt, port, True)               # both, until the new one is proven
    new = remote.with_port(tgt, port)
    if remote.run_ok(new):
        _run(new, port, False)
        util.say("%s: sshd listens on port %d now, 22 is closed" % (h.name, port))
        return new
    util.warn("%s: port %d does not answer from here (a firewall in front?): sshd keeps 22 too" % (h.name, port))
    return tgt
