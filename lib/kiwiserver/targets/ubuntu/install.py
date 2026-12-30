"""The live installer reads the answers again after the guard selects the disk and NIC."""
import hashlib
from pathlib import Path

import yaml

from ... import address, datadisk, luks, unlock
from .. import ROLE_DIR, ROLE_SCRIPT, agent_files, role_unit
from ..debian.install import CDROM_DIR, MARK
from . import BLOCK, boot, encrypted, updates


def storage(crypto):
    # Until the guard succeeds this path cannot match a disk. Every partition
    # references this one action, including the installer for the boot loader.
    locked = "/dev/kiwi-guard-required"
    actions = [
        dict(id="disk", type="disk", path=locked, match={"path": locked}, ptable="gpt", wipe="superblock-recursive"),
        dict(id="firmware", type="partition", device="disk", size="1G", flag="boot", grub_device=True),
        dict(id="efi-fs", type="format", volume="firmware", fstype="fat32"),
        dict(id="boot", type="partition", device="disk", size="2G"),
        dict(id="boot-fs", type="format", volume="boot", fstype="ext4", label="kiwi-boot"),
        dict(id="system", type="partition", device="disk", size=-1),
    ]
    if crypto:
        actions.append(dict(id="crypt", type="dm_crypt", dm_name="kiwi-crypt", volume="system",
                            keyfile=CDROM_DIR + "/luks.key"))
    actions.extend([
        dict(id="vg", type="lvm_volgroup", name="kiwi-vg", devices=["crypt" if crypto else "system"]),
        dict(id="root", type="lvm_partition", name="root", volgroup="vg", size=-1),
        dict(id="root-fs", type="format", volume="root", fstype="ext4"),
        dict(id="root-mount", type="mount", device="root-fs", path="/"),
        dict(id="boot-mount", type="mount", device="boot-fs", path="/boot"),
        dict(id="efi-mount", type="mount", device="efi-fs", path="/boot/efi"),
    ])
    return {"swap": {"size": 0}, "config": actions}


def network(host):
    iface = host.cfg["network"].get("interface") or "kiwi-auto"
    net = address.wanted(host)
    link = {"dhcp4": not net}
    if net:
        cidr, gateway, dns = net
        link.update(addresses=[cidr], routes=[{"to": "default", "via": gateway}], nameservers={"addresses": dns})
    return dict(version=2, renderer="networkd", ethernets={iface: link})


def answers(host):
    c, admin = host.cfg, host.admin
    packages = ["sudo", "curl", "ca-certificates", "git", "gnupg", "lvm2", "unattended-upgrades", "needrestart", "python3-yaml", "iputils-ping"]
    if encrypted(c):
        packages.extend(boot.PACKAGES)
    a = {
        "version": 1, "locale": c["locale"], "keyboard": {"layout": c["keyboard"]}, "timezone": c["timezone"],
        "identity": dict(username=admin["user"], hostname=host.short_name, password=host.password_hash() or "!"),
        "ssh": {"install-server": True, "authorized-keys": host.ssh_keys(), "allow-pw": bool(admin["ssh_password_auth"])},
        "network": network(host),
        "early-commands": [["sh", "-ec", "cd /cdrom && sha256sum -c kiwi-server/SHA256SUMS && exec python3 kiwi-server/guard.py"]],
        "storage": storage(encrypted(c)),
        "packages": list(dict.fromkeys(packages + c[BLOCK]["packages"])),
        "updates": "security",
        "late-commands": [["sh", CDROM_DIR + "/late.sh"]],
        "shutdown": c["install"].get("on_done") or "poweroff",
    }
    return yaml.safe_dump({"autoinstall": a}, sort_keys=False)


def late(host):
    groups = [str(g) for g in host.admin.get("groups") or [] if g not in ("sudo", "docker")]
    commands = [
        "#!/bin/sh", "set -eu", "S=" + CDROM_DIR, "T=/target",
        "inside() { curtin in-target --target=/target -- \"$@\"; }",
        "install -d -m 0700 $T" + ROLE_DIR,
        "install -D -m 0755 $S/kiwi-netplan $T/usr/local/sbin/kiwi-netplan",
        "python3 $S/kiwi-netplan install $T",
        "install -D -m 0644 $S/disable-cloud-network.cfg $T/etc/cloud/cloud.cfg.d/99-kiwi-network.cfg",
        "inside netplan generate",
        "install -m 0700 $S/role.sh $T" + ROLE_SCRIPT,
        "install -m 0644 $S/kiwi-role.service $T/etc/systemd/system/",
        "install -m 0440 $S/sudoers-kiwi $T/etc/sudoers.d/kiwi-admin",
        "install -m 0644 $S/sshd-kiwi.conf $T/etc/ssh/sshd_config.d/00-kiwi.conf",
        "if [ -s $S/motd ]; then install -m 0644 $S/motd $T/etc/motd; fi",
    ]
    for path in agent_files(host):
        commands.append("install -m %s $S/%s $T%s" % ("0600" if path.endswith(".key") else "0700", Path(path).name, path))
    # Subiquity creates the identity through cloud-init on first boot.
    if groups:
        commands.append("install -m 0644 $S/groups.cfg $T/etc/cloud/cloud.cfg.d/95-kiwi-groups.cfg")
    for path, _, mode in updates.installed_files(host):
        commands.append("install -D -m %04o $S/%s $T%s" % (mode, Path(path).name, path))
    commands.append("inside systemctl enable apt-daily-upgrade.timer")
    if host.updates()["enabled"]:
        commands.append("inside systemctl enable kiwi-reboot-if-required.timer")
    if encrypted(host.cfg):
        commands += [
            'dev=$(cryptsetup status kiwi-crypt | awk \'$1 == "device:" {print $2}\')',
            'cryptsetup isLuks --type luks2 "$dev"',
            'cryptsetup open --test-passphrase --key-file "$S/luks.key" "$dev"',
            # The installer can use the media key. The installed system must always ask.
            r"sed -i '/^kiwi-crypt[[:space:]]/s|/cdrom/kiwi-server/luks.key|none|' $T/etc/crypttab",
            """awk '$1 == "kiwi-crypt" && $3 == "none" { ok=1 } END { exit !ok }' $T/etc/crypttab""",
        ]
        commands += [
            "install -m 0700 $S/boot.sh $T/root/kiwi-boot.sh",
            "install -m 0700 $S/guard-restart.sh $T/root/kiwi-guard-restart.sh",
            "inside sh /root/kiwi-guard-restart.sh",
        ]
        if host.cfg["unlock"]["ssh"]:
            # The installer can close stdin before entering the target. Redirect inside it.
            commands += ["install -m 0600 $S/boot-authorized_keys $T/root/kiwi-boot.keys",
                         "inside sh -ec 'sh /root/kiwi-boot.sh < /root/kiwi-boot.keys'",
                         "rm -f $T/root/kiwi-boot.keys"]
        else:
            commands.append("inside sh /root/kiwi-boot.sh")
        commands.append("rm -f $T/root/kiwi-boot.sh $T/root/kiwi-guard-restart.sh")
    commands += [
        "inside systemctl enable kiwi-role.service",
        "test -s $S/media-id",
        'echo "%s $(cat $S/media-id) $(date -u +%%Y-%%m-%%dT%%H:%%MZ)" > $T/boot/%s' % (host.name, MARK),
    ]
    return "\n".join(commands) + "\n"


def payload(host, script, answers_text):
    admin = host.admin
    data = datadisk.media_sh(host)
    files = {
        "kiwi-netplan": (Path(__file__).with_name("netplan.py").read_text(), 0o755),
        "disable-cloud-network.cfg": ("network: {config: disabled}\n", 0o644),
        "guard.py": (Path(__file__).with_name("guard.py").read_text(), 0o644),
        "disk": (str(host.cfg.get("disk") or "") + "\n", 0o600),
        "data-disks.sh": ("set -eu\n" + data + ('kiwi_data_disks auto\necho "$KIWI_DATA"\n' if data else ""), 0o600),
        "late.sh": (late(host), 0o700),
        "role.sh": (script, 0o600),
        "kiwi-role.service": (role_unit(host), 0o644),
        "sudoers-kiwi": ("%s ALL=(ALL) NOPASSWD: ALL\n" % admin["user"], 0o440),
        "sshd-kiwi.conf": ("Port %d\nPermitRootLogin no\nPasswordAuthentication %s\n" % (admin["ssh_port"], "yes" if admin["ssh_password_auth"] else "no"), 0o644),
        "authorized_keys": ("".join(k + "\n" for k in host.ssh_keys()), 0o600),
        "motd": (str(host.cfg.get("motd") or "").rstrip(), 0o644),
    }
    if encrypted(host.cfg):
        files["luks.key"] = (luks.install_key(host), 0o600)
        files["boot.sh"] = (boot.prepare(host, []), 0o700)
        files["guard-restart.sh"] = (unlock.INSTALL_KEY_GUARD, 0o700)
        if host.cfg["unlock"]["ssh"]:
            files["boot-authorized_keys"] = (unlock.authorized_line(host) + "\n", 0o600)
    if admin.get("groups"):
        cmd = ["usermod", "-aG", ",".join(g for g in admin["groups"] if g != "docker"), admin["user"]]
        files["groups.cfg"] = (yaml.safe_dump({"runcmd": [cmd]}), 0o644)
    for path, (text, _) in agent_files(host).items():
        files[Path(path).name] = (text, 0o600)
    for path, text, mode in updates.installed_files(host):
        files[Path(path).name] = (text, mode)
    checks = {"autoinstall.yaml": answers_text, **{"kiwi-server/" + name: text for name, (text, _) in files.items()}}
    sums = "".join("%s  %s\n" % (hashlib.sha256(text.encode()).hexdigest(), name) for name, text in checks.items())
    files["SHA256SUMS"] = (sums, 0o600)
    return files
