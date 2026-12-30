"""Use the vendor apt service with Kiwi's nonpersistent calendar and restart guards."""
from .. import on_calendar
from ..debian import install as debian

# Keep Canonical's release and security pockets, including entitled ESM sources.
# apt merges list entries unless the list is explicitly cleared first.
POLICY = '''#clear Unattended-Upgrade::Allowed-Origins;
#clear Unattended-Upgrade::Origins-Pattern;
Unattended-Upgrade::Allowed-Origins {
    "Ubuntu:resolute";
    "Ubuntu:resolute-security";
    "UbuntuESMApps:resolute-apps-security";
    "UbuntuESM:resolute-infra-security";
};
Unattended-Upgrade::Automatic-Reboot "false";
Unattended-Upgrade::Remove-Unused-Kernel-Packages "false";
Unattended-Upgrade::Remove-Unused-Dependencies "false";
Unattended-Upgrade::Remove-New-Unused-Dependencies "false";
'''

# Other services keep the distribution's normal needrestart policy.
NEEDRESTART = r'''$nrconf{override_rc}{qr(^(ssh|sshd|systemd-networkd|systemd-resolved)\.service$)} = 0;
$nrconf{override_rc}{qr(^(docker|containerd|podman|kiwi-agent|kiwi-stack)\.service$)} = 0;
1;
'''


def apt_files(host):
    return [(debian.APT_CONF + "/20auto-upgrades", debian.AUTO_UPGRADES if host.updates()["enabled"] else debian.AUTO_UPGRADES_OFF),
            (debian.APT_CONF + "/52kiwi-updates", POLICY)]


def window_files(host):
    script, service, timer = debian.window_files(host)
    unit = service[1].replace("[Unit]\n", "[Unit]\nAfter=apt-daily-upgrade.service\n")
    u = host.updates()
    calendar = ("[Timer]\nOnCalendar=\nOnCalendar=%s\nRandomizedDelaySec=0\nPersistent=false\n"
                % on_calendar(u["days"], u["time"]))
    return [script, (service[0], unit, *service[2:]), timer,
            ("/etc/systemd/system/apt-daily-upgrade.timer.d/kiwi-window.conf", calendar, 0o644, "apt-daily-upgrade.timer", ""),
            ("/etc/needrestart/conf.d/90-kiwi.conf", NEEDRESTART, 0o644, "", "/etc/needrestart/needrestart.conf")]


def installed_files(host):
    for path, text, mode, *_ in window_files(host):
        yield path, text, mode
    for path, text in apt_files(host):
        yield path, text, 0o644
