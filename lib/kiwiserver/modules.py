"""The module catalogue shared by the command line and the controllers."""
from kiwimodules import modules

VPN_UNUSED = {"wg_easy", "wg_password", "wg_hostname", "ui_traffic_stats"}


def __getattr__(name):
    return getattr(modules, name)


def discover(path=None, extra=()):
    ms = modules.discover(path, extra)
    vpn = ms.modules.get("vpn-server")
    if vpn and any(s.key == "wg_easy" for s in vpn.settings):
        # The bundled templates still ask for the switch. Neither the fleet nor a form can set it.
        vpn.settings = [s for s in vpn.settings if s.key not in VPN_UNUSED]
        vpn.env_optional["wg_easy"] = False
        vpn.logins, vpn.nginx, vpn.meta["urls"] = [], None, []
        vpn.listen_ports = [p for p in vpn.listen_ports if p != "51821/tcp"]
        vpn.description = "WireGuard connects devices, desktops and nodes to the network."
        for s in vpn.settings:
            s.help = {"server_config": "The wg0.conf file made from the network data. Empty means secrets/wg-easy/<name>.conf.",
                      "wg_default_address": "The x stands for the peer number, starting at 2. The address must be in wg_subnet.",
                      "admin_from_mesh": "Allow devices outside every group to reach Pi-hole at the master's VPN address. Off leaves it open to admin groups only.",
                      "image": "The container image with wg-quick and iptables."}.get(s.key, s.help)
            if s.key == "groups" and "YAML:" in s.help:
                s.help = ("Access rules for each VPN group. YAML:" + s.help.partition("YAML:")[2]).replace("wg.<hostname> and ", "")
        for check in vpn.checks:
            if "vpn-server.wg_easy" in check["error"]:
                check["error"] = "Set vpn-server.server_config to your wg0.conf file."
        client = ms.modules.get("vpn-client")
        if client:
            for s in client.settings:
                if s.key == "wireguard_config":
                    s.help = "For provider custom, the WireGuard config with the private key and endpoint. " + s.help.partition("endpoint. ")[2]
            for check in client.checks:
                if check["error"].startswith("provider custom needs wireguard_config"):
                    check["error"] = "provider custom needs wireguard_config (" + check["error"].partition(" — ")[2]
    return ms
