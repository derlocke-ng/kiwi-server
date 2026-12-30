"""The role settings for machines that use Kiwi's nftables table."""
FIREWALL = "nftables"


def baseline_settings(host, bundle):
    from .. import baseline
    from ..roles import _ansi_c, _bash_var, _q
    opened = ["%s:%s" % tuple(what.split(" ", 1)) for what, _who in baseline.open_ports(host, bundle)[1:] if " " in what]
    return [_bash_var("KS_BASELINE_FIREWALL", baseline.firewall_on(host)),
            "KS_BASELINE_SSH=%s" % _q(baseline.ssh_port(host)),
            "KS_BASELINE_OPEN=%s" % _q(" ".join(opened)),
            "KS_BASELINE_NFT=%s" % _ansi_c(baseline.ruleset(host, bundle))]


def baseline_lines():
    from .. import roles
    return roles.baseline_lines()
