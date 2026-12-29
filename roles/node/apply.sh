# roles/node/apply.sh — deploy the rendered module stack.
# shellcheck shell=bash
# shellcheck disable=SC2154
ks_role_apply() {
    ks_stack_apply
    local vpn=''        # (without a master there is no VPN to route anybody through)
    [[ -z ${KS_STACK_VPN_CONTAINER:-} && " ${KS_STACK_MODULES[*]:-} " != *" mesh "* ]] || vpn='; default gateway = this machine routes them through the VPN'
    case ${KS_ROLE_PRESET:-} in
        gateway) ks_say "LAN clients: DNS = this machine$vpn" ;;
        cloud)   ks_say "Nextcloud: open the admin URL above once to finish its setup" ;;
    esac
}
