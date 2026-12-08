#!/bin/sh
# Applies the fail-closed firewall for one session, then idles (or runs tor).
# ROUTE = direct | vpn | tor
# HOST4 = the host's own IPv4 addresses, comma separated (direct and vpn)
# For vpn the launcher binds every outbound socket to the VPN address from outside; in here it only
# needs the same local-network blocking as direct.
set -eu

PRIVATE4='0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3'

case "${ROUTE:?}" in
direct | vpn)
    # DNS servers podman wrote for us; allowed on port 53 only, even if they sit in a private range.
    dns4=$(awk '$1=="nameserver" && $2 !~ /:/ {printf "%s%s", s, $2; s=", "}' /etc/resolv.conf)
    {
        echo 'table inet airlock {'
        echo ' chain out {'
        echo '  type filter hook output priority 0; policy drop;'
        echo '  oifname "lo" accept'
        [ -z "$dns4" ] || echo "  ip daddr { $dns4 } meta l4proto { tcp, udp } th dport 53 accept"
        echo "  ip daddr { $PRIVATE4 } drop"
        # The host's own addresses, from the launcher: a public one is in no private range.
        [ -z "${HOST4:-}" ] || echo "  ip daddr { $HOST4 } drop"
        # No IPv6 at all: local devices there have ordinary public-style addresses, so no list can block them.
        echo '  meta nfproto ipv6 drop'
        echo '  accept'
        echo ' }'
        echo '}'
    } | nft -f -
    echo ready
    exec sleep infinity
    ;;
tor)
    uid=$(id -u debian-tor)
    nft -f - <<NFT
table inet airlock {
 chain nat_out {
  type nat hook output priority -100; policy accept;
  meta skuid $uid return
  meta l4proto udp udp dport 53 redirect to :5353
  ip daddr != 127.0.0.0/8 meta l4proto tcp redirect to :9040
 }
 chain out {
  type filter hook output priority 0; policy drop;
  meta skuid $uid meta nfproto ipv4 ip daddr != { $PRIVATE4 } accept
  meta skuid $uid oifname "lo" accept
  ip daddr 127.0.0.1 tcp dport 9040 accept
  ip daddr 127.0.0.1 udp dport 5353 accept
 }
}
NFT
    cat > /tmp/torrc <<TORRC
DataDirectory /tmp/tor
SocksPort 0
TransPort 127.0.0.1:9040
DNSPort 127.0.0.1:5353
VirtualAddrNetworkIPv4 10.192.0.0/10
AutomapHostsOnResolve 1
ClientUseIPv6 0
Log notice stdout
TORRC
    install -d -o debian-tor -m 700 /tmp/tor
    echo ready
    exec setpriv --reuid "$uid" --regid "$(id -g debian-tor)" --clear-groups --no-new-privs tor -f /tmp/torrc
    ;;
*)
    echo "unknown ROUTE: $ROUTE" >&2
    exit 2
    ;;
esac
