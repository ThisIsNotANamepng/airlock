#!/bin/sh
# Leak test for the three network routes. Starts the real gateway image and probes it from a
# container with no capabilities, exactly as a browser would sit behind it.
# Needs images built first (airlock build firefox) and an internet connection. Takes about 2 minutes.
set -u
gw=airlock-test-gw fails=0
cleanup() { podman rm -f -t0 "$gw" >/dev/null 2>&1; }
trap cleanup EXIT

client() { podman run --rm --network "container:$gw" --cap-drop=all --security-opt no-new-privileges --user 1000:1000 --entrypoint sh airlock-base -c "$1" 2>&1; }
fetch() { client "curl -fsS --max-time ${2:-15} $1"; }
reach() { client "curl -s -o /dev/null --max-time 4 $1; echo \$?"; }   # curl exit code: 28 = timed out = dropped
udp() { client "perl -MIO::Socket::INET -e '\$s = IO::Socket::INET->new(Proto => \"udp\", PeerAddr => \"1.1.1.1\", PeerPort => 9) or die \"blocked: \$!\\n\"; defined(\$s->send(\"x\")) or die \"blocked: \$!\\n\"; print \"sent\\n\"'"; }
check() { if [ "$2" = "$3" ]; then echo "  ok    $1"; else echo "  FAIL  $1 (got: $2, wanted: $3)"; fails=$((fails + 1)); fi; }
has() { case "$2" in *"$3"*) echo "  ok    $1" ;; *) echo "  FAIL  $1 (got: $2)"; fails=$((fails + 1)) ;; esac; }
gateway() { # route, pasta options, capabilities, extra podman args...
    podman rm -f -t0 "$gw" >/dev/null 2>&1
    route=$1 pasta=$2 caps=$3; shift 3
    podman run -d --name "$gw" --network "pasta:--no-map-gw$pasta" --cap-drop=all --cap-add="$caps" --security-opt no-new-privileges \
        -e "ROUTE=$route" -e "HOST4=$host4" "$@" airlock-gateway >/dev/null
}
await() { i=0; until podman logs "$gw" 2>&1 | grep -q "$1"; do i=$((i + 1)); [ $i -gt "$2" ] && { echo "  FAIL  gateway never said '$1'"; fails=$((fails + 1)); return; }; sleep 1; done; }

lan=$(ip -4 route show default | awk '{print $3; exit}')
real_ip=$(curl -fsS --max-time 15 https://api.ipify.org)
# What the launcher passes as HOST4. $stand_in plays a host address that is in no private range, which
# is what a server's public address looks like; without HOST4 it would be reachable like any website.
stand_in=1.0.0.1
host4=$(ip -4 -o addr show scope global | awk -v ORS=', ' '{sub("/.*", "", $4); print $4}')$stand_in

echo "direct"
gateway direct ",-4" NET_ADMIN; await ready 15
has   "internet works"                 "$(fetch https://example.com)" "Example Domain"
check "LAN gateway $lan is dropped"    "$(reach http://$lan)" 28
check "host alias 169.254.1.2 dropped" "$(reach http://169.254.1.2)" 28
check "private range dropped"          "$(reach http://192.168.255.254)" 28
check "host address in no private range dropped" "$(reach http://$stand_in)" 28
check "UDP is allowed on direct (control)" "$(udp)" sent
check "no IPv6 way out"                "$(client 'ip -6 route show default | wc -l')" 0
has   "firewall drops IPv6"            "$(podman exec "$gw" nft list ruleset)" "nfproto ipv6 drop"
has   "client cannot edit the firewall" "$(podman run --rm --network "container:$gw" --cap-drop=all --entrypoint nft airlock-gateway flush ruleset 2>&1)" "not permitted"
has   "firewall still loaded"          "$(podman exec "$gw" nft list ruleset)" "policy drop"

echo "tor"
gateway tor ",-4" NET_ADMIN,SETUID,SETGID,CHOWN; await "Bootstrapped 100%" 180
tor=$(fetch https://check.torproject.org/api/ip 60)
has   "exit is a Tor node"             "$tor" '"IsTor":true'
case "$tor" in *"$real_ip"*) echo "  FAIL  real address visible through tor"; fails=$((fails + 1)) ;; *) echo "  ok    real address hidden" ;; esac
has   "DNS resolves through tor"       "$(fetch https://example.com 60)" "Example Domain"
has   "UDP other than DNS is blocked"  "$(udp)" "blocked: Operation not permitted"

echo "vpn (bound to a host address, as the app binds to the VPN interface)"
# The app starts the gateway on slirp4netns with every outbound socket bound to the VPN's address.
# Bound to an address this host has, traffic flows; bound to one it does not have (a VPN that has
# gone away), every connection must be refused rather than fall back to the normal connection.
bound() { podman rm -f -t0 "$gw" >/dev/null 2>&1
    podman run -d --name "$gw" --network "slirp4netns:outbound_addr=$1,cidr=10.143.0.0/24,enable_ipv6=false,allow_host_loopback=false" \
        --dns 10.143.0.3 --cap-drop=all --cap-add=NET_ADMIN --security-opt no-new-privileges -e ROUTE=vpn -e "HOST4=$host4" airlock-gateway >/dev/null; await ready 15; }
here=$(ip -4 route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
bound "$here"
has   "address present: internet works"       "$(fetch https://example.com)" "Example Domain"
check "LAN gateway $lan is dropped"           "$(reach http://$lan)" 28
check "host address in no private range dropped" "$(reach http://$stand_in)" 28
check "host loopback alias is unreachable"    "$(client 'curl -s -o /dev/null --max-time 4 http://10.143.0.2:22 && echo OPEN || echo closed')" closed
bound 192.0.2.77
check "address gone: connection by IP refused" "$(client 'curl -s -o /dev/null --max-time 6 https://1.1.1.1 && echo LEAKED || echo dead')" dead
check "address gone: nothing falls back"       "$(client 'curl -s --max-time 8 https://example.com >/dev/null 2>&1 && echo LEAKED || echo dead')" dead

echo
if [ $fails -eq 0 ]; then echo "all route checks passed"; else echo "$fails check(s) FAILED"; exit 1; fi
