#!/bin/sh
# Dev smoke test: boot a browser image as a KVM guest with no window and save a screenshot of the guest.
# Proves the image boots with a read-only root and that the browser starts under cage.
# usage: vm-screenshot.sh IMAGE OUT.png [SECONDS_TO_WAIT]
set -eu
image=$1 out=$2 wait=${3:-30}
work=$(mktemp -d "${TMPDIR:-/tmp}/airlock-vmshot.XXXXXX")
chmod 755 "$work"
gw=airlock-vmshot-gw-$$ vm=airlock-vmshot-vm-$$
# The VM must go first: podman refuses to remove a gateway that another container still depends on.
cleanup() { podman rm -f -t0 "$vm" >/dev/null 2>&1; podman rm -f -t0 "$gw" >/dev/null 2>&1; rm -rf "$work"; }
trap cleanup EXIT

c=$(podman create "$image")
podman export "$c" -o "$work/root.tar"
podman rm "$c" >/dev/null
tar -xf "$work/root.tar" -C "$work" --wildcards 'boot/vmlinuz-*' 'boot/initrd.img-*'
size=$(( $(stat -c %s "$work/root.tar") / 1048576 + 400 ))
mke2fs -q -t ext4 -d "$work/root.tar" "$work/rootfs.img" "${size}M"
rm "$work/root.tar"
kernel=$(cd "$work" && ls boot/vmlinuz-* | sort -V | tail -n1)
initrd=$(cd "$work" && ls boot/initrd.img-* | sort -V | tail -n1)

podman run -d --name "$gw" --network pasta:--no-map-gw --cap-drop=all \
    --cap-add=NET_ADMIN,SETUID,SETGID,CHOWN -e ROUTE=direct airlock-gateway >/dev/null
podman run -d --name "$vm" --network "container:$gw" --cap-drop=all --security-opt no-new-privileges \
    --userns=keep-id:uid=1000,gid=1000 --read-only --tmpfs /tmp --device /dev/kvm --group-add keep-groups \
    -v "$work:/vm" airlock-vmm \
    -nodefaults -no-user-config -enable-kvm -cpu host -smp 4 -m 4G -machine q35 \
    -kernel "/vm/$kernel" -initrd "/vm/$initrd" \
    -append "root=/dev/vda ro rootfstype=ext4 net.ifnames=0 init=/sbin/airlock-init console=ttyS0 loglevel=4" \
    -drive file=/vm/rootfs.img,format=raw,if=virtio,readonly=on \
    -netdev user,id=n0,ipv6=off -device virtio-net-pci,netdev=n0 \
    -device virtio-vga -display none -device virtio-tablet-pci -device virtio-keyboard-pci \
    -serial stdio -monitor unix:/vm/mon.sock,server,nowait \
    -sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny >/dev/null
sleep "$wait"
podman logs "$vm" 2>&1 | grep -E 'airlock:|[Ee]rror|[Ff]ail|sandbox|Read-only|denied' | tail -15 || true
python3 - "$work" "$out" <<'PY'
import socket, sys, time
work, out = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_UNIX); s.connect(work + "/mon.sock"); time.sleep(0.3); s.recv(4096)
s.send(b"screendump /vm/shot.ppm\n"); time.sleep(2)
from PIL import Image
Image.open(work + "/shot.ppm").save(out)
print("saved", out)
PY
