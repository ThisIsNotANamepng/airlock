# Airlock

Launch a browser inside an isolated, disposable sandbox, for opening sites you do not trust.
Linux only. Needs a Wayland session and rootless podman; KVM mode also needs `/dev/kvm`.

```
cargo build --release
./target/release/airlock                # opens the window
./target/release/airlock run firefox https://example.com          # throwaway VM, destroyed on exit
./target/release/airlock run brave --containment podman --route tor
./target/release/airlock new banking brave --persistent --route vpn --vpn-interface proton0
./target/release/airlock launch banking
```

The first launch of each browser builds its image, which takes a few minutes.
`airlock build <browser> --fresh` rebuilds from scratch; run it to pick up browser and system updates.
Airlock warns at launch when an image is more than 14 days old.

## How a session is built

Every session is two rootless podman containers:

- **gateway** owns the network namespace and loads a firewall for the chosen route.
- **app** joins that namespace with every capability dropped, so it cannot change the firewall.
  In podman mode the app is the browser. In KVM mode the app is QEMU, and the browser runs in a guest
  with its own kernel and a read-only root disk.

| Containment | Boundary | Use for |
|---|---|---|
| `kvm` (default) | Hypervisor and a separate kernel, software rendering | Hostile sites |
| `podman` | Shared host kernel, namespaces, seccomp. Shares your Wayland session, so the browser can read the clipboard while focused | Separation and speed, not hostile sites |

| Route | What leaves the sandbox |
|---|---|
| `direct` | Your connection. Private, link-local and loopback ranges and the host's own addresses are dropped, so the LAN and the host are unreachable |
| `vpn` | Only the VPN already connected on this computer, with the same ranges and addresses dropped. If it disconnects, the browser goes offline |
| `tor` | Only Tor (transparent proxy). All UDP except DNS is dropped |

For the `vpn` route, connect your VPN first and give Airlock its network interface (ProtonVPN uses
`proton0`; see `ip -br addr`). Every outbound socket of the session is bound to that interface's address,
so when the VPN is down connections are refused instead of using your normal connection. At launch Airlock
also checks that internet traffic is really routed through the interface. It does not re-check that later,
so do not turn on split tunnelling while a session is running.

Temporary browsers keep everything in memory. Persistent ones keep only the browser profile, in
`~/.local/share/airlock/homes/`; the system image stays read-only either way. Close the browser window to
exit cleanly. Stopping a browser from Airlock is a hard power-off.

`airlock ls` also lists running sessions that are not saved browsers: throwaway ones, and any left
behind when Airlock itself was killed. `airlock stop NAME` ends one.

## Tests

```
cargo test                      # validation and config
tests/routes.sh                 # leak test for all three routes, about 2 minutes
tests/vm-screenshot.sh IMAGE OUT.png   # boot an image headless and screenshot the guest
```

## Limits

- No audio, file sharing or clipboard between host and a KVM guest.
- KVM guests have no GPU, so video is slow. Fixed 4 GiB memory and 1600x1000 screen.
- IPv4 only. IPv6 is turned off on every route, because local IPv6 devices cannot be told apart from the internet.
- The host's addresses are read when a session starts. One it gains while a session runs is not blocked unless it is in a private range.
- Nothing stored in a persistent profile can be executed. Browser parts that install themselves into the profile, such as DRM video, may not work there.
- Browser downloads are checked against the maker's signing key, pinned in Airlock. Two cannot be, because nothing is published to check them against: Ungoogled Chromium, and Chrome at a pinned version. For those HTTPS is the only protection, and Airlock says so when it builds or launches one.
- Routing a normal browser through Tor hides your address but not your fingerprint. Use Tor Browser for anonymity.
- Not tested on SELinux hosts (Fedora).
