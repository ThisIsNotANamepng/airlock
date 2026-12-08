//! One running browser. Every session is two containers:
//!   gateway: owns the network namespace and enforces the route with a firewall
//!   app:     the browser (podman mode) or QEMU running the browser VM (kvm mode),
//!            joined to the gateway's network with no capabilities, so it cannot undo the rules

use crate::bay::{check_name, check_url, slug, Bay, Containment, Route};
use crate::images::{self, capture, podman, run};
use anyhow::{ensure, Context, Result};
use std::{
    fs::OpenOptions,
    path::{Path, PathBuf},
    process::Command,
    thread::sleep,
    time::{Duration, Instant},
};

fn gateway_name(name: &str) -> String {
    format!("airlock-{name}-gw")
}
fn app_name(name: &str) -> String {
    format!("airlock-{name}-app")
}

/// Print a status line. Write errors are ignored on purpose: when the window that started this
/// session closes, its pipe goes away, and the session must keep running and still clean up.
fn say(line: std::fmt::Arguments) {
    use std::io::Write;
    let _ = writeln!(std::io::stdout(), "{line}");
}

/// Sandbox output with every control character but the line break removed. A compromised guest writes
/// these logs, and with ESC and the C1 codes gone no terminal escape sequence can start.
fn plain(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).chars().filter(|c| !c.is_control() || *c == '\n').collect()
}

/// Print a preflight step in the fixed format the GUI also reads: "[ .. ]", then "[ ok ]" or "[fail]".
fn step<T>(label: &str, f: impl FnOnce() -> Result<T>) -> Result<T> {
    say(format_args!("[ .. ] {label}"));
    match f() {
        Ok(v) => {
            say(format_args!("[ ok ] {label}"));
            Ok(v)
        }
        Err(e) => {
            say(format_args!("[fail] {label}: {e:#}"));
            Err(e)
        }
    }
}

pub fn has_podman() -> Result<()> {
    capture(podman().arg("--version")).map(drop).context("podman is not installed")
}

pub fn has_kvm() -> Result<()> {
    let kvm = OpenOptions::new().read(true).write(true).open("/dev/kvm");
    kvm.map(drop).context("cannot open /dev/kvm: enable virtualization and add yourself to the kvm group")
}

pub fn wayland_socket() -> Result<PathBuf> {
    let dir = std::env::var_os("XDG_RUNTIME_DIR").context("XDG_RUNTIME_DIR is not set")?;
    let display = std::env::var_os("WAYLAND_DISPLAY").context("WAYLAND_DISPLAY is not set: Airlock needs a Wayland session")?;
    let socket = PathBuf::from(dir).join(display);
    ensure!(socket.exists(), "Wayland socket {} not found", socket.display());
    Ok(socket)
}

fn exists(container: &str) -> bool {
    podman().args(["container", "exists", container]).status().is_ok_and(|s| s.success())
}

/// One at a time, in the order given: podman refuses to remove a gateway while its app exists,
/// and a single `rm` naming both works on them at the same moment and leaves the gateway behind.
fn remove(containers: &[&str]) {
    for container in containers {
        let _ = podman().args(["rm", "--force", "--time=0", "--ignore", container]).output();
    }
}

/// The launcher holds a lock on this file for the life of a session, and `stop` writes a note into
/// it, so the launcher can tell a browser that was stopped on purpose from one that crashed.
fn lock_path(name: &str) -> Result<PathBuf> {
    let dir = std::env::var_os("XDG_RUNTIME_DIR").context("XDG_RUNTIME_DIR is not set")?;
    Ok(PathBuf::from(dir).join(format!("airlock-{name}.lock")))
}

/// The session this process has up, so that a signal can end it.
static CURRENT: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// What Ctrl-C, SIGTERM and SIGHUP do. With a session up, stop it; the blocked `launch` then cleans up
/// as it does after `airlock stop`. Before that there is nothing to clean up, so just leave.
/// A kill that cannot be caught still leaves containers behind: `airlock ls` shows them.
pub fn interrupt() {
    match CURRENT.lock().ok().and_then(|current| current.clone()) {
        // shortcut: a signal in the instant before the gateway container exists finds nothing to stop and is lost; set a flag for `launch` to read if that ever bites.
        Some(name) => drop(stop(&name)),
        None => std::process::exit(130),
    }
}

/// Take the lock that every launcher of `name` holds from its first check to its last cleanup, or
/// fail if the bay is starting or running. Deleting a bay takes it too: checking only for containers
/// misses a launch that is still building its image, which would then start a bay that no longer exists.
pub fn claim(name: &str) -> Result<std::fs::File> {
    let lock = OpenOptions::new().create(true).write(true).truncate(false).open(lock_path(name)?)?;
    // The kernel frees the lock if a launcher dies; `running` then still catches the session it left.
    // Not for a throwaway name: it holds our own process id, so containers already carrying it were
    // left by a launcher that is dead, and `launch` clears them.
    let left_running = !name.starts_with("tmp-") && running()?.iter().any(|n| n == name);
    ensure!(lock.try_lock().is_ok() && !left_running, "'{name}' is already running");
    Ok(lock)
}

/// Throwaway sessions get a new name every time, so their lock file would never be used again.
struct Forget<'a>(&'a str);
impl Drop for Forget<'_> {
    fn drop(&mut self) {
        if let (true, Ok(path)) = (self.0.starts_with("tmp-"), lock_path(self.0)) {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Removes the session's containers when dropped, so every exit path cleans up.
struct Cleanup(String);
impl Drop for Cleanup {
    fn drop(&mut self) {
        remove(&[&app_name(&self.0), &gateway_name(&self.0)]);
    }
}

fn start_gateway(name: &str, bay: &Bay) -> Result<()> {
    let gw = gateway_name(name);
    let mut cmd = podman();
    cmd.args(["run", "--detach", "--name", &gw, "--cap-drop=all", "--security-opt=no-new-privileges"]);
    cmd.arg(format!("--env=ROUTE={}", slug(&bay.route)));
    // --no-map-gw: the namespace's gateway address must not lead to the host's loopback.
    match bay.route {
        // -4: IPv4 only. The firewall cannot tell a local IPv6 device from the internet by its address.
        Route::Direct => cmd.args(["--network=pasta:--no-map-gw,-4", "--cap-add=NET_ADMIN"]),
        Route::Vpn => {
            let address = vpn_address(bay.vpn_interface.as_deref().context("vpn route without an interface")?)?;
            // slirp4netns, not pasta: it refuses a connection when it cannot bind the VPN address,
            // where pasta would fall back to the normal connection. So a dropped VPN means no network.
            cmd.arg(format!("--network=slirp4netns:outbound_addr={address},cidr={VPN_NET}.0/24,enable_ipv6=false,allow_host_loopback=false"));
            cmd.arg(format!("--dns={VPN_NET}.3")).arg("--cap-add=NET_ADMIN")
        }
        // tor drops from root to its own user, which needs the three extra capabilities.
        Route::Tor => cmd.args(["--network=pasta:--no-map-gw,-4", "--cap-add=NET_ADMIN,SETUID,SETGID,CHOWN"]),
    };
    if bay.route != Route::Tor {
        // The host's own addresses are not all in a private range (a server's public address is not),
        // so the firewall is told what they are. Tor needs no list: nothing leaves except through tor.
        // shortcut: read once at launch, so an address the host gains later is not blocked; re-apply on a netlink event if that matters.
        let out = capture(Command::new("ip").args(["-4", "-o", "addr", "show", "scope", "global"])).context("listing the host's addresses")?;
        cmd.arg(format!("--env=HOST4={}", host_addresses(&out)));
    }
    cmd.arg(images::gateway_tag());
    capture(&mut cmd).context("starting the gateway")?;

    let (marker, limit) = match bay.route {
        Route::Tor => ("Bootstrapped 100%", 180),
        _ => ("ready", 20),
    };
    wait(limit, &format!("gateway did not report '{marker}'"), || {
        let logs = podman().args(["logs", &gw]).output()?;
        let text = format!("{}{}", plain(&logs.stdout), plain(&logs.stderr));
        if text.contains(marker) {
            return Ok(true);
        }
        let running = capture(podman().args(["inspect", "--format", "{{.State.Running}}", &gw]))?;
        ensure!(running == "true", "gateway stopped: {}", text.trim().lines().last().unwrap_or("no output"));
        Ok(false)
    })?;

    Ok(())
}

/// The private network slirp4netns gives a vpn session; its .3 address is the DNS forwarder.
const VPN_NET: &str = "10.143.0";

/// The IPv4 address of the host's VPN interface, after checking traffic really leaves through it.
fn vpn_address(iface: &str) -> Result<String> {
    let out = capture(Command::new("ip").args(["-4", "-o", "addr", "show", "dev", iface])).unwrap_or_default();
    let address = inet_address(&out).with_context(|| format!("VPN interface '{iface}' is not up: connect your VPN first"))?;
    // Binding the address stops traffic when the VPN is down; this catches a VPN that is up but
    // not carrying internet traffic (split tunnelling), where the binding alone would not help.
    let route = capture(Command::new("ip").args(["-4", "route", "get", "1.1.1.1", "from", address]))?;
    ensure!(route_device(&route) == Some(iface), "the VPN on '{iface}' is connected but internet traffic is not routed through it");
    Ok(address.to_string())
}

/// The first IPv4 address in the output of `ip -4 -o addr show dev IFACE`.
fn inet_address(out: &str) -> Option<&str> {
    let cidr = out.split_whitespace().skip_while(|w| *w != "inet").nth(1)?;
    cidr.split('/').next().filter(|a| a.parse::<std::net::Ipv4Addr>().is_ok())
}

/// Every IPv4 address in the output of `ip -4 -o addr show`, as the body of an nftables set.
fn host_addresses(out: &str) -> String {
    out.lines().filter_map(inet_address).collect::<Vec<_>>().join(", ")
}

/// The interface that `ip route get` says the traffic leaves through.
fn route_device(out: &str) -> Option<&str> {
    out.split_whitespace().skip_while(|w| *w != "dev").nth(1)
}

/// Poll `check` until it returns true, or fail with `what` after `seconds`.
fn wait(seconds: u64, what: &str, mut check: impl FnMut() -> Result<bool>) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    loop {
        if check()? {
            return Ok(());
        }
        ensure!(Instant::now() < deadline, "{what} within {seconds}s");
        sleep(Duration::from_millis(300));
    }
}

/// Options shared by both kinds of app container.
fn app_command(name: &str) -> Result<Command> {
    let socket = wayland_socket()?;
    let mut cmd = podman();
    // Detached, so the session does not depend on whoever is reading our output.
    cmd.args(["run", "--detach", "--name", &app_name(name)]);
    cmd.arg(format!("--network=container:{}", gateway_name(name)));
    cmd.args(["--cap-drop=all", "--security-opt=no-new-privileges", "--read-only"]);
    // Host user becomes uid 1000 inside; keep-groups carries the kvm and render group memberships.
    cmd.args(["--userns=keep-id:uid=1000,gid=1000", "--group-add=keep-groups"]);
    cmd.args(["--tmpfs=/tmp", "--tmpfs=/run/user/1000:U,mode=700"]);
    cmd.arg(format!("--volume={}:/run/user/1000/wayland-0", socket.display()));
    cmd.args(["--env=XDG_RUNTIME_DIR=/run/user/1000", "--env=WAYLAND_DISPLAY=wayland-0"]);
    Ok(cmd)
}

fn podman_app(name: &str, bay: &Bay, tag: &str, url: Option<&str>) -> Result<Command> {
    let mut cmd = app_command(name)?;
    cmd.args(["--env=MOZ_ENABLE_WAYLAND=1", "--shm-size=2g"]);
    // Browsers sandbox their own renderers with a user namespace plus chroot, and podman's seccomp
    // filter only lets chroot through when SYS_CHROOT is in the container's set. The browser runs as
    // uid 1000 with no-new-privileges, so it never actually holds the capability outside its own sandbox.
    cmd.arg("--cap-add=SYS_CHROOT");
    if bay.persistent {
        // The only storage that outlives a session, so nothing in it may be run.
        cmd.arg(format!("--volume={}:/home/user:nosuid,nodev,noexec", images::home_dir(name)?.display()));
    } else {
        cmd.arg("--tmpfs=/home/user:U,mode=700");
    }
    if bay.gpu && PathBuf::from("/dev/dri").exists() {
        cmd.arg("--device=/dev/dri");
    }
    cmd.arg(tag);
    cmd.args(url);
    Ok(cmd)
}

fn kvm_app(name: &str, bay: &Bay, disk: &Path, url: Option<&str>) -> Result<Command> {
    let mut cmd = app_command(name)?;
    cmd.args(["--env=GDK_BACKEND=wayland", "--env=XDG_CACHE_HOME=/tmp", "--device=/dev/kvm"]);
    cmd.arg(format!("--volume={}:/vm:ro", disk.display()));
    if bay.persistent {
        cmd.arg(format!("--volume={}:/home.img", images::home_disk(name)?.display()));
    }
    cmd.arg(images::vmm_tag());

    let cpus = std::thread::available_parallelism().map_or(2, |n| n.get().min(4));
    let mut append = "root=/dev/vda ro rootfstype=ext4 net.ifnames=0 init=/sbin/airlock-init console=ttyS0 quiet loglevel=3".to_string();
    if let Some(url) = url {
        append.push_str(&format!(" airlock.url={url}"));
    }
    // shortcut: fixed 4 GiB guest and 1600x1000 screen, make them bay settings when someone needs it.
    cmd.args(["-nodefaults", "-no-user-config", "-machine", "q35,accel=kvm", "-cpu", "host", "-m", "4G"]);
    cmd.args(["-smp", &cpus.to_string(), "-name", &format!("Airlock - {name}")]);
    cmd.args(["-kernel", "/vm/vmlinuz", "-initrd", "/vm/initrd.img", "-append", &append]);
    cmd.args(["-drive", "file=/vm/rootfs.img,format=raw,if=virtio,readonly=on"]);
    if bay.persistent {
        cmd.args(["-drive", "file=/home.img,format=raw,if=virtio"]);
    }
    // shortcut: QEMU user-mode network, IPv4 only; switch to passt if throughput ever matters.
    cmd.args(["-netdev", "user,id=n0,ipv6=off", "-device", "virtio-net-pci,netdev=n0"]);
    cmd.args(["-device", "virtio-vga,xres=1600,yres=1000", "-display", "gtk,gl=off,zoom-to-fit=on,show-menubar=off"]);
    cmd.args(["-device", "virtio-tablet-pci", "-device", "virtio-keyboard-pci", "-serial", "stdio"]);
    cmd.args(["-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"]);
    Ok(cmd)
}

/// Browsers ship security fixes every few weeks; warn when an image is older than this many days.
const STALE_DAYS: u64 = 14;

/// Run a bay until its browser exits. Blocks; cleans up both containers on every path.
pub fn launch(name: &str, bay: &Bay, url: Option<&str>) -> Result<()> {
    check_name(name)?;
    bay.check()?;
    if let Some(url) = url {
        check_url(url)?;
    }

    let lock = step("host checks", || {
        has_podman()?;
        wayland_socket()?;
        if bay.containment == Containment::Kvm {
            has_kvm()?;
        }
        // One launcher per name. The lock is held until this function returns.
        let lock = claim(name)?;
        // The caller read this bay before we held the lock, and it may have been deleted since.
        ensure!(name.starts_with("tmp-") || crate::bay::load()?.contains_key(name), "'{name}' has been deleted");
        Ok(lock)
    })?;
    let _forget = Forget(name);
    let tag = step("images", || images::ensure(bay, false))?;
    if let Some(why) = bay.unverified() {
        say(format_args!("warning: {why}"));
    }
    // An image is built once and then reused, so nothing else would say that the browser in it has aged.
    if let Some(days) = images::age_days(&tag).ok().filter(|days| *days > STALE_DAYS) {
        let version = if bay.version == "latest" { String::new() } else { format!(" --version {}", bay.version) };
        say(format_args!("warning: this browser image is {days} days old and is missing security updates since then"));
        say(format_args!("warning: update it with: airlock build {}{version} --fresh", slug(&bay.browser)));
    }
    let disk = match bay.containment {
        Containment::Kvm => Some(step("guest disk", || images::guest_disk(bay, &tag))?),
        Containment::Podman => None,
    };

    // Leftovers from a session whose launcher died or whose computer rebooted. Stopped containers
    // still exist, so they are judged by "running" above and cleared here.
    remove(&[&app_name(name), &gateway_name(name)]);
    let _cleanup = Cleanup(name.to_string());
    *CURRENT.lock().unwrap_or_else(|e| e.into_inner()) = Some(name.to_string());
    step(&format!("route {}", slug(&bay.route)), || start_gateway(name, bay))?;

    let mut cmd = match &disk {
        Some(disk) => kvm_app(name, bay, disk, url)?,
        None => podman_app(name, bay, &tag, url)?,
    };
    lock.set_len(0)?; // a stop note only counts once this browser exists
    step("launch", || capture(&mut cmd))?;
    // Blocks until the browser exits, the bay is stopped, or Ctrl-C ends the wait.
    let code = podman().args(["wait", &app_name(name)]).stderr(std::process::Stdio::null()).output();
    let code = code.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    // Normal ways out: a clean exit, a wait that was itself ended (Ctrl-C, empty code), and `airlock stop`,
    // which kills the browser and so leaves an exit code that looks like a crash.
    let stopped = lock_path(name).and_then(|path| Ok(std::fs::metadata(path)?.len() > 0)).unwrap_or(false);
    let failed = !stopped && !matches!(code.as_str(), "0" | "");
    if failed {
        // The container is about to be removed; keep the end of its output so a crash can be diagnosed.
        if let Ok(logs) = podman().args(["logs", "--tail=15", &app_name(name)]).output() {
            say(format_args!("{}{}", plain(&logs.stdout), plain(&logs.stderr)));
        }
    }
    drop(_cleanup);
    say(format_args!("[ ok ] session ended, sandbox destroyed"));
    // Reported as our own failure, so a script can tell a crash from a clean exit.
    ensure!(!failed, "browser exited with status {code}");
    Ok(())
}

/// Stop a running bay. The blocked `launch` then cleans up; the gateway is removed here too,
/// because that launcher may no longer be alive.
pub fn stop(name: &str) -> Result<()> {
    check_name(name)?;
    let browser = exists(&app_name(name));
    ensure!(browser || exists(&gateway_name(name)), "'{name}' is not running");
    // Tell the launcher this end was asked for. Only when there is a browser to end, and taken
    // back if ending it fails, so the note cannot outlive the stop and excuse a later crash.
    let note = lock_path(name)?;
    if browser {
        let _ = std::fs::write(&note, "stop");
    }
    let removed = run(podman().args(["rm", "--force", "--time=3", "--ignore", &app_name(name)]).stdout(std::process::Stdio::null()));
    if removed.is_err() {
        let _ = std::fs::write(&note, "");
    }
    removed?;
    remove(&[&gateway_name(name)]);
    Ok(())
}

/// Names of bays that are running right now. A gateway alone counts: its browser is still starting.
pub fn running() -> Result<Vec<String>> {
    let out = capture(podman().args(["ps", "--format", "{{.Names}}"]))?;
    let mut names: Vec<String> = out.lines().filter_map(session_name).map(str::to_string).collect();
    names.sort();
    names.dedup();
    Ok(names)
}

/// The bay a container belongs to, if it is one of ours.
fn session_name(container: &str) -> Option<&str> {
    let rest = container.strip_prefix("airlock-")?;
    rest.strip_suffix("-app").or_else(|| rest.strip_suffix("-gw"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_names() {
        for name in ["banking", "x-gw", "x-app", "tmp-4242"] {
            assert_eq!(session_name(&app_name(name)), Some(name));
            assert_eq!(session_name(&gateway_name(name)), Some(name));
        }
        assert_eq!(session_name("grafana"), None);
        assert_eq!(session_name("airlock-banking"), None);
    }

    #[test]
    fn sandbox_output_cannot_drive_the_terminal() {
        // Clipboard write (OSC 52), hyperlink (OSC 8), alternate screen, a raw C1 CSI byte and a UTF-8 C1 CSI.
        let hostile = b"crash\n\x1b]52;c;ZXZpbA==\x07\x1b]8;;http://evil\x1b\\click\x1b[?1049h\x9b2J\xc2\x9b2J\r\x08\x7f";
        let shown = plain(hostile);
        assert!(shown.chars().all(|c| c == '\n' || !c.is_control()), "{shown:?}");
        assert!(shown.starts_with("crash\n]52;c;"));
    }

    // These two decide whether a vpn session may start, so they are checked against real `ip` output.
    #[test]
    fn vpn_address_from_ip_output() {
        let up = "7: proton0    inet 10.2.0.2/32 scope global noprefixroute proton0\\       valid_lft forever preferred_lft forever";
        assert_eq!(inet_address(up), Some("10.2.0.2"));
        let wifi = "2: wlp0s20f3    inet 192.168.1.50/24 brd 192.168.1.255 scope global dynamic noprefixroute wlp0s20f3\\       valid_lft 39532sec preferred_lft 39532sec";
        assert_eq!(inet_address(wifi), Some("192.168.1.50"));
        assert_eq!(inet_address(""), None); // interface missing, or up without an IPv4 address
        assert_eq!(inet_address("7: proton0    inet"), None);
        assert_eq!(inet_address("7: proton0    inet6 fe80::1/64 scope link"), None);
    }

    #[test]
    fn host_addresses_from_ip_output() {
        let out = "2: eth0    inet 203.0.113.7/24 brd 203.0.113.255 scope global eth0\\       valid_lft forever\n3: eth1    inet 198.51.100.9/32 scope global eth1\\       valid_lft forever\n4: bad    inet $(reboot)/8 scope global bad";
        assert_eq!(host_addresses(out), "203.0.113.7, 198.51.100.9"); // only real addresses reach the firewall script
        assert_eq!(host_addresses(""), "");
    }

    #[test]
    fn vpn_route_from_ip_output() {
        assert_eq!(route_device("1.1.1.1 from 10.2.0.2 dev proton0 uid 1000 \n    cache "), Some("proton0"));
        // Split tunnelling: the VPN is up, but the internet still leaves through the normal connection.
        assert_eq!(route_device("1.1.1.1 from 10.2.0.2 via 192.168.1.1 dev wlp0s20f3 uid 1000 \n    cache "), Some("wlp0s20f3"));
        assert_eq!(route_device(""), None);
    }
}
