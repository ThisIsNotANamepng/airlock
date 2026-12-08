//! Container images and VM disks. Everything is built locally with podman from the
//! Containerfiles embedded in this binary, so the only host dependency is podman itself.

use crate::bay::{data_dir, slug, Bay, Containment};
use anyhow::{bail, ensure, Context, Result};
use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf, process::Command};

macro_rules! embed {
    ($($path:literal),* $(,)?) => { &[$(($path, include_str!(concat!("../images/", $path)))),*] };
}

const FILES: &[(&str, &str)] = embed![
    "gateway/Containerfile",
    "gateway/gateway.sh",
    "base/Containerfile",
    "base/airlock-init",
    "vmm/Containerfile",
    "firefox/Containerfile",
    "librewolf/Containerfile",
    "librewolf/keyring.asc",
    "brave/Containerfile",
    "brave/keyring.asc",
    "chrome/Containerfile",
    "chrome/keyring.asc",
    "chromium/Containerfile",
    "ungoogled-chromium/Containerfile",
    "tor/Containerfile",
    "mullvad/Containerfile",
];

/// A short fingerprint of the embedded build files in `dirs`. It goes into image tags, so a
/// new Airlock release with changed build files rebuilds its images instead of reusing stale ones.
fn fingerprint(dirs: &[&str]) -> String {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for (path, text) in FILES {
        if dirs.iter().any(|d| path.split('/').next() == Some(d)) {
            (path, text).hash(&mut hasher);
        }
    }
    format!("{:016x}", hasher.finish())[..FINGERPRINT].to_string()
}

/// Length of the fingerprint that ends every image tag.
const FINGERPRINT: usize = 10;

pub fn gateway_tag() -> String {
    format!("airlock-gateway:{}", fingerprint(&["gateway"]))
}
pub fn vmm_tag() -> String {
    format!("airlock-vmm:{}", fingerprint(&["vmm"]))
}

pub fn podman() -> Command {
    Command::new("podman")
}

/// Run a command to completion, letting its output through. Fails on a non-zero exit.
pub fn run(cmd: &mut Command) -> Result<()> {
    let status = cmd.status().with_context(|| format!("cannot start {:?}", cmd.get_program()))?;
    ensure!(status.success(), "{:?} failed ({status})", cmd.get_program());
    Ok(())
}

/// Run a command and return its stdout. Fails on a non-zero exit, with stderr in the error.
pub fn capture(cmd: &mut Command) -> Result<String> {
    let out = cmd.output().with_context(|| format!("cannot start {:?}", cmd.get_program()))?;
    ensure!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr).trim());
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn exists(tag: &str) -> bool {
    podman().args(["image", "exists", tag]).status().is_ok_and(|s| s.success())
}

/// Write the embedded build contexts to disk and return their parent directory.
fn contexts() -> Result<PathBuf> {
    let root = data_dir()?.join("build");
    for (path, text) in FILES {
        let file = root.join(path);
        fs::create_dir_all(file.parent().expect("embedded paths have a directory"))?;
        fs::write(&file, text)?;
        if !path.ends_with("Containerfile") && !path.ends_with(".asc") {
            fs::set_permissions(&file, fs::Permissions::from_mode(0o755))?;
        }
    }
    Ok(root)
}

/// Build `dir` as `tag`, unless it is already built. `alias` is a second, stable tag.
fn build(dir: &str, tag: &str, alias: Option<&str>, version: Option<&str>, fresh: bool) -> Result<()> {
    if exists(tag) && !fresh {
        return Ok(());
    }
    let mut cmd = podman();
    cmd.args(["build", "--tag", tag]);
    if let Some(alias) = alias {
        cmd.args(["--tag", alias]);
    }
    if let Some(v) = version {
        cmd.arg("--build-arg").arg(format!("VERSION={v}"));
    }
    if fresh {
        cmd.arg("--no-cache");
    }
    cmd.arg(contexts()?.join(dir));
    // Only a fresh build cleans up: it is the "update" action, and a plain launch should not delete anything.
    let old = if fresh { replaced(tag) } else { Vec::new() };
    run(&mut cmd).with_context(|| format!("building image {tag}"))?;
    for image in old {
        // By name this only takes a tag away. By id, remove it only once no tag is left on it,
        // so an image that was also tagged by hand survives. Images still in use refuse and stay.
        let named = image.contains(':');
        if named || capture(podman().args(["image", "inspect", "--format", "{{len .RepoTags}}", &image])).is_ok_and(|n| n == "0") {
            let _ = podman().args(["rmi", &image]).output();
        }
    }
    Ok(())
}

/// What a fresh build of `tag` makes useless, so that updates do not pile up gigabytes:
/// the image holding the tag now (by id), and the same image built from other build files,
/// which carries the same tag with another fingerprint (by name).
fn replaced(tag: &str) -> Vec<String> {
    let Some((repo, current)) = tag.split_once(':') else { return Vec::new() };
    let slot = &current[..current.len() - FINGERPRINT]; // "latest-" for a browser, "" for the others
    let listing = capture(podman().args(["images", "--no-trunc", "--format", "{{.Id}} {{.Tag}}", repo])).unwrap_or_default();
    listing.lines().filter_map(|line| replaced_by(repo, current, slot, line)).collect()
}

fn replaced_by(repo: &str, current: &str, slot: &str, line: &str) -> Option<String> {
    let (id, other) = line.split_once(' ')?;
    if other == current {
        return Some(id.to_string());
    }
    let print = other.strip_prefix(slot)?;
    (print.len() == FINGERPRINT && print.bytes().all(|b| b.is_ascii_hexdigit())).then(|| format!("{repo}:{other}"))
}

pub fn browser_tag(bay: &Bay) -> String {
    let name = slug(&bay.browser);
    format!("airlock-{name}:{}-{}", bay.version, fingerprint(&["base", &name]))
}

/// Make sure every image this bay needs exists. `fresh` rebuilds the base and the browser
/// from scratch, which is how browser and system updates are picked up.
pub fn ensure(bay: &Bay, fresh: bool) -> Result<String> {
    build("gateway", &gateway_tag(), Some("airlock-gateway"), None, fresh)?;
    // QEMU and the disk tools: only a VM needs them. `airlock build` asks as a kvm bay, so it builds everything.
    if bay.containment == Containment::Kvm {
        build("vmm", &vmm_tag(), Some("airlock-vmm"), None, fresh)?;
    }
    // Browser Containerfiles say "FROM airlock-base", so the base needs its plain name too.
    build("base", &format!("airlock-base:{}", fingerprint(&["base"])), Some("airlock-base"), None, fresh)?;
    let tag = browser_tag(bay);
    build(&slug(&bay.browser), &tag, None, Some(&bay.version), fresh)?;
    Ok(tag)
}

/// How many days ago an image was built.
pub fn age_days(tag: &str) -> Result<u64> {
    let built: u64 = capture(podman().args(["image", "inspect", "--format", "{{.Created.Unix}}", tag]))?.parse()?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
    Ok(now.saturating_sub(built) / 86_400)
}

/// Run a shell script inside the vmm image, which carries the disk tools.
fn disk_tool(mounts: &[String], script: &str) -> Result<()> {
    let mut cmd = podman();
    cmd.args(["run", "--rm", "--network=none", "--cap-drop=all", "--cap-add=DAC_READ_SEARCH", "--user=0:0"]);
    cmd.args(mounts).args(["--entrypoint=sh", &vmm_tag(), "-euc", script]);
    run(&mut cmd)
}

/// The read-only guest disk, kernel and initrd for an image. Built once per image id and cached.
pub fn guest_disk(bay: &Bay, tag: &str) -> Result<PathBuf> {
    let id = capture(podman().args(["image", "inspect", "--format", "{{.Id}}", tag]))?;
    let id = id.get(..12).context("unexpected image id")?;
    // '@' cannot appear in a browser name or version, so prefixes never collide.
    let prefix = format!("{}@{}@", slug(&bay.browser), bay.version);
    let disks = data_dir()?.join("disks");
    fs::create_dir_all(&disks)?;
    // One builder at a time: two first launches of the same browser would share the .tmp folder,
    // and one would be handed the other's half-written disk. The second now waits and finds it built.
    let lock = fs::File::create(disks.join(".lock"))?;
    lock.lock()?;
    let dir = disks.join(format!("{prefix}{id}"));
    if dir.join("rootfs.img").exists() {
        return Ok(dir);
    }
    let tmp = disks.join(format!("{prefix}{id}.tmp"));
    if tmp.exists() {
        fs::remove_dir_all(&tmp)?;
    }
    fs::create_dir_all(&tmp)?;
    disk_tool(
        &[format!("--mount=type=image,source={tag},destination=/src"), format!("--volume={}:/out", tmp.display())],
        r#"size=$(( $(du -sm --apparent-size /src | cut -f1) * 5 / 4 + 200 ))
           cp "$(ls /src/boot/vmlinuz-* | sort -V | tail -n1)" /out/vmlinuz
           cp "$(ls /src/boot/initrd.img-* | sort -V | tail -n1)" /out/initrd.img
           mke2fs -q -t ext4 -L airlock-root -d /src /out/rootfs.img "${size}M""#,
    )
    .context("building the guest disk")?;
    fs::rename(&tmp, &dir)?;
    // Drop disks built from older versions of this same image tag.
    for entry in fs::read_dir(&disks)? {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_string_lossy().starts_with(&prefix) && entry.path() != dir {
            fs::remove_dir_all(entry.path())?;
        }
    }
    Ok(dir)
}

/// The folder of saved profiles. Owner-only, because profiles hold cookies and logins.
fn homes() -> Result<PathBuf> {
    let homes = data_dir()?.join("homes");
    fs::create_dir_all(&homes)?;
    fs::set_permissions(&homes, fs::Permissions::from_mode(0o700))?;
    Ok(homes)
}

/// Where a persistent bay keeps its browser profile. KVM bays use a disk image, podman bays a directory.
pub fn home_disk(name: &str) -> Result<PathBuf> {
    let homes = homes()?;
    let disk = homes.join(format!("{name}.img"));
    if !disk.exists() {
        // shortcut: fixed 8 GiB sparse disk, make it a bay setting if someone fills one.
        disk_tool(
            &[format!("--volume={}:/out", homes.display())],
            &format!(
                "truncate -s 8G /out/{name}.img.tmp
                 mke2fs -q -t ext4 -L airlock-home -E root_owner=1000:1000 /out/{name}.img.tmp
                 mv /out/{name}.img.tmp /out/{name}.img"
            ),
        )
        .context("creating the profile disk")?;
    }
    Ok(disk)
}

pub fn home_dir(name: &str) -> Result<PathBuf> {
    let dir = homes()?.join(name);
    fs::create_dir_all(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

/// Whether a bay has a saved profile, in either form.
pub fn has_home(name: &str) -> bool {
    data_dir().is_ok_and(|data| data.join("homes").join(format!("{name}.img")).exists() || data.join("homes").join(name).exists())
}

/// Delete a bay's saved profile, in whichever form it exists.
pub fn remove_home(name: &str) -> Result<()> {
    crate::bay::check_name(name)?;
    let homes = data_dir()?.join("homes");
    let (disk, dir) = (homes.join(format!("{name}.img")), homes.join(name));
    if disk.exists() {
        fs::remove_file(&disk)?;
    }
    if dir.exists() && fs::remove_dir_all(&dir).is_err() {
        bail!("could not delete {}; remove it by hand", dir.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_fresh_build_replaces() {
        let browser = |line| replaced_by("airlock-firefox", "latest-9c41a46702", "latest-", line);
        assert_eq!(browser("abc123 latest-9c41a46702"), Some("abc123".into())); // the image being rebuilt
        assert_eq!(browser("def456 latest-0123456789"), Some("airlock-firefox:latest-0123456789".into())); // older build files
        assert_eq!(browser("def456 128.0-0123456789"), None); // another version
        assert_eq!(browser("def456 latest-esr-0123456789"), None); // another version that starts the same
        assert_eq!(browser("def456 latest"), None); // not one of our tags
        let gateway = |line| replaced_by("airlock-gateway", "0f203fad96", "", line);
        assert_eq!(gateway("def456 c5d40b2444"), Some("airlock-gateway:c5d40b2444".into()));
        assert_eq!(gateway("abc123 latest"), None); // the stable alias stays
    }
}
