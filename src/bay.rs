//! A bay is a saved browser profile: which browser, how it is contained, and how it reaches the network.

use anyhow::{bail, ensure, Context, Result};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, path::PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum Browser {
    Firefox,
    Librewolf,
    Brave,
    Chrome,
    Chromium,
    UngoogledChromium,
    Tor,
    Mullvad,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum Containment {
    /// Virtual machine: separate kernel, strongest boundary.
    Kvm,
    /// Rootless container: shares the host kernel, faster, weaker.
    Podman,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum Route {
    /// Your normal connection, with the local network and the host blocked.
    Direct,
    /// Only through the VPN connection already running on this computer.
    Vpn,
    /// Only through Tor.
    Tor,
}

/// The kebab-case name used on the command line, in image tags and in the config file.
pub fn slug<T: ValueEnum>(v: &T) -> String {
    v.to_possible_value().expect("no skipped variants").get_name().to_string()
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Bay {
    pub browser: Browser,
    #[serde(default = "latest")]
    pub version: String,
    pub containment: Containment,
    pub route: Route,
    /// The host's VPN network interface (ProtonVPN uses "proton0"), required when route = "vpn".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_interface: Option<String>,
    /// Keep the browser profile between launches. Otherwise everything is destroyed on exit.
    #[serde(default)]
    pub persistent: bool,
    /// Podman only: give the browser the host GPU. Faster, but exposes the GPU driver to the browser.
    #[serde(default = "yes")]
    pub gpu: bool,
}

fn latest() -> String {
    "latest".into()
}
fn yes() -> bool {
    true
}

/// Names end up in container names and file paths, so keep them boring.
pub fn check_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 32
            && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !name.starts_with('-'),
        "name must be 1-32 characters of a-z, 0-9 and '-', not starting with '-'"
    );
    Ok(())
}

/// The rules for the name of a new saved bay. The command line and the window both use this.
pub fn check_new_name(name: &str, bays: &BTreeMap<String, Bay>) -> Result<()> {
    check_name(name)?;
    ensure!(!name.starts_with("tmp-"), "names starting with 'tmp-' are reserved for throwaway sessions");
    ensure!(!bays.contains_key(name), "a browser named '{name}' already exists");
    Ok(())
}

impl Bay {
    /// Why this browser's download cannot be checked, if it cannot. The others are verified against
    /// a signing key that the download server cannot swap.
    pub fn unverified(&self) -> Option<&'static str> {
        match (self.browser, self.version.as_str()) {
            (Browser::UngoogledChromium, _) => Some("Ungoogled Chromium publishes no signatures, so only HTTPS protected this download"),
            (Browser::Chrome, v) if v != "latest" => Some("Google publishes no signatures for old Chrome versions, so only HTTPS protected this download"),
            _ => None,
        }
    }

    pub fn check(&self) -> Result<()> {
        // The version becomes an image tag and a build argument.
        ensure!(
            !self.version.is_empty()
                && self.version.len() <= 64
                && self.version.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
                && self.version.as_bytes()[0].is_ascii_alphanumeric(),
            "version must be 'latest' or a version number like 128.0.3"
        );
        match self.route {
            Route::Vpn => {
                let iface = self.vpn_interface.as_ref().context("the vpn route needs the name of your VPN interface")?;
                ensure!(
                    !iface.is_empty() && iface.len() <= 15 && iface.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.'),
                    "'{iface}' is not a valid network interface name"
                );
            }
            Route::Tor if self.browser == Browser::Tor => {
                bail!("Tor Browser already uses its own Tor; running it over the tor route would be Tor-over-Tor. Use the direct or vpn route")
            }
            _ => {}
        }
        Ok(())
    }
}

/// Only web addresses may be handed to a browser: anything else could be read as a command-line flag.
pub fn check_url(url: &str) -> Result<()> {
    ensure!(
        (url.starts_with("https://") || url.starts_with("http://"))
            && url.len() <= 1500
            && url.bytes().all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\'' && b != b'\\' && b != b'`'),
        "URL must start with http:// or https://, contain no spaces or quotes, and be at most 1500 characters"
    );
    Ok(())
}

pub fn data_dir() -> Result<PathBuf> {
    let base = match std::env::var_os("XDG_DATA_HOME") {
        Some(d) if !d.is_empty() => PathBuf::from(d),
        _ => PathBuf::from(std::env::var_os("HOME").context("HOME is not set")?).join(".local/share"),
    };
    let dir = base.join("airlock");
    fs::create_dir_all(&dir).with_context(|| format!("cannot create {}", dir.display()))?;
    Ok(dir)
}

#[derive(Default, Serialize, Deserialize)]
struct File {
    #[serde(default)]
    bays: BTreeMap<String, Bay>,
}

pub fn load() -> Result<BTreeMap<String, Bay>> {
    let path = data_dir()?.join("bays.toml");
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let text = fs::read_to_string(&path).with_context(|| format!("cannot read {}", path.display()))?;
    let file: File = toml::from_str(&text).with_context(|| format!("cannot parse {}", path.display()))?;
    Ok(file.bays)
}

/// Writes the whole file. Outside tests, call it through `update`, which holds the lock.
pub fn save(bays: &BTreeMap<String, Bay>) -> Result<()> {
    use std::io::Write;
    let path = data_dir()?.join("bays.toml");
    let text = toml::to_string_pretty(&File { bays: bays.clone() })?;
    // Write, flush to disk, then rename, so a crash cannot leave a half-written file.
    let tmp = path.with_extension("toml.tmp");
    let mut file = fs::File::create(&tmp)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    fs::rename(&tmp, &path)?;
    Ok(())
}

/// Change the saved bays: read the file, apply `change`, write it back, all under one lock.
/// Without the lock two programs saving at once each write the list they read, and one change is lost.
/// Nothing is written when `change` fails.
pub fn update<T>(change: impl FnOnce(&mut BTreeMap<String, Bay>) -> Result<T>) -> Result<T> {
    let lock = fs::File::create(data_dir()?.join("bays.lock"))?;
    lock.lock()?;
    let mut bays = load()?;
    let out = change(&mut bays)?;
    save(&bays)?;
    Ok(out)
}

/// Tests that touch the data directory or run podman take this, because the data directory
/// is chosen by an environment variable that the whole test process shares.
#[cfg(test)]
pub static ENV: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    fn bay(browser: Browser, route: Route) -> Bay {
        Bay { browser, version: "latest".into(), containment: Containment::Kvm, route, vpn_interface: None, persistent: false, gpu: true }
    }

    #[test]
    fn names() {
        assert!(check_name("banking-2").is_ok());
        for bad in ["", "-x", "Bank", "a b", "a/b", "../x", &"x".repeat(33)] {
            assert!(check_name(bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn new_names() {
        let bays: BTreeMap<String, Bay> = [("banking".to_string(), bay(Browser::Firefox, Route::Direct))].into();
        assert!(check_new_name("shopping", &bays).is_ok());
        for bad in ["banking", "tmp-1", "Bank", ""] {
            assert!(check_new_name(bad, &bays).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn urls() {
        assert!(check_url("https://example.com/a?b=c#d").is_ok());
        for bad in ["--no-sandbox", "file:///etc/passwd", "https://a b", "https://a\"b", "javascript:alert(1)", "https://a\nb"] {
            assert!(check_url(bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn versions_and_routes() {
        assert!(bay(Browser::Firefox, Route::Direct).check().is_ok());
        assert!(bay(Browser::Firefox, Route::Tor).check().is_ok());
        assert!(bay(Browser::Tor, Route::Tor).check().is_err());
        assert!(bay(Browser::Firefox, Route::Vpn).check().is_err()); // no interface given
        for (iface, ok) in [("proton0", true), ("tun0", true), ("a,b", false), ("", false), ("x".repeat(16).as_str(), false)] {
            let mut b = bay(Browser::Firefox, Route::Vpn);
            b.vpn_interface = Some(iface.into());
            assert_eq!(b.check().is_ok(), ok, "{iface:?}");
        }
        for bad in ["", "1.0;rm", "a b", "-1", "$(x)"] {
            let mut b = bay(Browser::Firefox, Route::Direct);
            b.version = bad.into();
            assert!(b.check().is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn unsigned_downloads_are_named() {
        let pinned = |browser| Bay { version: "140.0.1".into(), ..bay(browser, Route::Direct) };
        assert!(bay(Browser::UngoogledChromium, Route::Direct).unverified().is_some());
        assert!(pinned(Browser::Chrome).unverified().is_some());
        assert!(bay(Browser::Chrome, Route::Direct).unverified().is_none()); // "latest" comes from the signed apt repo
        assert!(pinned(Browser::Firefox).unverified().is_none());
    }

    #[test]
    fn simultaneous_saves_all_land() {
        let dir = std::env::temp_dir().join(format!("airlock-update-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _guard = ENV.lock().unwrap_or_else(|e| e.into_inner());
        let old = std::env::var_os("XDG_DATA_HOME");
        std::env::set_var("XDG_DATA_HOME", &dir);
        std::thread::scope(|s| {
            for i in 0..16 {
                s.spawn(move || update(|bays| Ok(drop(bays.insert(format!("b{i}"), bay(Browser::Firefox, Route::Direct))))).unwrap());
            }
        });
        let saved = load().unwrap().len();
        match old {
            Some(old) => std::env::set_var("XDG_DATA_HOME", old),
            None => std::env::remove_var("XDG_DATA_HOME"),
        }
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(saved, 16);
    }

    #[test]
    fn config_round_trip() {
        let mut bays = BTreeMap::new();
        bays.insert("a".to_string(), bay(Browser::UngoogledChromium, Route::Tor));
        let text = toml::to_string_pretty(&File { bays: bays.clone() }).unwrap();
        assert!(text.contains("ungoogled-chromium"));
        assert_eq!(toml::from_str::<File>(&text).unwrap().bays, bays);
    }
}
