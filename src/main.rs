mod bay;
mod gui;
mod images;
mod session;

use anyhow::{ensure, Context, Result};
use bay::{Bay, Browser, Containment, Route};
use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(version, about = "Launch browsers inside isolated, disposable sandboxes")]
struct Cli {
    /// With no command, the Airlock window opens
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Args)]
struct BayArgs {
    /// Which browser to run
    browser: Browser,
    /// Browser version, or "latest"
    #[arg(long, default_value = "latest")]
    version: String,
    /// kvm = virtual machine (strongest), podman = container (fastest)
    #[arg(long, value_enum, default_value = "kvm")]
    containment: Containment,
    /// How the browser reaches the network
    #[arg(long, value_enum, default_value = "direct")]
    route: Route,
    /// Your VPN's network interface, used by --route vpn
    #[arg(long, default_value = "proton0")]
    vpn_interface: String,
    /// Podman only: do not give the browser the host GPU
    #[arg(long)]
    no_gpu: bool,
}

impl BayArgs {
    fn into_bay(self, persistent: bool) -> Result<Bay> {
        let vpn_interface = (self.route == Route::Vpn).then_some(self.vpn_interface);
        let bay = Bay { browser: self.browser, version: self.version, containment: self.containment, route: self.route, vpn_interface, persistent, gpu: !self.no_gpu };
        bay.check()?;
        Ok(bay)
    }
}

#[derive(Subcommand)]
enum Command {
    /// Run a throwaway browser: nothing is saved, everything is destroyed on exit
    Run {
        #[command(flatten)]
        bay: BayArgs,
        /// Page to open
        url: Option<String>,
    },
    /// Save a browser setup under a name, to launch again later
    New {
        name: String,
        #[command(flatten)]
        bay: BayArgs,
        /// Keep the browser profile between launches
        #[arg(long)]
        persistent: bool,
    },
    /// Launch a saved browser
    Launch { name: String, url: Option<String> },
    /// Stop a running browser
    Stop { name: String },
    /// List saved browsers
    Ls,
    /// Delete a saved browser and its profile data
    Rm { name: String },
    /// Build or update the images for a browser (--fresh picks up browser and system updates)
    Build {
        browser: Browser,
        #[arg(long, default_value = "latest")]
        version: String,
        /// Rebuild from scratch instead of reusing what is already built
        #[arg(long)]
        fresh: bool,
    },
}

fn main() -> Result<()> {
    let Some(command) = Cli::parse().command else { return gui::run() };
    // Ctrl-C, SIGTERM and SIGHUP must not kill us while a session is up, or its containers would be left running.
    ctrlc::set_handler(session::interrupt)?;
    match command {
        Command::Run { bay, url } => {
            let bay = bay.into_bay(false)?;
            session::launch(&format!("tmp-{}", std::process::id()), &bay, url.as_deref())
        }
        Command::New { name, bay, persistent } => {
            let bay = bay.into_bay(persistent)?;
            bay::update(|bays| {
                bay::check_new_name(&name, bays)?;
                bays.insert(name.clone(), bay);
                Ok(())
            })?;
            println!("saved browser '{name}'");
            Ok(())
        }
        Command::Launch { name, url } => {
            let bays = bay::load()?;
            let bay = bays.get(&name).with_context(|| format!("no browser named '{name}'"))?;
            session::launch(&name, bay, url.as_deref())
        }
        Command::Stop { name } => session::stop(&name),
        Command::Ls => {
            let running = session::running()?;
            let bays = bay::load()?;
            // Throwaway sessions, and any session whose launcher was killed before it could clean up.
            for name in running.iter().filter(|name| !bays.contains_key(*name)) {
                println!("{name:<20} {:<59} RUNNING", format!("not saved; end it with: airlock stop {name}"));
            }
            for (name, b) in bays {
                println!(
                    "{name:<20} {:<20} {:<10} {:<7} {:<7} {:<11} {}",
                    bay::slug(&b.browser),
                    b.version,
                    bay::slug(&b.containment),
                    bay::slug(&b.route),
                    if b.persistent { "persistent" } else { "temporary" },
                    if running.contains(&name) { "RUNNING" } else { "" },
                );
            }
            Ok(())
        }
        Command::Rm { name } => {
            bay::check_name(&name)?;
            // Held until the bay is gone, so no launch can start in between.
            let _idle = session::claim(&name).map_err(|e| anyhow::anyhow!("{e:#}; stop it first"))?;
            bay::update(|bays| {
                ensure!(bays.contains_key(&name), "no browser named '{name}'");
                images::remove_home(&name)?;
                bays.remove(&name);
                Ok(())
            })?;
            println!("deleted browser '{name}' and its profile data");
            Ok(())
        }
        Command::Build { browser, version, fresh } => {
            let bay = Bay { browser, version, containment: Containment::Kvm, route: Route::Direct, vpn_interface: None, persistent: false, gpu: false };
            bay.check()?;
            println!("built {}", images::ensure(&bay, fresh)?);
            if let Some(why) = bay.unverified() {
                println!("warning: {why}");
            }
            Ok(())
        }
    }
}
