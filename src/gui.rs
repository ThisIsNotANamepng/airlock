//! The mission-control window. It is a thin shell over the command line: launching a bay runs
//! `airlock launch <name>` as a child process and renders its preflight lines.

use crate::bay::{self, Bay, Browser, Containment, Route};
use crate::session;
use clap::ValueEnum;
use iced::widget::{button, column, container, mouse_area, pick_list, row, scrollable, text, text_input, Column, Space};
use iced::window;
use iced::{alignment, font, Background, Border, Color, Element, Font, Length, Subscription, Task, Theme};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::time::Duration;

// Low-contrast neutral greys with an off-white accent. Colour is reserved for state.
const BG: Color = Color::from_rgb(0.125, 0.129, 0.141);
const PANEL: Color = Color::from_rgb(0.180, 0.184, 0.200);
const STROKE: Color = Color::from_rgb(0.290, 0.298, 0.318);
const TEXT: Color = Color::from_rgb(0.860, 0.868, 0.884);
const DIM: Color = Color::from_rgb(0.610, 0.622, 0.645);
const ACCENT: Color = Color::from_rgb(0.965, 0.968, 0.975);
const GREEN: Color = Color::from_rgb(0.560, 0.790, 0.610);
const AMBER: Color = Color::from_rgb(0.880, 0.740, 0.440);
const RED: Color = Color::from_rgb(0.890, 0.520, 0.480);

const SANS: Font = Font::with_name("Barlow");
const BOLD: Font = Font { weight: font::Weight::Bold, ..SANS };
/// Only for things that really are terminal text: the session log, versions and interface names.
const MONO: Font = Font::with_name("JetBrains Mono");

impl std::fmt::Display for Browser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Browser::Firefox => "Firefox",
            Browser::Librewolf => "LibreWolf",
            Browser::Brave => "Brave",
            Browser::Chrome => "Google Chrome",
            Browser::Chromium => "Chromium",
            Browser::UngoogledChromium => "Ungoogled Chromium",
            Browser::Tor => "Tor Browser",
            Browser::Mullvad => "Mullvad Browser",
        })
    }
}

#[derive(Clone, Copy, PartialEq)]
enum StepState {
    Running,
    Ok,
    Failed,
}

enum Event {
    Line(String),
    Exited,
}

struct Running {
    steps: Vec<(String, StepState)>,
    log: Vec<String>,
    events: Receiver<Event>,
    live: bool,
}

struct App {
    bays: BTreeMap<String, Bay>,
    /// The bay being shown. None means the form is a new, unsaved bay.
    selected: Option<String>,
    name: String,
    draft: Bay,
    /// Network interfaces on this computer, offered when the route is VPN.
    interfaces: Vec<String>,
    error: Option<String>,
    sessions: BTreeMap<String, Running>,
    /// Bays running that this window did not start (for example, left over from a previous window).
    external: Vec<String>,
    /// Bays being stopped right now.
    stopping: Vec<String>,
    /// Host requirements as (what to say when it is missing, whether it is met).
    host: [(&'static str, bool); 3],
}

#[derive(Debug, Clone)]
enum Message {
    Select(Option<String>),
    Name(String),
    Browser(Browser),
    Version(String),
    Containment(Containment),
    Route(Route),
    VpnInterface(String),
    Persistent(bool),
    Gpu(bool),
    Save,
    Delete,
    Launch,
    Stop,
    /// A stop finished: the bay's name, and what went wrong if anything did.
    Stopped(String, Result<(), String>),
    Tick,
    /// The window draws its own title bar, so it handles these itself.
    Drag,
    Resize,
    Minimize,
    Maximize,
    Close,
    #[cfg(debug_assertions)]
    Shoot,
    #[cfg(debug_assertions)]
    Shot(iced::window::Screenshot),
}

fn blank() -> Bay {
    Bay { browser: Browser::Firefox, version: "latest".into(), containment: Containment::Kvm, route: Route::Direct, vpn_interface: None, persistent: false, gpu: true }
}

impl App {
    fn new() -> (Self, Task<Message>) {
        let (bays, error) = match bay::load() {
            Ok(bays) => (bays, None),
            Err(e) => (BTreeMap::new(), Some(format!("{e:#}"))),
        };
        let mut app = App {
            bays,
            selected: None,
            name: String::new(),
            draft: blank(),
            interfaces: Vec::new(),
            error,
            sessions: BTreeMap::new(),
            external: session::running().unwrap_or_default(),
            stopping: Vec::new(),
            host: [
                // The same checks a launch makes, so the window and a launch cannot disagree.
                ("podman is not installed", session::has_podman().is_ok()),
                ("/dev/kvm is not usable, so KVM browsers cannot start", session::has_kvm().is_ok()),
                ("this is not a Wayland session", session::wayland_socket().is_ok()),
            ],
        };
        let first = app.bays.keys().next().cloned();
        app.select(first);
        #[cfg(debug_assertions)]
        if std::env::var_os("AIRLOCK_SHOT").is_some() {
            // Dev only: with AIRLOCK_SHOT_DEMO, fake a session so the progress column appears in the screenshot.
            if let (Some(name), true) = (app.selected.clone(), std::env::var_os("AIRLOCK_SHOT_DEMO").is_some()) {
                let mut run = Running { steps: Vec::new(), log: Vec::new(), events: channel().1, live: true };
                for line in ["[ ok ] host checks", "[ ok ] images", "STEP 4/5: RUN apt-get update", "[ ok ] guest disk", "[ .. ] route vpn"] {
                    run.line(line.to_string());
                }
                app.sessions.insert(name, run);
            }
            return (app, Task::perform(async { std::thread::sleep(Duration::from_millis(1500)) }, |_| Message::Shoot));
        }
        (app, Task::none())
    }

    fn select(&mut self, name: Option<String>) {
        self.draft = name.as_ref().and_then(|n| self.bays.get(n)).cloned().unwrap_or_else(blank);
        self.list_interfaces();
        self.name.clear();
        self.selected = name;
    }

    fn list_interfaces(&mut self) {
        let names = std::fs::read_dir("/sys/class/net").into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned());
        self.interfaces = names.filter(|n| n != "lo").collect();
        self.interfaces.sort();
    }

    fn is_running(&self, name: &str) -> bool {
        self.sessions.get(name).is_some_and(|s| s.live) || self.external.iter().any(|n| n == name)
    }

    /// Launched from this window but the sandbox is not up yet.
    fn is_starting(&self, name: &str) -> bool {
        self.sessions.get(name).is_some_and(|r| r.live && !r.steps.iter().any(|(l, s)| l == "launch" && *s == StepState::Ok))
    }

    /// Validate the form and write it to disk. Returns the bay's name.
    fn save(&mut self) -> anyhow::Result<String> {
        if self.draft.route != Route::Vpn {
            self.draft.vpn_interface = None;
        }
        self.draft.check()?;
        let draft = &self.draft;
        // Start from the file, not from what this window read earlier: the command line may have changed it.
        let (name, bays) = bay::update(|bays| {
            let name = match &self.selected {
                Some(name) => {
                    // A KVM profile is a disk image and a podman profile is a folder, so after either change
                    // the next launch would start empty while the old profile stayed on disk.
                    let hides_profile = bays.get(name).is_some_and(|saved| saved.persistent && (saved.containment != draft.containment || !draft.persistent));
                    anyhow::ensure!(
                        !(hides_profile && crate::images::has_home(name)),
                        "'{name}' has a saved profile, and changing its containment or making it temporary would leave that profile behind. Delete this browser and create a new one instead"
                    );
                    name.clone()
                }
                None => {
                    bay::check_new_name(&self.name, bays)?;
                    self.name.clone()
                }
            };
            bays.insert(name.clone(), draft.clone());
            Ok((name, bays.clone()))
        })?;
        self.bays = bays;
        self.selected = Some(name.clone());
        Ok(name)
    }

    fn launch(&mut self) -> anyhow::Result<()> {
        let name = self.save()?;
        anyhow::ensure!(!self.is_running(&name), "'{name}' is already running");
        let mut child = Command::new(std::env::current_exe()?)
            .args(["launch", &name])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let (tx, events) = channel();
        let (stdout, stderr) = (child.stdout.take().expect("piped"), child.stderr.take().expect("piped"));
        let tx_err = tx.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                let _ = tx_err.send(Event::Line(line));
            }
        });
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                let _ = tx.send(Event::Line(line));
            }
            let _ = child.wait();
            let _ = tx.send(Event::Exited);
        });
        self.sessions.insert(name, Running { steps: Vec::new(), log: Vec::new(), events, live: true });
        Ok(())
    }

    fn tick(&mut self) {
        let mut finished = false;
        for run in self.sessions.values_mut().filter(|r| r.live) {
            while let Ok(event) = run.events.try_recv() {
                match event {
                    Event::Exited => {
                        run.live = false;
                        finished = true;
                    }
                    Event::Line(line) => run.line(line),
                }
            }
        }
        if finished {
            self.external = session::running().unwrap_or_default();
        }
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        let on_window = |action: fn(window::Id) -> Task<Message>| window::latest().and_then(action);
        match message {
            Message::Drag => return on_window(window::drag),
            Message::Resize => return on_window(|id| window::drag_resize(id, window::Direction::SouthEast)),
            Message::Minimize => return on_window(|id| window::minimize(id, true)),
            Message::Maximize => return on_window(window::toggle_maximize),
            Message::Close => return on_window(window::close),
            _ => {}
        }
        if !matches!(message, Message::Tick) {
            self.error = None; // the next thing the person does clears it, the timer does not
        }
        if matches!(message, Message::Select(_) | Message::Launch | Message::Delete) {
            // Browsers started outside this window come and go without telling it.
            // shortcut: one `podman ps` inside the click, about 0.1 s; move it to a task if clicks feel slow.
            self.external = session::running().unwrap_or_default();
        }
        let result: anyhow::Result<()> = match message {
            Message::Select(name) => {
                self.select(name);
                Ok(())
            }
            Message::Name(v) => {
                self.name = v.to_lowercase();
                Ok(())
            }
            Message::Browser(v) => {
                self.draft.browser = v;
                Ok(())
            }
            Message::Version(v) => {
                self.draft.version = v;
                Ok(())
            }
            Message::Containment(v) => {
                self.draft.containment = v;
                Ok(())
            }
            Message::Route(v) => {
                self.draft.route = v;
                // The VPN may have been connected since the window opened.
                self.list_interfaces();
                Ok(())
            }
            Message::VpnInterface(v) => {
                self.draft.vpn_interface = Some(v);
                Ok(())
            }
            Message::Persistent(v) => {
                self.draft.persistent = v;
                Ok(())
            }
            Message::Gpu(v) => {
                self.draft.gpu = v;
                Ok(())
            }
            Message::Save => self.save().map(drop),
            Message::Launch => self.launch(),
            Message::Tick => {
                self.tick();
                Ok(())
            }
            Message::Stop => match self.selected.clone() {
                Some(name) if !self.stopping.contains(&name) => {
                    // podman can take seconds to stop a browser, so it works on its own thread
                    // and the window stays alive meanwhile.
                    self.stopping.push(name.clone());
                    let (done, result) = iced::futures::channel::oneshot::channel();
                    let bay = name.clone();
                    std::thread::spawn(move || done.send(session::stop(&bay).map_err(|e| format!("{e:#}"))));
                    return Task::perform(result, move |stopped| Message::Stopped(name.clone(), stopped.unwrap_or_else(|_| Err("stopping was interrupted".into()))));
                }
                _ => Ok(()),
            },
            Message::Stopped(name, stopped) => {
                self.stopping.retain(|n| *n != name);
                self.external = session::running().unwrap_or_default();
                stopped.map_err(anyhow::Error::msg)
            }
            Message::Delete => self.delete(),
            Message::Drag | Message::Resize | Message::Minimize | Message::Maximize | Message::Close => Ok(()), // handled above
            #[cfg(debug_assertions)]
            Message::Shoot => return iced::window::latest().and_then(iced::window::screenshot).map(Message::Shot),
            #[cfg(debug_assertions)]
            Message::Shot(shot) => {
                // Dev only: dump the window as a PPM so the layout can be checked without a person looking.
                let mut ppm = format!("P6 {} {} 255\n", shot.size.width, shot.size.height).into_bytes();
                ppm.extend(shot.rgba.chunks(4).flat_map(|p| [p[0], p[1], p[2]]));
                let _ = std::fs::write(std::env::var_os("AIRLOCK_SHOT").expect("checked at boot"), ppm);
                return iced::exit();
            }
        };
        if let Err(e) = result {
            self.error = Some(format!("{e:#}"));
        }
        Task::none()
    }

    fn delete(&mut self) -> anyhow::Result<()> {
        let Some(name) = self.selected.clone() else { return Ok(()) };
        anyhow::ensure!(!self.is_running(&name), "'{name}' is running; stop it first");
        // Held until the bay is gone, so a launch from a terminal cannot start in between.
        let _idle = session::claim(&name).map_err(|e| anyhow::anyhow!("{e:#}; stop it first"))?;
        // The list is read first: if that fails, nothing has been erased yet.
        self.bays = bay::update(|bays| {
            crate::images::remove_home(&name)?;
            bays.remove(&name);
            Ok(bays.clone())
        })?;
        self.sessions.remove(&name);
        let first = self.bays.keys().next().cloned();
        self.select(first);
        Ok(())
    }

    fn subscription(&self) -> Subscription<Message> {
        // Only poll while something is running, so an idle window costs nothing.
        if self.sessions.values().any(|r| r.live) {
            iced::time::every(Duration::from_millis(150)).map(|_| Message::Tick)
        } else {
            Subscription::none()
        }
    }

    fn view(&self) -> Element<'_, Message> {
        let mut page = Column::new().spacing(16);
        // Host problems are the only status shown: when everything works there is nothing to report.
        for (problem, _) in self.host.iter().filter(|(_, met)| !met) {
            page = page.push(text(*problem).size(13).color(RED));
        }
        let mut body = row![self.rail(), divider(), self.form()].spacing(20).height(Length::Fill);
        if let Some(run) = self.selected.as_ref().and_then(|n| self.sessions.get(n)) {
            body = body.push(divider()).push(self.progress(run));
        }
        // Our own title bar, so the window frame matches the rest instead of the desktop's default.
        let bar = row![
            mouse_area(container(text("Airlock").size(13).color(DIM)).width(Length::Fill).padding([9, 20])).on_press(Message::Drag).on_double_click(Message::Maximize),
            button(text("–").size(15)).padding([6, 14]).style(|_, s| bar_button(TEXT, s)).on_press(Message::Minimize),
            button(text("×").size(15)).padding([6, 14]).style(|_, s| bar_button(RED, s)).on_press(Message::Close),
        ]
        .align_y(alignment::Vertical::Center);
        let rule = container(Space::new().width(Length::Fill).height(1)).style(|_| container::Style { background: Some(Background::Color(STROKE)), ..Default::default() });
        let grip = mouse_area(Space::new().width(16).height(16)).on_press(Message::Resize).interaction(iced::mouse::Interaction::ResizingDiagonallyDown);
        let content = container(page.push(body)).padding(iced::Padding { top: 20.0, right: 20.0, bottom: 4.0, left: 20.0 }).height(Length::Fill);
        container(column![bar, rule, content, row![Space::new().width(Length::Fill), grip]])
            .style(|_| container::Style { background: Some(Background::Color(BG)), text_color: Some(TEXT), border: Border { color: STROKE, width: 1.0, radius: 0.0.into() }, ..Default::default() })
            .padding(1)
            .into()
    }

    fn rail(&self) -> Element<'_, Message> {
        let mut list = Column::new().spacing(2);
        for name in self.bays.keys() {
            let mut label = row![text(name).size(14), Space::new().width(Length::Fill)].align_y(alignment::Vertical::Center);
            if self.is_starting(name) {
                label = label.push(text("starting").size(11).color(AMBER));
            } else if self.is_running(name) {
                label = label.push(text("running").size(11).color(GREEN));
            }
            let selected = self.selected.as_deref() == Some(name);
            list = list.push(button(label).width(Length::Fill).padding([7, 10]).style(move |_, s| item(selected, s)).on_press(Message::Select(Some(name.clone()))));
        }
        list = list.push(Space::new().height(10)).push(
            button(text("New browser").size(14)).width(Length::Fill).padding([7, 10]).style(move |_, s| item(self.selected.is_none(), s)).on_press(Message::Select(None)),
        );
        scrollable(list).width(190).into()
    }

    fn form(&self) -> Element<'_, Message> {
        let d = &self.draft;
        let running = self.selected.as_deref().is_some_and(|n| self.is_running(n));
        let mut form = Column::new().spacing(14).push(text(self.selected.as_deref().unwrap_or("New browser")).font(BOLD).size(22));
        if self.selected.is_none() {
            form = form.push(field("Name", text_input("letters, digits and dashes", &self.name).on_input(Message::Name).on_submit(Message::Launch).size(14).padding(7).width(300)));
        }
        form = form
            .push(field("Browser", pick_list(Browser::value_variants(), Some(d.browser), Message::Browser).text_size(14).padding(7).width(300)))
            .push(field("Version", text_input("latest", &d.version).on_input(Message::Version).font(MONO).size(14).padding(7).width(300)))
            .push(field(
                "Containment",
                column![
                    row![choice("KVM", d.containment == Containment::Kvm, Message::Containment(Containment::Kvm)), choice("Podman", d.containment == Containment::Podman, Message::Containment(Containment::Podman))].spacing(6),
                    match d.containment {
                        Containment::Kvm => note("Virtual machine with its own kernel. Use this for hostile sites.", DIM),
                        Containment::Podman => note("Container. Shares your kernel and clipboard: faster, but weaker.", AMBER),
                    },
                ]
                .spacing(6),
            ))
            .push(field(
                "Route",
                column![
                    row![choice("Direct", d.route == Route::Direct, Message::Route(Route::Direct)), choice("VPN", d.route == Route::Vpn, Message::Route(Route::Vpn)), choice("Tor", d.route == Route::Tor, Message::Route(Route::Tor))].spacing(6),
                    note(
                        match d.route {
                            Route::Direct => "Your connection. The local network and this computer are blocked.",
                            Route::Vpn => "Only through the VPN running on this computer. If it disconnects, the browser goes offline.",
                            Route::Tor => "Everything is forced through Tor.",
                        },
                        DIM
                    ),
                ]
                .spacing(6),
            ));
        if d.route == Route::Vpn {
            form = form.push(field("VPN interface", pick_list(self.interfaces.as_slice(), d.vpn_interface.as_ref(), Message::VpnInterface).placeholder("choose, e.g. proton0").font(MONO).text_size(14).padding(7).width(300)));
        }
        form = form.push(field(
            "Profile",
            column![
                row![choice("Temporary", !d.persistent, Message::Persistent(false)), choice("Persistent", d.persistent, Message::Persistent(true))].spacing(6),
                note(if d.persistent { "Bookmarks, logins and history are kept between launches." } else { "Everything is destroyed when the browser closes." }, DIM),
            ]
            .spacing(6),
        ));
        if d.containment == Containment::Podman {
            form = form.push(field("Host GPU", row![choice("On", d.gpu, Message::Gpu(true)), choice("Off", !d.gpu, Message::Gpu(false))].spacing(6)));
        }

        // One primary action. Launch saves the form first, so Save is only for changes without launching.
        let starting = self.selected.as_deref().is_some_and(|n| self.is_starting(n));
        let primary = if starting {
            // Nothing to stop yet; the steps on the right show what it is doing.
            button(text("Starting…").font(BOLD).size(14)).padding([9, 28]).style(|_, s| solid(ACCENT, s))
        } else if self.selected.as_ref().is_some_and(|n| self.stopping.contains(n)) {
            button(text("Stopping…").font(BOLD).size(14)).padding([9, 28]).style(|_, s| solid(RED, s))
        } else if running {
            button(text("Stop").font(BOLD).size(14)).padding([9, 28]).style(|_, s| solid(RED, s)).on_press(Message::Stop)
        } else {
            button(text("Launch").font(BOLD).size(14)).padding([9, 28]).style(|_, s| solid(ACCENT, s)).on_press(Message::Launch)
        };
        let mut actions = row![primary, button(text("Save").size(14)).padding([9, 18]).style(|_, s| outline(false, ACCENT, s)).on_press(Message::Save)].spacing(8);
        if self.selected.is_some() {
            actions = actions.push(Space::new().width(Length::Fill)).push(button(text("Delete").size(14)).padding([9, 18]).style(|_, s| outline(false, RED, s)).on_press_maybe((!running).then_some(Message::Delete)));
        }
        form = form.push(Space::new().height(4)).push(actions);
        if let Some(error) = &self.error {
            form = form.push(text(error).size(13).color(RED));
        }
        scrollable(form).width(Length::Fill).into()
    }

    /// Shown only once a bay has been launched from this window.
    fn progress<'a>(&self, run: &'a Running) -> Element<'a, Message> {
        let mut steps = Column::new().spacing(6);
        for (label, state) in &run.steps {
            let (word, color) = match state {
                StepState::Running => ("working", AMBER),
                StepState::Ok => ("done", GREEN),
                StepState::Failed => ("failed", RED),
            };
            steps = steps.push(row![text(label).size(13).width(Length::Fill), text(word).size(13).color(color)]);
        }
        let mut log = Column::new().spacing(2);
        for line in &run.log {
            log = log.push(text(line).font(MONO).size(11).color(DIM));
        }
        column![steps, scrollable(log).height(Length::Fill).width(Length::Fill).anchor_bottom()].spacing(16).width(330).into()
    }
}

impl Running {
    fn line(&mut self, line: String) {
        let parsed = [("[ .. ] ", StepState::Running), ("[ ok ] ", StepState::Ok), ("[fail] ", StepState::Failed)]
            .into_iter()
            .find_map(|(prefix, state)| Some((line.strip_prefix(prefix)?.to_string(), state)));
        match parsed {
            Some((rest, state)) => {
                // "[fail] label: reason" keeps the reason in the log.
                let label = rest.split(": ").next().unwrap_or(&rest).to_string();
                match self.steps.iter_mut().find(|(l, _)| *l == label) {
                    Some(step) => step.1 = state,
                    None => self.steps.push((label, state)),
                }
                if state == StepState::Failed {
                    self.log.push(rest);
                }
            }
            None => self.log.push(line),
        }
        // Image builds are chatty; keep the tail only.
        if self.log.len() > 300 {
            self.log.drain(..100);
        }
    }
}

fn note(label: &str, color: Color) -> Element<'_, Message> {
    text(label).size(12).color(color).into()
}

fn divider<'a>() -> Element<'a, Message> {
    container(Space::new().width(1).height(Length::Fill)).style(|_| container::Style { background: Some(Background::Color(STROKE)), ..Default::default() }).into()
}

fn field<'a>(label: &'a str, control: impl Into<Element<'a, Message>>) -> Element<'a, Message> {
    row![container(text(label).size(13).color(DIM)).width(130).padding([8, 0]), control.into()].spacing(10).into()
}

fn choice(label: &str, active: bool, message: Message) -> Element<'_, Message> {
    button(text(label).size(13)).padding([7, 14]).style(move |_, s| outline(active, ACCENT, s)).on_press(message).into()
}

/// A row in the bay list: no box, just a highlight on the one that is open.
fn item(selected: bool, status: button::Status) -> button::Style {
    let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
    button::Style {
        background: (selected || hovered).then_some(Background::Color(if selected { PANEL } else { Color { a: 0.5, ..PANEL } })),
        text_color: if selected { ACCENT } else { TEXT },
        border: Border { radius: 3.0.into(), ..Default::default() },
        ..Default::default()
    }
}

/// Title-bar button: plain until hovered, then it takes its colour.
fn bar_button(color: Color, status: button::Status) -> button::Style {
    let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
    button::Style { background: hovered.then_some(Background::Color(PANEL)), text_color: if hovered { color } else { DIM }, ..Default::default() }
}

/// Hairline button. `active` marks the chosen option in a group.
fn outline(active: bool, color: Color, status: button::Status) -> button::Style {
    let lit = active || matches!(status, button::Status::Hovered | button::Status::Pressed);
    let disabled = status == button::Status::Disabled;
    button::Style {
        background: active.then_some(Background::Color(Color { a: 0.12, ..color })),
        text_color: if disabled { STROKE } else if lit { color } else { TEXT },
        border: Border { color: if lit && !disabled { color } else { STROKE }, width: 1.0, radius: 3.0.into() },
        ..Default::default()
    }
}

fn solid(color: Color, status: button::Status) -> button::Style {
    let alpha = if status == button::Status::Hovered { 1.0 } else { 0.88 };
    button::Style { background: Some(Background::Color(Color { a: alpha, ..color })), text_color: BG, border: Border { radius: 3.0.into(), ..Default::default() }, ..Default::default() }
}

pub fn run() -> anyhow::Result<()> {
    let palette = iced::theme::Palette { background: BG, text: TEXT, primary: ACCENT, success: GREEN, warning: AMBER, danger: RED };
    iced::application(App::new, App::update, App::view)
        .title("Airlock")
        .theme(move |_: &App| Theme::custom("Airlock", palette))
        .subscription(App::subscription)
        .font(include_bytes!("../assets/Barlow-Regular.ttf").as_slice())
        .font(include_bytes!("../assets/Barlow-Bold.ttf").as_slice())
        .font(include_bytes!("../assets/JetBrainsMono-Regular.ttf").as_slice())
        .default_font(SANS)
        .window(window::Settings { size: (1100.0, 700.0).into(), min_size: Some((820.0, 520.0).into()), decorations: false, ..Default::default() })
        .run()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bay::ENV;

    fn app(bays: &[&str], selected: Option<&str>) -> App {
        App {
            bays: bays.iter().map(|n| (n.to_string(), blank())).collect(),
            selected: selected.map(str::to_string),
            name: String::new(),
            draft: blank(),
            interfaces: Vec::new(),
            error: None,
            sessions: BTreeMap::new(),
            external: Vec::new(),
            stopping: Vec::new(),
            host: [("", true); 3],
        }
    }

    /// Run `f` with an empty, private data directory.
    fn with_data_dir<T>(f: impl FnOnce(&std::path::Path) -> T) -> T {
        let _guard = ENV.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("airlock-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let old = std::env::var_os("XDG_DATA_HOME");
        std::env::set_var("XDG_DATA_HOME", &dir);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&dir.join("airlock"))));
        match old {
            Some(old) => std::env::set_var("XDG_DATA_HOME", old),
            None => std::env::remove_var("XDG_DATA_HOME"),
        }
        let _ = std::fs::remove_dir_all(&dir);
        result.unwrap_or_else(|e| std::panic::resume_unwind(e))
    }

    #[test]
    fn sessions_started_elsewhere_are_rechecked() {
        let _guard = ENV.lock().unwrap_or_else(|e| e.into_inner());
        // The window believes this bay is running, as it would after its browser closed by itself.
        let mut app = app(&["audit-ghost"], Some("audit-ghost"));
        app.external = vec!["audit-ghost".to_string()];
        assert!(app.is_running("audit-ghost"));
        let _ = app.update(Message::Select(Some("audit-ghost".to_string())));
        assert!(!app.is_running("audit-ghost"), "still shown as running after a click");
    }

    #[test]
    fn saving_keeps_bays_added_by_another_process() {
        with_data_dir(|_| {
            let mut app = app(&[], None); // the window opened when nothing was saved yet
            bay::save(&[("from-terminal".to_string(), blank())].into()).unwrap(); // `airlock new` meanwhile
            app.name = "from-window".to_string();
            app.save().unwrap();
            assert_eq!(bay::load().unwrap().keys().collect::<Vec<_>>(), ["from-terminal", "from-window"]);
            assert_eq!(app.bays.keys().collect::<Vec<_>>(), ["from-terminal", "from-window"]);

            bay::save(&[("from-terminal".to_string(), blank()), ("from-window".to_string(), blank()), ("later".to_string(), blank())].into()).unwrap();
            app.delete().unwrap(); // deletes the selected bay, "from-window"
            assert_eq!(bay::load().unwrap().keys().collect::<Vec<_>>(), ["from-terminal", "later"]);

            app.select(None);
            app.name = "later".to_string(); // a name this window has not seen, but the file has
            assert!(app.save().is_err(), "overwrote a bay saved by another process");
        });
    }

    #[test]
    fn a_saved_profile_cannot_be_hidden_by_an_edit() {
        with_data_dir(|data| {
            let saved = Bay { persistent: true, ..blank() }; // KVM, persistent
            bay::save(&[("keep".to_string(), saved.clone())].into()).unwrap();
            std::fs::create_dir_all(data.join("homes")).unwrap();
            std::fs::write(data.join("homes/keep.img"), "logins").unwrap();
            let mut app = app(&[], None);
            app.select(Some("keep".to_string()));

            app.draft = Bay { containment: Containment::Podman, ..saved.clone() };
            assert!(app.save().is_err(), "switched to podman, where the KVM profile disk is not used");
            app.draft = Bay { persistent: false, ..saved.clone() };
            assert!(app.save().is_err(), "became temporary while the profile stays on disk");
            app.draft = Bay { route: Route::Tor, ..saved.clone() };
            assert!(app.save().is_ok(), "other settings can still change");

            std::fs::remove_file(data.join("homes/keep.img")).unwrap();
            app.draft = Bay { containment: Containment::Podman, ..saved };
            assert!(app.save().is_ok(), "nothing saved yet, so nothing to hide");
        });
    }

    #[test]
    fn a_finished_stop_updates_the_window() {
        let _guard = ENV.lock().unwrap_or_else(|e| e.into_inner());
        let mut app = app(&["audit-ghost"], Some("audit-ghost"));
        app.external = vec!["audit-ghost".to_string()];
        app.stopping = vec!["audit-ghost".to_string()];
        let _ = app.update(Message::Stop); // a second click while it is stopping does nothing
        assert_eq!(app.stopping, ["audit-ghost"]);
        let _ = app.update(Message::Stopped("audit-ghost".to_string(), Err("podman said no".to_string())));
        assert!(app.stopping.is_empty());
        assert!(!app.is_running("audit-ghost"), "the list of running browsers was not rechecked");
        assert_eq!(app.error.as_deref(), Some("podman said no"));
    }

    #[test]
    fn a_failed_delete_keeps_the_profile() {
        with_data_dir(|data| {
            std::fs::create_dir_all(data.join("homes/keep")).unwrap();
            std::fs::write(data.join("bays.toml"), "this is not a bay list").unwrap();
            let mut app = app(&["keep"], Some("keep"));
            assert!(app.delete().is_err());
            assert!(data.join("homes/keep").exists(), "the profile was erased although the bay could not be deleted");
        });
    }

    #[test]
    fn the_timer_does_not_wipe_an_error() {
        let _guard = ENV.lock().unwrap_or_else(|e| e.into_inner());
        let mut app = app(&[], None);
        app.error = Some("read me".to_string());
        let _ = app.update(Message::Tick); // fires every 150 ms while a browser runs
        assert_eq!(app.error.as_deref(), Some("read me"));
    }

    #[test]
    fn preflight_lines() {
        let mut run = Running { steps: Vec::new(), log: Vec::new(), events: channel().1, live: true };
        for line in ["[ .. ] images", "STEP 1/4: FROM debian", "[ ok ] images", "[ .. ] route vpn", "[fail] route vpn: no handshake"] {
            run.line(line.to_string());
        }
        assert_eq!(run.steps.len(), 2);
        assert!(run.steps[0] == ("images".to_string(), StepState::Ok));
        assert!(run.steps[1] == ("route vpn".to_string(), StepState::Failed));
        assert_eq!(run.log, ["STEP 1/4: FROM debian", "route vpn: no handshake"]);
    }
}
