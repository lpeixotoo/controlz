//! `controlz ac ...`: clap glue over `controlz_core::ac`.
//!
//! `setup` provisions the module (or, with `--info-only`, only reads it) and
//! continues as `serve`. It sends the Wi-Fi password only to a module whose
//! setup key and uuid pass `controlz_core::ac::setup::ModuleTrust` (B2), and
//! only after the user confirms on the terminal (`--yes` skips that only for
//! the remembered AC with its remembered key). The question is asked with no
//! connection to the module open (it drops idle ones); the password then goes
//! over a new connection that must show the confirmed key and uuid. `serve`
//! runs the local cloud, the broker and the IPC socket in the foreground;
//! `status` and `set` talk to that serve over IPC.
//! With `--dns`, `setup` and `serve` also run the provisioning DNS fallback
//! (`controlz_core::ac::dns`) for as long as they run.

use std::fmt::Write as _;
use std::io::{BufRead as _, IsTerminal as _};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::{Args, Parser, Subcommand, ValueEnum};
use controlz_core::ac::cloud::{API_PORT, CloudConfig, MQTT_PORT};
use controlz_core::ac::controller::{AcChange, AcController, AcStatus, Milestone, ServeConfig};
use controlz_core::ac::dns::{self, DnsConfig, DnsServer, NameRule};
use controlz_core::ac::mqtt::{PIN_WINDOW, Pinning};
use controlz_core::ac::pki::{ModulePins, Pki, TestServerCert};
use controlz_core::ac::setup::{
    self, CONFIRM_TIMEOUT, DeviceInfo, KeyStatus, ModuleTrust, ProvisionError, ProvisionRequest,
    Release, SetupCheck, UuidStatus,
};
use controlz_core::ac::tls::short_sha256;
use controlz_core::ac::tlv::{AcMode, AcState, ComfortOffset, FanSpeed, TargetTemp};
use controlz_core::{Config, ControlError, Secret};
use tokio::net::UnixListener;
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;

use crate::ac_ipc;
use crate::secrets::Error;

/// How long `setup` waits for this Mac to get its home address back.
const ADDRESS_WAIT: Duration = Duration::from_mins(3);

#[derive(Debug, Subcommand)]
pub enum AcCmd {
    /// Provision the AC's Wi-Fi module (hotspot mode) to this Mac, then serve it
    Setup(SetupArgs),
    /// Run the local cloud and MQTT broker for the provisioned AC (foreground)
    Serve(ServeArgs),
    /// Show the AC's state (needs `controlz ac serve` running)
    Status,
    /// Change the AC's state and print the state it reports back
    Set(SetArgs),
}

#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)] // independent clap flags
pub struct SetupArgs {
    /// Only read the module's device info; sends nothing that provisions it
    #[arg(long)]
    info_only: bool,
    /// The module's address on its LG… network (its gateway)
    #[arg(long)]
    host: String,
    /// The module's setup port
    #[arg(long, default_value_t = setup::SETUP_PORT)]
    port: u16,
    /// Also print identifiers (uuid, MAC, …); keep them out of the repo
    #[arg(long)]
    show_ids: bool,
    /// Send `setDeviceInit` before `getDeviceInfo` (retry if the module refuses)
    #[arg(long)]
    init: bool,
    /// The home Wi-Fi network the AC joins; its password is read from piped stdin
    #[arg(long, required_unless_present = "info_only")]
    ssid: Option<String>,
    /// What the AC is told to call this Mac: `ip` (ac.bind as is),
    /// `sslip` (<ip-with-dashes>.sslip.io) or a fully qualified DNS name
    #[arg(long, default_value = "ip")]
    hostname: String,
    #[command(flatten)]
    dns: DnsArgs,
    /// Set up a different AC than the remembered one (or the same AC with a
    /// new setup key); you confirm its key, which replaces the remembered
    /// uuid and key
    #[arg(long, conflicts_with = "yes")]
    new_device: bool,
    /// Send the Wi-Fi password without asking (for scripts): only to the
    /// remembered AC with its remembered setup key; a first setup is refused
    #[arg(long)]
    yes: bool,
}

#[derive(Debug, Default, Args)]
pub struct ServeArgs {
    #[command(flatten)]
    dns: DnsArgs,
    /// Pin the AC's own (LG-issued) client certificate key on its next
    /// connect if none is pinned yet; `--dns` implies it
    #[arg(long)]
    pin: bool,
    /// TEST ONLY (T1.11): present a deliberately wrong server certificate on
    /// 443 and 8883 (in memory, nothing saved) to see whether the AC checks
    /// it; never use for normal serving
    #[arg(long, value_name = "KIND", conflicts_with_all = ["pin", "dns"])]
    insecure_test_server_cert: Option<TestCertArg>,
}

/// `--insecure-test-server-cert` values (TEST ONLY, T1.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum TestCertArg {
    /// Right hostname, signed by a throwaway CA the AC never got
    ForeignCa,
    /// Signed by our server CA, but for wrong-host.invalid
    WrongHost,
}

impl TestCertArg {
    fn kind(self) -> TestServerCert {
        match self {
            Self::ForeignCa => TestServerCert::ForeignCa,
            Self::WrongHost => TestServerCert::WrongHost,
        }
    }

    fn banner(self) -> String {
        let kind = match self {
            Self::ForeignCa => "foreign-CA",
            Self::WrongHost => "wrong-hostname",
        };
        format!(
            "serve: TEST ONLY: presenting a {kind} server certificate on 443 and 8883; \
             nothing is saved"
        )
    }
}

/// The provisioning DNS fallback flags, shared by `setup` and `serve`.
#[derive(Debug, Clone, PartialEq, Args)]
pub struct DnsArgs {
    /// Also answer DNS on UDP/TCP 53: LG's setup names (*.lgthinq.com) resolve
    /// to ac.bind, the rest is forwarded; needs the router steps it prints
    #[arg(long)]
    dns: bool,
    /// Where `--dns` forwards every other name (port 53)
    #[arg(long, default_value_t = dns::DEFAULT_UPSTREAM, requires = "dns")]
    dns_upstream: IpAddr,
    /// One more name `--dns` answers with ac.bind (repeatable; a leading `.`
    /// means every name below that domain)
    #[arg(long = "dns-name", value_name = "NAME", requires = "dns")]
    dns_names: Vec<String>,
    /// A name `--dns` refuses with an empty answer (NODATA), never forwarded
    /// (repeatable): `name`, `.domain` (every name below it) or
    /// `prefix*.domain`; wins over the answered names but must not match
    /// common.lgthinq.com or the advertised host. For an AC stuck on LG's
    /// "aic" names: --dns-refuse 'aic-*.lgthinq.com' --dns-refuse
    /// aic.lgthinq.com --dns-refuse .aic.lgthinq.com
    #[arg(long = "dns-refuse", value_name = "RULE", requires = "dns")]
    dns_refuse: Vec<String>,
}

impl Default for DnsArgs {
    fn default() -> Self {
        Self {
            dns: false,
            dns_upstream: dns::DEFAULT_UPSTREAM,
            dns_names: Vec::new(),
            dns_refuse: Vec::new(),
        }
    }
}

/// `ac set` flags; also parsed by `serve` from the IPC request.
#[derive(Debug, Clone, Default, PartialEq, Args)]
pub struct SetArgs {
    /// on | off (power is sent alone, before anything else)
    #[arg(long, value_parser = parse_on_off)]
    power: Option<bool>,
    /// cool | dry | fan | auto
    #[arg(long)]
    mode: Option<AcMode>,
    /// Target temperature in °C, 18–30 in 0.5 steps (not in auto)
    #[arg(long)]
    temp: Option<f32>,
    /// low | low-mid | mid | mid-high | high | auto
    #[arg(long)]
    fan: Option<FanSpeed>,
    /// Comfort offset in auto mode, -2..=2
    #[arg(long, allow_negative_numbers = true)]
    offset: Option<i8>,
    /// Display light: on | off
    #[arg(long, value_parser = parse_on_off)]
    light: Option<bool>,
}

impl SetArgs {
    fn to_change(&self) -> Result<AcChange, controlz_core::ControlError> {
        Ok(AcChange {
            power: self.power,
            mode: self.mode,
            temp: self.temp.map(TargetTemp::from_celsius).transpose()?,
            fan: self.fan,
            offset: self.offset.map(ComfortOffset::new).transpose()?,
            light: self.light,
        })
    }

    /// The flags again, as `serve` parses them from the IPC request.
    fn to_argv(&self) -> Vec<String> {
        let on_off = |b: bool| if b { "on" } else { "off" }.to_owned();
        let mut argv = vec!["set".to_owned()];
        let mut push = |flag: &str, value: Option<String>| {
            if let Some(value) = value {
                argv.extend([format!("--{flag}"), value]);
            }
        };
        push("power", self.power.map(on_off));
        push("mode", self.mode.map(|m| m.to_string()));
        push("temp", self.temp.map(|t| t.to_string()));
        push("fan", self.fan.map(|f| f.to_string()));
        push("offset", self.offset.map(|o| o.to_string()));
        push("light", self.light.map(on_off));
        argv
    }
}

fn parse_on_off(s: &str) -> Result<bool, String> {
    match s.to_ascii_lowercase().as_str() {
        "on" | "true" | "1" => Ok(true),
        "off" | "false" | "0" => Ok(false),
        _ => Err(format!("expected on or off, got {s:?}")),
    }
}

/// What `serve` accepts over IPC: the same clap types as the CLI.
#[derive(Debug, Parser)]
#[command(name = "ac", disable_help_subcommand = true)]
struct IpcRequest {
    #[command(subcommand)]
    cmd: IpcCmd,
}

#[derive(Debug, Subcommand)]
enum IpcCmd {
    Status,
    Set(SetArgs),
}

/// `getDeviceInfo` fields that identify nothing; printed without `--show-ids`.
const PLAIN_FIELDS: &[&str] = &[
    "agentVer",
    "countryCode",
    "demandType",
    "deviceType",
    "errorCode",
    "errorcodeDisplay",
    "factoryResetCode",
    "isReg",
    "mdFota",
    "modemVer",
    "protocolVer",
    "subErrorCode",
    "supportsWpa3",
];

pub fn run(cmd: AcCmd) -> Result<(), Error> {
    match cmd {
        AcCmd::Setup(args) => run_setup(&args),
        AcCmd::Serve(args) => run_serve(&args),
        AcCmd::Status => run_client(&["status".to_owned()]),
        AcCmd::Set(args) => {
            // Fail on bad values here rather than after a round trip.
            args.to_change()?.check()?;
            run_client(&args.to_argv())
        }
    }
}

fn runtime() -> Result<tokio::runtime::Runtime, Error> {
    Ok(tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?)
}

fn run_setup(args: &SetupArgs) -> Result<(), Error> {
    if args.info_only {
        // Reads the remembered AC only to rate the module; remembers nothing.
        let cfg = Config::load_from(&Config::default_path()?)?;
        let trust = ModuleTrust::new(cfg.remembered_module())?;
        let check = runtime()?.block_on(setup::read_device_info(
            &args.host, args.port, args.init, &trust,
        ))?;
        print!("{}", render(&check.info, args.show_ids));
        print!("{}", render_checks(&check));
        return Ok(());
    }
    let ssid = args
        .ssid
        .as_deref()
        .ok_or("--ssid is required for a full setup")?;
    // Before anything else (stdin, PKI, the module): the confirmation
    // prompts need a terminal. Its reader starts now, so whatever is typed
    // before the module is shown is read here and discarded before each
    // question (`Prompter::discard_typed_ahead`).
    let prompter = if args.yes {
        None
    } else {
        Some(Prompter::on_tty(open_tty()?)?)
    };
    let path = Config::default_path()?;
    let mut cfg = Config::load_from(&path)?;
    let bind = configured_bind(&cfg)?;
    let host = advertised_host(&args.hostname, bind)?;
    let cloud = CloudConfig {
        bind,
        port: API_PORT,
        advertised_host: host.clone(),
    };
    cloud.validate()?;
    let dns_config = dns_config(&args.dns, bind, &host)?;
    // Before touching the module, so a PKI problem or an old serve still
    // holding the ports and the socket cannot strand it.
    let pki_dir = Pki::default_dir()?;
    let pki = Pki::load_or_create(&pki_dir, &host)?;
    let runtime = runtime()?;
    let listener = runtime.block_on(ac_ipc::bind(&ac_ipc::default_socket_path()?))?;
    // Also before the module: a busy or refused port 53 aborts here. Kept
    // alive (it is dropped at return) through the wait and the serve below.
    let _dns = start_dns(&runtime, dns_config.as_ref(), RouterSteps::Setup)?;
    let request = ProvisionRequest {
        api_server: cloud.api_server(),
        mqtt_server: cloud.mqtt_server(),
        ssid: ssid.to_owned(),
        password: read_password_from_stdin()?,
        init: args.init,
    };
    // With --yes, a first setup is refused before any byte is sent.
    let trust = ModuleTrust {
        new_device: args.new_device,
        unattended: args.yes,
        ..ModuleTrust::new(cfg.remembered_module())?
    };
    // The host is this Mac's IP (or derived from it): keep it off the screen.
    println!(
        "setup: provisioning the module (hostname strategy: {})",
        args.hostname
    );
    let mut saved = false;
    let confirm = {
        let (cfg, saved, host, path) = (&mut cfg, &mut saved, &host, &path);
        move |check: SetupCheck| async move {
            let answer = confirm_setup(&check, prompter);
            let confirmed = confirm_and_remember(&check, answer, cfg, path, host).await?;
            *saved = confirmed;
            Ok(confirmed)
        }
    };
    let provisioned = runtime.block_on(setup::provision(
        &args.host, args.port, &request, &trust, confirm,
    ));
    let done = provisioned.map_err(|e| setup_failure(&e, saved))?;
    let info = &done.check.info;
    let uuid = info.uuid.clone().ok_or("getDeviceInfo returned no uuid")?;
    match &done.release {
        Release::Acknowledged => {
            println!("setup: {} provisioned and released", info.model_name);
        }
        Release::NoReply { reason } => println!(
            "setup: {} got the Wi-Fi settings; no confirmation ({reason}), \
             assuming it left its hotspot",
            info.model_name
        ),
    }
    println!(
        "setup: switch this Mac back to the home Wi-Fi now; waiting up to {} min for ac.bind",
        ADDRESS_WAIT.as_secs() / 60
    );
    runtime.block_on(wait_for_address(bind, ADDRESS_WAIT))?;
    println!("setup: ac.bind is up; serving");
    // A setup is always a pinning window (D21), closed after the first pin
    // or PIN_WINDOW (B2).
    let config = serve_config(bind, host, &pki_dir, Some(PIN_WINDOW));
    runtime.block_on(serve(config, pki, uuid, listener, Some(PIN_WINDOW)))
}

/// The error `setup` reports, with what to do next. `saved` means the user
/// confirmed and the module is remembered. Only once the Wi-Fi settings were
/// sent may the AC have left its hotspot; before that (a phase-3 refusal, a
/// failed reconnect, a refused `setCertInfo`) it got no password and stays
/// unprovisioned, so the setup is simply run again from setup mode.
fn setup_failure(e: &ProvisionError, saved: bool) -> String {
    if e.wifi_sent {
        format!(
            "{e}\nsetup: the Wi-Fi settings were sent and ac.uuid and ac.host were saved; if \
             the AC left its LG hotspot, rejoin the home Wi-Fi and run `controlz ac serve --pin`"
        )
    } else if saved {
        format!(
            "{e}\nsetup: the Wi-Fi password was not sent. The module is remembered (ac.uuid, \
             ac.host and its setup key were saved): put the AC back in setup mode, join its LG \
             hotspot again and re-run the setup (--yes works now)"
        )
    } else {
        e.to_string()
    }
}

/// The confirmation hook of `setup`: awaits `answer` and, only on a yes,
/// remembers the module (uuid, setup key) and `ac.host` in `cfg` and saves it
/// to `path`. `Ok(true)` means confirmed and saved; on a no, nothing changes.
async fn confirm_and_remember(
    check: &SetupCheck,
    answer: impl Future<Output = Result<bool, ControlError>>,
    cfg: &mut Config,
    path: &Path,
    host: &str,
) -> Result<bool, ControlError> {
    if !answer.await? {
        return Ok(false);
    }
    // Only now: what is remembered is what the user confirmed.
    let module = check.to_remember().ok_or_else(|| ControlError::Device {
        message: "getDeviceInfo returned no uuid".to_owned(),
    })?;
    cfg.remember_module(&module)?;
    cfg.set("ac.host", host)?;
    cfg.save_to(path)?;
    println!("setup: ac.uuid, ac.host and the setup key saved");
    Ok(true)
}

/// Opens the controlling terminal for the confirmation prompts (stdin
/// carries the password).
fn open_tty() -> Result<std::fs::File, Error> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| {
            "no terminal for the confirmation prompt; run setup in a terminal (a first setup \
             can't be confirmed with --yes)"
                .into()
        })
}

/// Line-based prompts on a terminal: writes to `writer`, reads answers from
/// one blocking reader thread through a line channel, so the core's
/// confirmation timeout can abandon a pending read.
///
/// The thread starts before the module is contacted; lines typed before a
/// question is shown sit in the channel and are discarded, so typed-ahead
/// input can't answer a question the user hasn't read (B2).
struct Prompter<W> {
    lines: tokio::sync::mpsc::UnboundedReceiver<String>,
    writer: W,
}

impl Prompter<std::fs::File> {
    /// Prompts on `tty` (both directions).
    fn on_tty(tty: std::fs::File) -> std::io::Result<Self> {
        let reader = tty.try_clone()?;
        Ok(Self::new(reader, tty))
    }
}

impl<W: std::io::Write> Prompter<W> {
    /// Starts the reader thread on `reader`; it stops at EOF, on a read error
    /// or once the prompter is dropped (after its next line).
    fn new<R: std::io::Read + Send + 'static>(reader: R, writer: W) -> Self {
        let (tx, lines) = tokio::sync::mpsc::unbounded_channel();
        std::thread::spawn(move || {
            let mut reader = std::io::BufReader::new(reader);
            loop {
                let mut line = String::new();
                match reader.read_line(&mut line) {
                    Ok(1..) if tx.send(line).is_ok() => {}
                    _ => break,
                }
            }
        });
        Self { lines, writer }
    }

    /// Writes `text` as is.
    fn say(&mut self, text: &str) -> std::io::Result<()> {
        self.writer.write_all(text.as_bytes())?;
        self.writer.flush()
    }

    /// Drops every line typed so far, without waiting.
    fn discard_typed_ahead(&mut self) {
        while self.lines.try_recv().is_ok() {}
    }

    /// Writes `prompt` and waits for one line typed after it; `None` at EOF.
    async fn ask(&mut self, prompt: &str) -> std::io::Result<Option<String>> {
        self.discard_typed_ahead();
        self.say(prompt)?;
        Ok(self.lines.recv().await)
    }
}

/// Why the setup stopped on a "no" to the sticker check. Holds no MAC
/// characters.
const STICKER_MISMATCH: &str = "setup: stopped: the module doesn't match your AC's sticker, so \
                                this may not be your AC. The Wi-Fi password was not sent.";

/// Shows what was found and asks on `prompter` (the terminal) whether to send
/// the Wi-Fi password, after the sticker check; without a prompter
/// (`--yes`), only prints it and confirms, asking nothing.
///
/// The sticker check shows the last 4 characters of the module's MAC (the
/// uuid tail, [`setup::mac_tail`]) on the prompter only: never on stdout, in
/// logs, the config or an error. "y", "yes" or Enter continue; "n" or "no"
/// stop with [`STICKER_MISMATCH`]; anything else or EOF declines.
async fn confirm_setup<W: std::io::Write>(
    check: &SetupCheck,
    prompter: Option<Prompter<W>>,
) -> Result<bool, ControlError> {
    let text = confirmation_text(check);
    let Some(mut prompter) = prompter else {
        print!("{text}");
        println!("setup: --yes given; sending the Wi-Fi password");
        return Ok(true);
    };
    let prompt_failed = |e: std::io::Error| ControlError::Invalid {
        message: format!("setup: confirmation prompt: {e}"),
    };
    prompter.say(&text).map_err(prompt_failed)?;
    prompter.discard_typed_ahead();
    match check.info.uuid.as_deref().and_then(setup::mac_tail) {
        Some(tail) => {
            let answer = prompter
                .ask(&sticker_question(&tail))
                .await
                .map_err(prompt_failed)?;
            match sticker_answer(answer.as_deref()) {
                Some(true) => {}
                Some(false) => {
                    return Err(ControlError::Invalid {
                        message: STICKER_MISMATCH.to_owned(),
                    });
                }
                None => return Ok(false),
            }
        }
        None => prompter
            .say(
                "setup: note: this module's uuid doesn't end in a MAC address, so there is no \
                 sticker check\n",
            )
            .map_err(prompt_failed)?,
    }
    let answer = prompter.ask(&question()).await.map_err(prompt_failed)?;
    Ok(answer.as_deref().is_some_and(is_yes))
}

/// The sticker check question (B2); `tail` goes to the terminal only.
fn sticker_question(tail: &str) -> String {
    format!("Does the sticker on your AC's Wi-Fi module end in …{tail}? [y/n/Enter to skip] ")
}

/// The sticker answer: `Some(true)` continues (y, yes, Enter), `Some(false)`
/// is a mismatch (n, no), `None` (anything else, or EOF) declines.
fn sticker_answer(line: Option<&str>) -> Option<bool> {
    let answer = line?.trim();
    if answer.is_empty() || is_yes(answer) {
        Some(true)
    } else if answer.eq_ignore_ascii_case("n") || answer.eq_ignore_ascii_case("no") {
        Some(false)
    } else {
        None
    }
}

/// The yes/no question after [`confirmation_text`] and the sticker check.
fn question() -> String {
    format!(
        "Send the Wi-Fi password to this module? [y/N] ({} min) ",
        CONFIRM_TIMEOUT.as_secs() / 60
    )
}

fn is_yes(answer: &str) -> bool {
    let answer = answer.trim();
    answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes")
}

/// The warning shown before a setup key is trusted for the first time.
fn first_trust_warning(new_device: bool, cert_sha256: &str) -> String {
    let what = if new_device {
        "new device (--new-device)"
    } else {
        "first setup of this AC"
    };
    format!(
        "setup: {what}: its setup key isn't known yet (cert sha256 {}).\n  Continue only if you \
         are next to your AC and its \"LG…\" hotspot appeared\n  right after you put it in \
         setup mode. If you confirm, this key is remembered,\n  and later setups must show the \
         same key.\n\n",
        short_sha256(cert_sha256)
    )
}

/// What the user confirms: the first-trust warning if any, then model,
/// masked uuid and both statuses (never the SSID, the host or the MAC tail).
fn confirmation_text(check: &SetupCheck) -> String {
    let mut out = String::new();
    if let KeyStatus::FirstTrust { new_device } = check.key_status {
        out.push_str(&first_trust_warning(
            new_device,
            &check.setup_key.cert_sha256,
        ));
    }
    let uuid = check
        .info
        .uuid
        .as_deref()
        .map_or_else(|| "(missing)".to_owned(), setup::mask_uuid);
    let uuid_status = match check.uuid_status {
        UuidStatus::Matches => "matches the remembered AC",
        UuidStatus::FirstSetup => "first setup",
        UuidStatus::NewDevice => "new device",
        UuidStatus::Differs => "DIFFERS from the remembered AC",
        UuidStatus::Missing => "missing",
    };
    let key_status = match &check.key_status {
        KeyStatus::Listed { family } => format!("listed ({family}), not remembered yet"),
        KeyStatus::Remembered => "remembered for this AC".to_owned(),
        KeyStatus::FirstTrust { new_device: false } => "trusted now (first setup)".to_owned(),
        KeyStatus::FirstTrust { new_device: true } => "trusted now (new device)".to_owned(),
        KeyStatus::NotRemembered => "not remembered yet".to_owned(),
        KeyStatus::Changed => "CHANGED".to_owned(),
    };
    let _ = writeln!(out, "setup: module found");
    let _ = writeln!(out, "  model: {}", check.info.model_name);
    let _ = writeln!(out, "  uuid: {uuid} ({uuid_status})");
    let _ = writeln!(out, "  setup key: {key_status}");
    out
}

/// `--info-only`: how the module rates against the remembered AC.
fn render_checks(check: &SetupCheck) -> String {
    let hex = &check.setup_key.cert_sha256;
    let key = match &check.key_status {
        KeyStatus::Listed { family } => format!(
            "listed ({family}), not remembered yet; a full setup asks you to confirm it (cert \
             sha256 {})",
            short_sha256(hex)
        ),
        KeyStatus::Remembered => "remembered for this AC".to_owned(),
        KeyStatus::FirstTrust { .. } => "trusted now".to_owned(),
        KeyStatus::NotRemembered => format!(
            "not remembered yet; a full setup asks you to confirm it (cert sha256 {})",
            short_sha256(hex)
        ),
        KeyStatus::Changed => format!(
            "DIFFERS from the one remembered for this AC (cert sha256 {}); a full setup \
             refuses it without --new-device",
            short_sha256(hex)
        ),
    };
    let uuid = match check.uuid_status {
        UuidStatus::Matches => "matches the remembered AC",
        UuidStatus::FirstSetup => "first setup (no AC remembered)",
        UuidStatus::NewDevice => "new device",
        UuidStatus::Differs => {
            "DIFFERS from the remembered AC; a full setup refuses it without --new-device"
        }
        UuidStatus::Missing => "missing",
    };
    format!("setup key: {key}\nuuid check: {uuid}\n")
}

/// The after-setup warning when the AC did not connect within `limit`.
fn no_connect_warning(limit: Duration) -> String {
    format!(
        "setup: WARNING: the AC has not connected to this Mac within {} min. If it never \
         joined your Wi-Fi, the device that received the Wi-Fi password may not have been your \
         AC: change your Wi-Fi password. If the AC is on your network, check the router steps; \
         to pin it later run `controlz ac serve --pin`.",
        limit.as_secs() / 60
    )
}

/// Whether the AC connected within `limit`. The broker accepts only the
/// clientId saved at setup, so a connect is the AC that got the Wi-Fi
/// password.
///
/// Any milestone that needs an accepted MQTT session counts (`MqttConnected`
/// and what follows it). `is_connected` reads the controller's snapshot:
/// once before waiting (a connect before `milestones` was subscribed) and
/// after the receiver lagged (the connect may be among the lost events).
async fn connected_within<F, Fut>(
    mut milestones: broadcast::Receiver<Milestone>,
    is_connected: F,
    limit: Duration,
) -> bool
where
    F: Fn() -> Fut,
    Fut: Future<Output = bool>,
{
    let connected = async {
        if is_connected().await {
            return true;
        }
        loop {
            match milestones.recv().await {
                Ok(
                    Milestone::MqttConnected
                    | Milestone::Provisioned(_)
                    | Milestone::State(_)
                    | Milestone::MqttDisconnected,
                )
                // Closed: the serve loop reports the stop; no warning on top.
                | Err(RecvError::Closed) => return true,
                Err(RecvError::Lagged(_)) => {
                    if is_connected().await {
                        return true;
                    }
                }
                Ok(_) => {}
            }
        }
    };
    tokio::time::timeout(limit, connected)
        .await
        .unwrap_or(false)
}

fn configured_bind(cfg: &Config) -> Result<IpAddr, Error> {
    let bind = cfg.get("ac.bind")?.ok_or(
        "ac.bind is not set; on the home Wi-Fi run: \
         controlz config set ac.bind \"$(ipconfig getifaddr en0)\"",
    )?;
    Ok(bind.parse()?)
}

/// The host the module is told to use, from `--hostname`.
fn advertised_host(hostname: &str, bind: IpAddr) -> Result<String, Error> {
    match hostname {
        "ip" => Ok(bind.to_string()),
        "sslip" => match bind {
            IpAddr::V4(v4) => Ok(format!("{}.sslip.io", v4.to_string().replace('.', "-"))),
            IpAddr::V6(_) => Err("--hostname sslip needs an IPv4 ac.bind".into()),
        },
        name if is_fqdn(name) => Ok(name.to_ascii_lowercase()),
        name => Err(format!(
            "--hostname {name:?} is not ip, sslip or a fully qualified DNS name \
             (like ac.example.org)"
        )
        .into()),
    }
}

/// A DNS name with at least two labels of letters, digits and inner
/// hyphens, whose last label has a letter. Catches typos like `sslio`
/// before they are written into the module.
fn is_fqdn(name: &str) -> bool {
    let labels: Vec<&str> = name.split('.').collect();
    let label_ok = |l: &&str| {
        (1..=63).contains(&l.len())
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    name.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(label_ok)
        && labels
            .last()
            .is_some_and(|l| l.bytes().any(|b| b.is_ascii_alphabetic()))
}

/// Reads the Wi-Fi password from piped stdin; refuses a terminal (it would
/// echo into scrollback).
fn read_password_from_stdin() -> Result<Secret, Error> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        return Err(
            "refusing to read the Wi-Fi password from the terminal (it would echo); \
             pipe it in: read -rs PW; printf '%s\\n' \"$PW\" | controlz ac setup ..."
                .into(),
        );
    }
    let mut line = String::new();
    stdin.lock().read_line(&mut line)?;
    let value = line.trim_end_matches(['\n', '\r']);
    if value.is_empty() {
        return Err("no Wi-Fi password on stdin".into());
    }
    Ok(Secret::new(value))
}

/// Waits until `ip` is assigned to one of this Mac's interfaces (binding
/// it succeeds only then).
async fn wait_for_address(ip: IpAddr, limit: Duration) -> Result<(), Error> {
    let start = Instant::now();
    loop {
        if std::net::TcpListener::bind((ip, 0)).is_ok() {
            return Ok(());
        }
        if start.elapsed() >= limit {
            return Err(format!(
                "this Mac did not get ac.bind back within {} s; \
                 rejoin the home Wi-Fi, then run `controlz ac serve`",
                limit.as_secs()
            )
            .into());
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

fn run_serve(args: &ServeArgs) -> Result<(), Error> {
    let cfg = Config::load_from(&Config::default_path()?)?;
    let missing = "not set; run `controlz ac setup` first";
    let uuid = cfg
        .get("ac.uuid")?
        .ok_or_else(|| format!("ac.uuid {missing}"))?;
    let host = cfg
        .get("ac.host")?
        .ok_or_else(|| format!("ac.host {missing}"))?;
    let bind = configured_bind(&cfg)?;
    let dns_config = dns_config(&args.dns, bind, &host)?;
    let pki_dir = Pki::default_dir()?;
    let mut pki = Pki::load_or_create(&pki_dir, &host)?;
    if let Some(test_cert) = args.insecure_test_server_cert {
        pki = pki.with_test_server_cert(test_cert.kind(), &host)?;
        println!("{}", test_cert.banner());
    }
    let runtime = runtime()?;
    let listener = runtime.block_on(ac_ipc::bind(&ac_ipc::default_socket_path()?))?;
    let _dns = start_dns(&runtime, dns_config.as_ref(), RouterSteps::Serve)?;
    let window = pin_window(args);
    let config = serve_config(bind, host, &pki_dir, window);
    runtime.block_on(serve(config, pki, uuid, listener, None))
}

/// How long `serve` may pin a module certificate we did not issue (D21):
/// [`PIN_WINDOW`] with `--pin`, or with `--dns` (a provisioning session).
fn pin_window(args: &ServeArgs) -> Option<Duration> {
    (args.pin || args.dns.dns).then_some(PIN_WINDOW)
}

/// The production serve config with module pins in `pki_dir` (D21).
fn serve_config(
    bind: IpAddr,
    host: String,
    pki_dir: &Path,
    window: Option<Duration>,
) -> ServeConfig {
    if let Some(window) = window {
        println!(
            "serve: pinning window open for {} min: an AC with its own (LG) client certificate \
             gets its key pinned on its first connect; the window closes after that pin",
            window.as_secs() / 60
        );
    }
    let mut config = ServeConfig::new(bind, host);
    config.pinning = Some(Pinning {
        pins: ModulePins::new(pki_dir),
        window,
    });
    config
}

/// The resolver config for `--dns`: the default names, the advertised host
/// when it is a DNS name, every `--dns-name`, and the `--dns-refuse` rules;
/// `None` without `--dns`.
fn dns_config(args: &DnsArgs, bind: IpAddr, host: &str) -> Result<Option<DnsConfig>, Error> {
    if !args.dns {
        return Ok(None);
    }
    let mut config = DnsConfig::new(bind, args.dns_upstream);
    if host.parse::<IpAddr>().is_err() {
        config.overrides.push(NameRule::parse(host)?);
    }
    for name in &args.dns_names {
        config.overrides.push(NameRule::parse(name)?);
    }
    for rule in &args.dns_refuse {
        config.refuse.push(NameRule::parse(rule)?);
    }
    let mut seen = std::collections::HashSet::new();
    config.overrides.retain(|rule| seen.insert(rule.clone()));
    let mut seen = std::collections::HashSet::new();
    config.refuse.retain(|rule| seen.insert(rule.clone()));
    config.validate()?;
    Ok(Some(config))
}

/// The `dns: refusing …` line, when `--dns-refuse` was given.
fn refuse_line(config: &DnsConfig) -> Option<String> {
    if config.refuse.is_empty() {
        return None;
    }
    let rules: Vec<String> = config.refuse.iter().map(ToString::to_string).collect();
    Some(format!("dns: refusing {} (NODATA)", rules.join(", ")))
}

/// Which command prints the router steps (the order differs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RouterSteps {
    Setup,
    Serve,
}

/// Starts the resolver for `--dns` and prints what the user must do on the
/// router.
fn start_dns(
    runtime: &tokio::runtime::Runtime,
    config: Option<&DnsConfig>,
    steps: RouterSteps,
) -> Result<Option<DnsServer>, Error> {
    let Some(config) = config else {
        return Ok(None);
    };
    let server = runtime.block_on(DnsServer::start(config))?;
    let names: Vec<String> = config.overrides.iter().map(ToString::to_string).collect();
    // ac.bind is this Mac's IP: keep it off the screen (it ends up in issues).
    println!(
        "dns: answering {} with ac.bind on UDP/TCP :{}; forwarding the rest to {}",
        names.join(", "),
        server.listen_addr().port(),
        config.upstream
    );
    if let Some(line) = refuse_line(config) {
        println!("{line}");
    }
    print!("{}", router_steps(steps));
    Ok(Some(server))
}

/// The router procedure (KB: Home network, provisioning DNS).
fn router_steps(steps: RouterSteps) -> String {
    let point = "set the router's DHCP \"specific DNS server\" (Servidor DNS Específico) \
                 to ac.bind (this Mac's address) and save";
    let revert = "once the AC fetched /route and its certificate (the route: and cert: \
                  lines below), set the router's DNS back to automatic and save";
    let lease = "devices that renewed their DHCP lease meanwhile keep this Mac as DNS \
                 until the router's lease time runs out: keep this command running that \
                 long, or reconnect them (Wi-Fi off/on)";
    let watch = "run with -v to see the dns: query lines";
    match steps {
        RouterSteps::Setup => format!(
            "dns: router steps (yours; {watch}):\n\
             \x20 1. before this setup: {point}\n\
             \x20 2. when this Mac is back on the home Wi-Fi and no lgthinq.com query \
             shows up within a minute, power-cycle the AC (plug or breaker)\n\
             \x20 3. {revert}\n\
             \x20 4. {lease}\n"
        ),
        RouterSteps::Serve => format!(
            "dns: router steps (yours; {watch}):\n\
             \x20 1. now: {point}\n\
             \x20 2. power-cycle the AC (plug or breaker) so it renews its lease; if no \
             lgthinq.com query shows up within a minute, power-cycle it again\n\
             \x20 3. {revert}\n\
             \x20 4. {lease}\n"
        ),
    }
}

/// Runs the controller and serves IPC on `listener` until the process is
/// stopped. With `expect_connect`, warns once if the AC has not connected
/// within that time (after setup, B2); serving continues either way.
async fn serve(
    config: ServeConfig,
    pki: Pki,
    uuid: String,
    listener: UnixListener,
    expect_connect: Option<Duration>,
) -> Result<(), Error> {
    let controller = Arc::new(AcController::start(&config, &pki, &uuid).await?);
    let mut milestones = controller.milestones();
    if let Some(limit) = expect_connect {
        let watch = controller.milestones();
        let snapshot = Arc::clone(&controller);
        let is_connected = move || {
            let controller = Arc::clone(&snapshot);
            async move { controller.status().await.is_ok_and(|s| s.connected) }
        };
        tokio::spawn(async move {
            if !connected_within(watch, is_connected, limit).await {
                println!("{}", no_connect_warning(limit));
            }
        });
    }
    let start = Instant::now();
    println!(
        "serve: HTTPS :{API_PORT}, MQTT :{MQTT_PORT} on ac.bind, advertising ac.host; \
         waiting for the AC (Ctrl-C stops)"
    );
    loop {
        tokio::select! {
            milestone = milestones.recv() => match milestone {
                Ok(m) => println!("[+{}s] {}", start.elapsed().as_secs(), render_milestone(&m)),
                Err(RecvError::Lagged(n)) => println!("({n} progress lines skipped)"),
                Err(RecvError::Closed) => return Err("the controller stopped".into()),
            },
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    let controller = Arc::clone(&controller);
                    tokio::spawn(ac_ipc::serve_one(stream, move |args| handle(controller, args)));
                }
                Err(e) => tracing::warn!(error = %e, "ipc: accept failed"),
            },
        }
    }
}

/// Runs one IPC request against the controller.
async fn handle(controller: Arc<AcController>, args: Vec<String>) -> Result<String, String> {
    let request = IpcRequest::try_parse_from(std::iter::once("ac".to_owned()).chain(args))
        .map_err(|e| e.to_string())?;
    let status = match request.cmd {
        IpcCmd::Status => controller.status().await,
        IpcCmd::Set(args) => {
            let change = args.to_change().map_err(|e| e.to_string())?;
            controller.apply(change).await
        }
    };
    status.map(|s| render_status(&s)).map_err(|e| e.to_string())
}

fn run_client(args: &[String]) -> Result<(), Error> {
    let socket = ac_ipc::default_socket_path()?;
    let reply = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(ac_ipc::request(&socket, args))?;
    print!("{reply}");
    Ok(())
}

fn render_milestone(m: &Milestone) -> String {
    match m {
        Milestone::RouteServed => "route: the AC fetched /route".to_owned(),
        Milestone::CaServed => "route: the AC fetched our CA".to_owned(),
        Milestone::ClientCertIssued => "cert: client certificate issued".to_owned(),
        Milestone::MqttConnected => "mqtt: the AC connected".to_owned(),
        Milestone::Provisioned(kind) => format!("mqtt: provisioned ({kind:?})"),
        Milestone::MqttDisconnected => "mqtt: the AC disconnected".to_owned(),
        Milestone::State(state) => format!("state: {}", summary(state)),
        other => format!("{other:?}"),
    }
}

fn on_off(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "on",
        Some(false) => "off",
        None => "?",
    }
}

/// One line: power, mode, setpoint, fan, room temperature.
fn summary(s: &AcState) -> String {
    let show = |v: Option<String>| v.unwrap_or_else(|| "?".to_owned());
    format!(
        "power {}, mode {}, {}, fan {}, room {}",
        on_off(s.power),
        show(s.mode.map(|m| m.to_string())),
        setpoint(s),
        show(s.fan.map(|f| f.to_string())),
        show(s.room_temp.map(|t| format!("{:.1} °C", t.celsius()))),
    )
}

fn setpoint(s: &AcState) -> String {
    if let Some(t) = s.target_temp() {
        format!("target {:.1} °C", t.celsius())
    } else if let Some(o) = s.comfort_offset() {
        format!("offset {:+}", o.get())
    } else {
        "target ?".to_owned()
    }
}

fn render_status(s: &AcStatus) -> String {
    let mut out = String::new();
    let link = match (s.connected, s.provisioned) {
        (true, true) => "connected",
        (true, false) => "connected (not provisioned in this session yet)",
        (false, _) => "not connected to this Mac",
    };
    let _ = writeln!(out, "AC: {link}");
    match s.last_report_age {
        None => {
            let _ = writeln!(out, "no state report yet");
        }
        Some(age) => {
            let st = &s.state;
            let _ = writeln!(out, "power: {}", on_off(st.power));
            let mode = st.mode.map_or_else(|| "?".to_owned(), |m| m.to_string());
            let _ = writeln!(out, "mode: {mode}");
            let _ = writeln!(out, "{}", setpoint(st).replacen(' ', ": ", 1));
            let fan = st.fan.map_or_else(|| "?".to_owned(), |f| f.to_string());
            let _ = writeln!(out, "fan: {fan}");
            let room = st
                .room_temp
                .map_or_else(|| "?".to_owned(), |t| format!("{:.1} °C", t.celsius()));
            let _ = writeln!(out, "room: {room}");
            let _ = writeln!(out, "light: {}", on_off(st.light));
            let _ = writeln!(out, "last report: {} s ago", age.as_secs());
        }
    }
    out
}

fn render(info: &DeviceInfo, show_ids: bool) -> String {
    let mut out = String::new();
    let none = "(missing)";
    let _ = writeln!(out, "modelName: {}", info.model_name);
    let _ = writeln!(
        out,
        "softwareVer: {}",
        info.software_ver.as_deref().unwrap_or(none)
    );
    let _ = match &info.encrypt_val {
        Some(v) => writeln!(out, "encrypt_val: present ({} chars)", v.len()),
        None => writeln!(out, "encrypt_val: {none}"),
    };
    let _ = writeln!(out, "extra: {}", info.extra.as_deref().unwrap_or(none));
    let mut hidden = Vec::new();
    for (key, value) in &info.other {
        if show_ids || PLAIN_FIELDS.contains(&key.as_str()) {
            let _ = writeln!(out, "{key}: {value}");
        } else {
            hidden.push(key.as_str());
        }
    }
    if show_ids {
        let _ = writeln!(out, "uuid: {}", info.uuid.as_deref().unwrap_or(none));
    } else {
        if info.uuid.is_some() {
            hidden.insert(0, "uuid");
        }
        if !hidden.is_empty() {
            let _ = writeln!(out, "hidden (use --show-ids): {}", hidden.join(", "));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const FAKE_UUID: &str = "00000000-0000-0000-0000-000000000000";

    fn info() -> DeviceInfo {
        DeviceInfo {
            model_name: "RAC_000000_WW".to_owned(),
            uuid: Some(FAKE_UUID.to_owned()),
            software_ver: Some("000000".to_owned()),
            encrypt_val: Some("ZmFrZQ==".to_owned()),
            extra: Some("FAKE|encryptRes:0".to_owned()),
            other: BTreeMap::from([
                ("protocolVer".to_owned(), "4.5".to_owned()),
                ("mac".to_owned(), "xx:xx:xx:xx:xx:xx".to_owned()),
            ]),
        }
    }

    #[test]
    fn render_hides_ids_by_default() {
        let out = render(&info(), false);
        assert!(out.contains("modelName: RAC_000000_WW"), "{out}");
        assert!(out.contains("protocolVer: 4.5"), "{out}");
        assert!(out.contains("encrypt_val: present (8 chars)"), "{out}");
        assert!(out.contains("hidden (use --show-ids): uuid, mac"), "{out}");
        for secret in [FAKE_UUID, "xx:xx", "ZmFrZQ=="] {
            assert!(!out.contains(secret), "leaked {secret}: {out}");
        }
    }

    #[test]
    fn render_shows_ids_on_request() {
        let out = render(&info(), true);
        assert!(out.contains(FAKE_UUID), "{out}");
        assert!(out.contains("mac: xx:xx:xx:xx:xx:xx"), "{out}");
        assert!(
            !out.contains("ZmFrZQ=="),
            "encrypt_val value printed: {out}"
        );
        assert!(!out.contains("hidden"), "{out}");
    }

    #[test]
    fn full_setup_needs_an_ssid_before_reading_anything() {
        let args = SetupArgs {
            info_only: false,
            host: "controlz.test".to_owned(),
            port: setup::SETUP_PORT,
            show_ids: false,
            init: false,
            ssid: None,
            hostname: "ip".to_owned(),
            dns: DnsArgs::default(),
            new_device: false,
            yes: false,
        };
        let err = run_setup(&args).unwrap_err();
        assert!(err.to_string().contains("--ssid"), "{err}");
    }

    fn check(key_status: KeyStatus, uuid_status: UuidStatus) -> SetupCheck {
        SetupCheck {
            info: info(),
            setup_key: controlz_core::ac::tls::CertFingerprints {
                cert_sha256: "ab".repeat(32),
                spki_sha256: "cd".repeat(32),
            },
            key_status,
            uuid_status,
        }
    }

    const FIRST: KeyStatus = KeyStatus::FirstTrust { new_device: false };

    /// A fake uuid whose last 12 characters look like a MAC (tail `7F3A`).
    const STICKER_UUID: &str = "00000000-0000-0000-0000-0000feed7f3a";

    /// A first-setup check of a module whose uuid has a MAC tail.
    fn sticker_check() -> SetupCheck {
        let mut check = check(FIRST, UuidStatus::FirstSetup);
        check.info.uuid = Some(STICKER_UUID.to_owned());
        check
    }

    fn setup_args(args: &[&str]) -> Result<SetupArgs, clap::Error> {
        let mut all = vec!["setup", "--host", "h.test", "--ssid", "s"];
        all.extend_from_slice(args);
        match parse_ac(&all)? {
            AcCmd::Setup(setup) => Ok(setup),
            other => panic!("not setup: {other:?}"),
        }
    }

    #[test]
    fn setup_trust_flags_parse() {
        let plain = setup_args(&[]).unwrap();
        assert!(!plain.new_device && !plain.yes);
        assert!(setup_args(&["--new-device"]).unwrap().new_device);
        assert!(setup_args(&["--yes"]).unwrap().yes);
        // --yes can't confirm a new device.
        let err = setup_args(&["--yes", "--new-device"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
        // The explicit trust flag is gone: the terminal "y" is the trust.
        let err = setup_args(&["--trust-new-module-key"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::UnknownArgument);
    }

    #[test]
    fn confirmation_text_first_setup() {
        assert_eq!(
            confirmation_text(&check(FIRST, UuidStatus::FirstSetup)),
            "setup: first setup of this AC: its setup key isn't known yet (cert sha256 \
             abababababababab…).\n  Continue only if you are next to your AC and its \"LG…\" \
             hotspot appeared\n  right after you put it in setup mode. If you confirm, this key \
             is remembered,\n  and later setups must show the same key.\n\nsetup: module \
             found\n  model: RAC_000000_WW\n  uuid: 0000… (first setup)\n  setup key: trusted \
             now (first setup)\n"
        );
    }

    #[test]
    fn confirmation_text_new_device() {
        assert_eq!(
            confirmation_text(&check(
                KeyStatus::FirstTrust { new_device: true },
                UuidStatus::NewDevice
            )),
            "setup: new device (--new-device): its setup key isn't known yet (cert sha256 \
             abababababababab…).\n  Continue only if you are next to your AC and its \"LG…\" \
             hotspot appeared\n  right after you put it in setup mode. If you confirm, this key \
             is remembered,\n  and later setups must show the same key.\n\nsetup: module \
             found\n  model: RAC_000000_WW\n  uuid: 0000… (new device)\n  setup key: trusted \
             now (new device)\n"
        );
    }

    #[test]
    fn confirmation_text_remembered() {
        let text = confirmation_text(&check(KeyStatus::Remembered, UuidStatus::Matches));
        assert_eq!(
            text,
            "setup: module found\n  model: RAC_000000_WW\n  uuid: 0000… (matches the remembered \
             AC)\n  setup key: remembered for this AC\n"
        );
        assert_eq!(
            question(),
            "Send the Wi-Fi password to this module? [y/N] (2 min) "
        );
        // Never the full uuid, the MAC tail or wording about "known" LG keys.
        for check in [
            check(KeyStatus::Remembered, UuidStatus::Matches),
            check(FIRST, UuidStatus::FirstSetup),
            sticker_check(),
        ] {
            let text = confirmation_text(&check);
            assert!(!text.contains(FAKE_UUID) && !text.contains(STICKER_UUID));
            assert!(!text.contains("7F3A") && !text.contains("7f3a"), "{text}");
            assert!(!text.contains("known LG"), "{text}");
        }
    }

    #[test]
    fn info_only_reports_key_and_uuid_checks() {
        let text = render_checks(&check(KeyStatus::NotRemembered, UuidStatus::FirstSetup));
        assert_eq!(
            text,
            "setup key: not remembered yet; a full setup asks you to confirm it (cert sha256 \
             abababababababab…)\nuuid check: first setup (no AC remembered)\n"
        );
        let text = render_checks(&check(KeyStatus::Changed, UuidStatus::Differs));
        assert!(text.contains("DIFFERS from the one remembered"), "{text}");
        assert!(text.contains("uuid check: DIFFERS"), "{text}");
        assert!(!text.contains(FAKE_UUID), "{text}");
        let text = render_checks(&check(
            KeyStatus::Listed {
                family: "Fake family".to_owned(),
            },
            UuidStatus::FirstSetup,
        ));
        assert!(
            text.starts_with(
                "setup key: listed (Fake family), not remembered yet; a full setup asks you to \
                 confirm it"
            ),
            "{text}"
        );
    }

    #[test]
    fn only_y_or_yes_confirms() {
        for yes in ["y", "Y", "yes", "YES", " yes \n", "y\r\n"] {
            assert!(is_yes(yes), "{yes:?}");
        }
        for no in ["", "n", "no", "yess", "ye", "y y", "ok"] {
            assert!(!is_yes(no), "{no:?}");
        }
    }

    #[test]
    fn setup_failure_hint_depends_on_whether_the_password_went_out() {
        let failure = |message: &str, wifi_sent| ProvisionError {
            error: ControlError::Device {
                message: message.to_owned(),
            },
            wifi_sent,
        };
        // Refused or unreachable on the second connection: not sent.
        let refused = failure("setup: refused: the module changed", false);
        let text = setup_failure(&refused, true);
        assert!(
            text.starts_with("Device returned an error: setup: refused: the module changed\n"),
            "{text}"
        );
        assert!(text.contains("the Wi-Fi password was not sent"), "{text}");
        assert!(text.contains("put the AC back in setup mode"), "{text}");
        assert!(text.contains("--yes works now"), "{text}");
        assert!(!text.contains("serve --pin"), "{text}");
        // Sent, then refused: the AC may have left its hotspot.
        let sent = failure("setup: the module refused setApInfo", true);
        let text = setup_failure(&sent, true);
        assert!(text.contains("the Wi-Fi settings were sent"), "{text}");
        assert!(
            text.contains("rejoin the home Wi-Fi and run `controlz ac serve --pin`"),
            "{text}"
        );
        assert!(!text.contains("setup mode"), "{text}");
        // Not confirmed: nothing saved, nothing to add.
        let declined = failure("setup: not confirmed", false);
        assert_eq!(
            setup_failure(&declined, false),
            "Device returned an error: setup: not confirmed"
        );
    }

    #[test]
    fn sticker_answers() {
        for go_on in ["y\n", "Yes\n", "\n", "  \r\n"] {
            assert_eq!(sticker_answer(Some(go_on)), Some(true), "{go_on:?}");
        }
        for mismatch in ["n\n", "NO\n", " no \n"] {
            assert_eq!(sticker_answer(Some(mismatch)), Some(false), "{mismatch:?}");
        }
        for other in ["maybe\n", "7f3a\n", "nope\n"] {
            assert_eq!(sticker_answer(Some(other)), None, "{other:?}");
        }
        assert_eq!(sticker_answer(None), None, "EOF");
    }

    /// A scripted terminal: what is written to it is recorded, and each
    /// prompt (output not ending in a newline) makes the user type the next
    /// answer. Once the answers run out the user's side closes (EOF).
    struct ScriptedTty {
        shown: Vec<u8>,
        user: Option<std::os::unix::net::UnixStream>,
        answers: std::collections::VecDeque<String>,
    }

    impl std::io::Write for ScriptedTty {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.shown.extend_from_slice(buf);
            if buf.last().is_some_and(|b| *b != b'\n')
                && let Some(user) = &mut self.user
            {
                if let Some(answer) = self.answers.pop_front() {
                    user.write_all(answer.as_bytes())?;
                }
                if self.answers.is_empty() {
                    self.user = None;
                }
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Runs the interactive confirmation of `check` on a terminal where
    /// `ahead` was typed before anything was shown and each line of
    /// `answers` is typed after the next prompt; returns the answer and what
    /// the terminal showed. Goes through the real reader thread.
    async fn typed_after(
        check: &SetupCheck,
        ahead: &str,
        answers: &str,
    ) -> (Result<bool, ControlError>, String) {
        use std::io::Write as _;
        let (term, mut user) = std::os::unix::net::UnixStream::pair().unwrap();
        user.write_all(ahead.as_bytes()).unwrap();
        let answers: std::collections::VecDeque<String> =
            answers.split_inclusive('\n').map(str::to_owned).collect();
        let mut tty = ScriptedTty {
            shown: Vec::new(),
            user: (!answers.is_empty()).then_some(user),
            answers,
        };
        let prompter = Prompter::new(term, &mut tty);
        // As in `run_setup`, the reader is running (and has read the typed-
        // ahead lines) before the module is shown.
        let deadline = Instant::now() + Duration::from_secs(5);
        let ahead_lines = ahead.split_inclusive('\n').count();
        while prompter.lines.len() < ahead_lines {
            assert!(Instant::now() < deadline, "typed-ahead lines not read");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let answer = confirm_setup(check, Some(prompter)).await;
        (answer, String::from_utf8(tty.shown).unwrap())
    }

    /// [`typed_after`] with nothing typed ahead.
    async fn typed(check: &SetupCheck, input: &str) -> (Result<bool, ControlError>, String) {
        typed_after(check, "", input).await
    }

    #[tokio::test]
    async fn typed_ahead_lines_are_ignored() {
        let check = sticker_check();
        // "y" twice before the warning was shown confirms nothing: the
        // questions then get EOF and decline.
        for ahead in ["y\ny\n", "\ny\n", "yes\nyes\nyes\n"] {
            let (answer, shown) = typed_after(&check, ahead, "").await;
            assert!(!answer.unwrap(), "{ahead:?}");
            assert!(shown.starts_with(&confirmation_text(&check)), "{shown}");
        }
        // A typed-ahead "n" neither stops the setup nor answers a question;
        // only the answers typed after each prompt count.
        let (answer, shown) = typed_after(&check, "n\nn\n", "\ny\n").await;
        assert!(answer.unwrap());
        assert!(shown.ends_with(&question()), "{shown}");
        let (answer, _) = typed_after(&check, "y\ny\n", "\nn\n").await;
        assert!(!answer.unwrap());
        // Same without the sticker check.
        let mut no_tail = check.clone();
        no_tail.info.uuid = Some("not-a-mac-uuid".to_owned());
        let (answer, _) = typed_after(&no_tail, "y\n", "").await;
        assert!(!answer.unwrap());
    }

    const STICKER_QUESTION: &str =
        "Does the sticker on your AC's Wi-Fi module end in …7F3A? [y/n/Enter to skip] ";

    #[tokio::test]
    async fn sticker_y_continues() {
        let check = sticker_check();
        let (answer, shown) = typed(&check, "y\ny\n").await;
        assert!(answer.unwrap());
        assert_eq!(
            shown,
            format!(
                "{}{STICKER_QUESTION}{}",
                confirmation_text(&check),
                question()
            )
        );
        // The sticker "y" alone does not send the password.
        let (answer, shown) = typed(&check, "y\nn\n").await;
        assert!(!answer.unwrap());
        assert!(shown.ends_with(&question()), "{shown}");
    }

    #[tokio::test]
    async fn sticker_enter_skips() {
        let (answer, shown) = typed(&sticker_check(), "\nyes\n").await;
        assert!(answer.unwrap());
        assert!(shown.contains(STICKER_QUESTION), "{shown}");
        assert!(shown.ends_with(&question()), "{shown}");
    }

    #[tokio::test]
    async fn sticker_no_aborts_before_ap_info() {
        // The hook fails, so the core sends nothing more (core test
        // `failing_callback_stops_before_set_cert_info`): no setCertInfo, no
        // setApInfo. The password question is never asked.
        for no in ["n\n", "No\n"] {
            let (answer, shown) = typed(&sticker_check(), no).await;
            let err = answer.unwrap_err();
            assert!(matches!(err, ControlError::Invalid { .. }), "{err:?}");
            assert_eq!(
                err.to_string(),
                format!("Invalid input: {STICKER_MISMATCH}")
            );
            assert!(shown.ends_with(STICKER_QUESTION), "{shown}");
            assert!(!shown.contains("Send the Wi-Fi password"), "{shown}");
        }
        assert_eq!(
            STICKER_MISMATCH,
            "setup: stopped: the module doesn't match your AC's sticker, so this may not be \
             your AC. The Wi-Fi password was not sent."
        );
        // Anything else, or EOF, declines without the password question.
        for other in ["maybe\n", ""] {
            let (answer, shown) = typed(&sticker_check(), other).await;
            assert!(!answer.unwrap(), "{other:?}");
            assert!(!shown.contains("Send the Wi-Fi password"), "{shown}");
        }
    }

    #[tokio::test]
    async fn no_mac_tail_skips_the_sticker_check_with_a_note() {
        let mut check = check(FIRST, UuidStatus::FirstSetup);
        check.info.uuid = Some("not-a-mac-uuid".to_owned());
        let (answer, shown) = typed(&check, "y\n").await;
        assert!(answer.unwrap());
        assert!(!shown.contains("sticker on your AC"), "{shown}");
        assert!(
            shown.contains("doesn't end in a MAC address, so there is no sticker check\n"),
            "{shown}"
        );
        assert!(shown.ends_with(&question()), "{shown}");
    }

    #[tokio::test]
    async fn the_password_waits_for_a_yes() {
        let check = sticker_check();
        assert!(typed(&check, "\ny\n").await.0.unwrap());
        assert!(typed(&check, "\nYes\n").await.0.unwrap());
        for no in ["\nn\n", "\n\n", "\n", ""] {
            assert!(!typed(&check, no).await.0.unwrap(), "{no:?}: EOF declines");
        }
    }

    #[tokio::test]
    async fn yes_does_not_ask_the_sticker() {
        // --yes: no prompter, so nothing is asked and the tail is not shown
        // (the core accepts --yes only for the remembered AC).
        let mut check = check(KeyStatus::Remembered, UuidStatus::Matches);
        check.info.uuid = Some(STICKER_UUID.to_owned());
        assert!(
            confirm_setup::<Vec<u8>>(&check, None).await.unwrap(),
            "confirmed without a prompt"
        );
        let printed = confirmation_text(&check);
        assert!(!printed.contains("7F3A") && !printed.contains("sticker"));
    }

    #[derive(Clone, Default)]
    struct LogBuffer(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for LogBuffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn setup_key_is_shown_only_as_a_prefix() {
        let statuses = [
            KeyStatus::Listed {
                family: "Fake family".to_owned(),
            },
            KeyStatus::Remembered,
            FIRST,
            KeyStatus::FirstTrust { new_device: true },
            KeyStatus::NotRemembered,
            KeyStatus::Changed,
        ];
        let mut texts = Vec::new();
        for status in statuses {
            let check = check(status, UuidStatus::FirstSetup);
            texts.push(confirmation_text(&check));
            texts.push(render_checks(&check));
            texts.push(format!("{check:?}"));
        }
        let check = check(FIRST, UuidStatus::FirstSetup);
        let mut cfg = Config::default();
        cfg.remember_module(&check.to_remember().unwrap()).unwrap();
        texts.push(format!("{cfg:?}"));
        texts.push(format!("{:?}", check.to_remember()));
        for text in &texts {
            for full in ["ab".repeat(32), "cd".repeat(32)] {
                assert!(!text.contains(&full), "full key in {text}");
            }
        }
        let prefix = "abababababababab…";
        assert!(confirmation_text(&check).contains(prefix));
        assert!(
            render_checks(&self::check(KeyStatus::Changed, UuidStatus::Differs)).contains(
                &format!("DIFFERS from the one remembered for this AC (cert sha256 {prefix})")
            )
        );
    }

    #[tokio::test]
    async fn sticker_tail_not_in_errors_or_logs() {
        let logs = LogBuffer::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let check = sticker_check();
        let (_, shown) = typed(&check, "n\n").await;
        assert!(shown.contains("…7F3A?"), "shown on the terminal: {shown}");
        let path = std::env::temp_dir().join(format!(
            "controlz-test-never-written-{}.toml",
            std::process::id()
        ));
        let mut cfg = Config::default();
        let answer = async { typed(&check, "n\n").await.0 };
        let err = confirm_and_remember(&check, answer, &mut cfg, &path, "controlz.test")
            .await
            .unwrap_err();
        assert_eq!(cfg, Config::default(), "nothing remembered");
        assert!(!path.exists());
        let logged = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        for text in [
            err.to_string(),
            format!("{err:?}"),
            format!("{check:?}"),
            format!("{:?}", check.to_remember()),
            logged,
            render_checks(&check),
            cfg.to_toml().unwrap(),
        ] {
            for tail in ["7F3A", "7f3a"] {
                assert!(!text.contains(tail), "{tail} in {text}");
            }
        }
    }

    #[tokio::test]
    async fn first_setup_remembers_only_after_confirmation() {
        let dir = std::env::temp_dir().join(format!(
            "controlz-test-setup-hook-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.join("config.toml");
        let host = "controlz.test";
        let check = sticker_check();
        // Nothing remembered yet: a first setup.
        let mut cfg = Config::default();
        assert_eq!(cfg.remembered_module(), None);

        // Declined, a sticker "no", or EOF: nothing written.
        for no in ["\nn\n", "\n\n", "n\n", ""] {
            let answer = async { typed(&check, no).await.0 };
            let confirmed = confirm_and_remember(&check, answer, &mut cfg, &path, host).await;
            assert!(!confirmed.unwrap_or(false), "{no:?}");
            assert!(!path.exists(), "{no:?}");
            assert_eq!(cfg, Config::default(), "{no:?}");
        }

        let answer = async { typed(&check, "\ny\n").await.0 };
        let confirmed = confirm_and_remember(&check, answer, &mut cfg, &path, host)
            .await
            .unwrap();
        assert!(confirmed);
        let saved = Config::load_from(&path).unwrap();
        assert_eq!(saved.remembered_module(), check.to_remember());
        assert_eq!(
            saved.remembered_module().unwrap().setup_key,
            Some("ab".repeat(32))
        );
        assert_eq!(saved.get("ac.uuid").unwrap().as_deref(), Some(STICKER_UUID));
        assert_eq!(saved.get("ac.host").unwrap().as_deref(), Some(host));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("trusted"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A snapshot reader that always answers `connected` and counts its calls.
    fn snapshot(
        connected: bool,
        calls: &Arc<std::sync::atomic::AtomicUsize>,
    ) -> impl Fn() -> std::future::Ready<bool> {
        let calls = Arc::clone(calls);
        move || {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::future::ready(connected)
        }
    }

    #[tokio::test]
    async fn warns_when_the_ac_does_not_connect_after_setup() {
        let limit = Duration::from_millis(50);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = || calls.load(std::sync::atomic::Ordering::SeqCst);
        let (tx, rx) = broadcast::channel(8);
        assert!(
            !connected_within(rx, snapshot(false, &calls), limit).await,
            "nothing happened"
        );
        assert_eq!(count(), 1, "checked once before waiting");

        let rx = tx.subscribe();
        tx.send(Milestone::RouteServed).unwrap();
        tx.send(Milestone::ClientCertIssued).unwrap();
        assert!(
            !connected_within(rx, snapshot(false, &calls), limit).await,
            "a /route fetch or a certificate is not a connect"
        );

        for after_connect in [
            Milestone::MqttConnected,
            Milestone::MqttDisconnected,
            Milestone::State(AcState::default()),
        ] {
            let rx = tx.subscribe();
            tx.send(after_connect.clone()).unwrap();
            assert!(
                connected_within(rx, snapshot(false, &calls), limit).await,
                "{after_connect:?}"
            );
        }

        // Connected before the receiver was subscribed: the snapshot says so.
        let rx = tx.subscribe();
        assert!(connected_within(rx, snapshot(true, &calls), limit).await);

        // Lagged: the connect may be lost; the snapshot decides.
        let (tx, _keep) = broadcast::channel(1);
        for connected in [true, false] {
            let rx = tx.subscribe();
            tx.send(Milestone::MqttConnected).unwrap();
            tx.send(Milestone::RouteServed).unwrap();
            let before = count();
            // Not connected before waiting; `connected` after the lag.
            let reader = {
                let calls = Arc::clone(&calls);
                let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                move || {
                    calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let n = seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    std::future::ready(n > 0 && connected)
                }
            };
            assert_eq!(
                connected_within(rx, reader, limit).await,
                connected,
                "lagged, snapshot connected={connected}"
            );
            assert_eq!(count() - before, 2, "before waiting and after the lag");
        }

        let warning = no_connect_warning(PIN_WINDOW);
        assert!(
            warning.starts_with("setup: WARNING: the AC has not connected"),
            "{warning}"
        );
        assert!(warning.contains("within 15 min"), "{warning}");
        assert!(warning.contains("change your Wi-Fi password"), "{warning}");
        assert!(warning.contains("`controlz ac serve --pin`"), "{warning}");
    }

    #[test]
    fn hostname_strategies() {
        let v4: IpAddr = "192.0.2.5".parse().unwrap(); // privacy:allow (TEST-NET-1)
        assert_eq!(advertised_host("ip", v4).unwrap(), "192.0.2.5"); // privacy:allow
        assert_eq!(advertised_host("sslip", v4).unwrap(), "192-0-2-5.sslip.io");
        assert_eq!(
            advertised_host("ac.example.org", v4).unwrap(),
            "ac.example.org"
        );
        assert_eq!(
            advertised_host("AC.Example.org", v4).unwrap(),
            "ac.example.org"
        );
        for typo in [
            "sslio",
            "IP",
            "localhost",
            "192.0.2.5", // privacy:allow (TEST-NET-1)
            "ac..example.org",
            "-ac.example.org",
            "ac.example.org.",
            "ac_1.example.org",
            "https://ac.example.org",
        ] {
            let err = advertised_host(typo, v4).unwrap_err();
            assert!(err.to_string().contains("fully qualified"), "{typo}: {err}");
        }
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(advertised_host("ip", v6).unwrap(), "2001:db8::1");
        assert!(advertised_host("sslip", v6).is_err());
    }

    #[test]
    fn dns_config_from_flags() {
        let v4: IpAddr = "192.0.2.5".parse().unwrap(); // privacy:allow (TEST-NET-1)
        assert_eq!(
            dns_config(&DnsArgs::default(), v4, "ac.example.org").unwrap(),
            None
        );
        let args = DnsArgs {
            dns: true,
            dns_upstream: "192.0.2.1".parse().unwrap(), // privacy:allow (TEST-NET-1)
            dns_names: vec![
                ".iot.example.net".to_owned(),
                "Common.LGThinQ.com".to_owned(),
            ],
            dns_refuse: Vec::new(),
        };
        let config = dns_config(&args, v4, "ac.example.org").unwrap().unwrap();
        assert_eq!(config.refuse, []);
        assert_eq!(refuse_line(&config), None);
        let names: Vec<String> = config.overrides.iter().map(ToString::to_string).collect();
        assert_eq!(
            names,
            [
                "common.lgthinq.com",
                "comon.lgthinq.com",
                ".lgthinq.com",
                "ac.example.org",
                ".iot.example.net",
            ]
        );
        assert_eq!(config.bind, v4);
        assert_eq!(config.port, 53);
        assert_eq!(config.upstream.to_string(), "192.0.2.1:53"); // privacy:allow (TEST-NET-1)
        let by_ip = dns_config(&args, v4, "192.0.2.5").unwrap().unwrap(); // privacy:allow
        assert_eq!(by_ip.overrides.len(), 4, "an IP host adds no name");
        let bad = DnsArgs {
            dns_names: vec!["not a name".to_owned()],
            ..args.clone()
        };
        assert!(dns_config(&bad, v4, "ac.example.org").is_err());
        let looped = DnsArgs {
            dns_upstream: v4,
            ..args
        };
        assert!(dns_config(&looped, v4, "ac.example.org").is_err());
    }

    /// The B5 recipe for an AC stuck on LG's "aic" names.
    const AIC_RECIPE: [&str; 3] = ["aic-*.lgthinq.com", "aic.lgthinq.com", ".aic.lgthinq.com"];

    #[test]
    fn dns_refuse_rules_from_flags() {
        let v4: IpAddr = "192.0.2.5".parse().unwrap(); // privacy:allow (TEST-NET-1)
        let sslip = "192-0-2-5.sslip.io"; // privacy:allow (TEST-NET-1)
        let refusing = |rules: &[&str]| DnsArgs {
            dns: true,
            dns_refuse: rules.iter().map(|r| (*r).to_owned()).collect(),
            ..DnsArgs::default()
        };
        let mut recipe = AIC_RECIPE.to_vec();
        recipe.push("AIC.LGThinQ.com."); // a duplicate, once normalized
        let config = dns_config(&refusing(&recipe), v4, sslip).unwrap().unwrap();
        let rules: Vec<String> = config.refuse.iter().map(ToString::to_string).collect();
        assert_eq!(rules, AIC_RECIPE);
        assert_eq!(
            refuse_line(&config).unwrap(),
            "dns: refusing aic-*.lgthinq.com, aic.lgthinq.com, .aic.lgthinq.com (NODATA)"
        );
        assert!(
            config
                .overrides
                .contains(&NameRule::Exact(sslip.to_owned())),
            "the sslip host is still answered"
        );
        for conflict in [
            ".lgthinq.com",
            "common.lgthinq.com",
            "comon.lgthinq.com",
            ".sslip.io",
            "192-*.sslip.io",
        ] {
            let err = dns_config(&refusing(&[conflict]), v4, sslip).unwrap_err();
            assert!(err.to_string().contains("refuse rule"), "{conflict}: {err}");
        }
        for bad in ["*.lgthinq.com", "not a name", ".aic-*.lgthinq.com"] {
            assert!(dns_config(&refusing(&[bad]), v4, sslip).is_err(), "{bad}");
        }
        // A --dns-name is protected like the advertised host.
        let named = DnsArgs {
            dns_names: vec!["aic-extra.lgthinq.com".to_owned()],
            ..refusing(&AIC_RECIPE)
        };
        assert!(dns_config(&named, v4, sslip).is_err());
    }

    #[derive(Debug, Parser)]
    struct AcCli {
        #[command(subcommand)]
        cmd: AcCmd,
    }

    fn parse_ac(args: &[&str]) -> Result<AcCmd, clap::Error> {
        AcCli::try_parse_from([&["ac"], args].concat()).map(|c| c.cmd)
    }

    #[test]
    fn serve_pins_with_pin_or_dns_only() {
        let window = |args: &[&str]| {
            let AcCmd::Serve(serve) = parse_ac(args).unwrap() else {
                panic!("not serve");
            };
            pin_window(&serve)
        };
        assert_eq!(window(&["serve"]), None);
        assert_eq!(window(&["serve", "--pin"]), Some(PIN_WINDOW));
        assert_eq!(window(&["serve", "--dns"]), Some(PIN_WINDOW));
        assert_eq!(window(&["serve", "--dns", "--pin"]), Some(PIN_WINDOW));
        assert_eq!(PIN_WINDOW, Duration::from_mins(15));
        for window in [None, Some(PIN_WINDOW)] {
            let config = serve_config(
                IpAddr::from([192, 0, 2, 7]), // privacy:allow (TEST-NET-1)
                "controlz.test".to_owned(),
                Path::new("/nonexistent/pki"),
                window,
            );
            assert_eq!(
                config.pinning,
                Some(Pinning {
                    pins: ModulePins::new("/nonexistent/pki"),
                    window,
                })
            );
        }
    }

    #[test]
    fn test_server_cert_flag_is_serve_only_and_off_by_default() {
        let test_cert = |args: &[&str]| {
            let AcCmd::Serve(serve) = parse_ac(args).unwrap() else {
                panic!("not serve");
            };
            serve.insecure_test_server_cert
        };
        assert_eq!(test_cert(&["serve"]), None);
        assert_eq!(ServeArgs::default().insecure_test_server_cert, None);
        let flag = "--insecure-test-server-cert";
        assert_eq!(
            test_cert(&["serve", flag, "foreign-ca"]),
            Some(TestCertArg::ForeignCa)
        );
        assert_eq!(
            test_cert(&["serve", flag, "wrong-host"]),
            Some(TestCertArg::WrongHost)
        );
        assert!(parse_ac(&["serve", flag]).is_err(), "needs a kind");
        assert!(parse_ac(&["serve", flag, "other"]).is_err());
        assert!(parse_ac(&["serve", flag, "foreign-ca", "--pin"]).is_err());
        assert!(parse_ac(&["serve", flag, "wrong-host", "--dns"]).is_err());
        assert!(parse_ac(&["setup", "--host", "controlz.test", flag, "wrong-host"]).is_err());
        assert_eq!(TestCertArg::ForeignCa.kind(), TestServerCert::ForeignCa);
        assert_eq!(TestCertArg::WrongHost.kind(), TestServerCert::WrongHost);
        for arg in [TestCertArg::ForeignCa, TestCertArg::WrongHost] {
            let banner = arg.banner();
            assert!(banner.starts_with("serve: TEST ONLY: "), "{banner}");
            assert!(banner.contains("443 and 8883"), "{banner}");
        }
    }

    #[test]
    fn test_server_cert_help_says_test_only() {
        use clap::CommandFactory as _;
        let help = AcCli::command()
            .find_subcommand_mut("serve")
            .unwrap()
            .render_help()
            .to_string();
        assert!(help.contains("--insecure-test-server-cert"), "{help}");
        assert!(help.contains("TEST ONLY (T1.11)"), "{help}");
    }

    #[test]
    fn dns_flags_parse_on_setup_and_serve() {
        let AcCmd::Serve(plain) = parse_ac(&["serve"]).unwrap() else {
            panic!("not serve");
        };
        assert_eq!(plain.dns, DnsArgs::default());
        let AcCmd::Serve(with) = parse_ac(&[
            "serve",
            "--dns",
            "--dns-upstream",
            "192.0.2.1", // privacy:allow (TEST-NET-1)
            "--dns-name",
            ".iot.example.net",
            "--dns-name",
            "a.example.org",
        ])
        .unwrap() else {
            panic!("not serve");
        };
        assert!(with.dns.dns);
        assert_eq!(with.dns.dns_upstream.to_string(), "192.0.2.1"); // privacy:allow
        assert_eq!(with.dns.dns_names, [".iot.example.net", "a.example.org"]);
        assert_eq!(with.dns.dns_refuse, Vec::<String>::new());
        let refuse_flags: Vec<&str> = AIC_RECIPE
            .iter()
            .flat_map(|rule| ["--dns-refuse", rule])
            .collect();
        let AcCmd::Serve(refusing) =
            parse_ac(&[&["serve", "--dns"], &refuse_flags[..]].concat()).unwrap()
        else {
            panic!("not serve");
        };
        assert_eq!(refusing.dns.dns_refuse, AIC_RECIPE);
        let AcCmd::Setup(refusing) = parse_ac(
            &[
                &[
                    "setup",
                    "--host",
                    "controlz.test",
                    "--ssid",
                    "fake-ssid",
                    "--dns",
                ],
                &refuse_flags[..],
            ]
            .concat(),
        )
        .unwrap() else {
            panic!("not setup");
        };
        assert_eq!(refusing.dns.dns_refuse, AIC_RECIPE);
        let AcCmd::Setup(setup) = parse_ac(&[
            "setup",
            "--host",
            "controlz.test",
            "--ssid",
            "fake-ssid",
            "--dns",
        ])
        .unwrap() else {
            panic!("not setup");
        };
        assert!(setup.dns.dns);
        assert_eq!(setup.dns.dns_upstream, dns::DEFAULT_UPSTREAM);
        for needs_dns in [
            &["serve", "--dns-name", "a.example.org"][..],
            &["serve", "--dns-upstream", "192.0.2.1"], // privacy:allow (TEST-NET-1)
            &["serve", "--dns-refuse", "aic.lgthinq.com"],
            &[
                "setup",
                "--host",
                "controlz.test",
                "--ssid",
                "fake-ssid",
                "--dns-refuse",
                "aic.lgthinq.com",
            ],
        ] {
            assert!(parse_ac(needs_dns).is_err(), "{needs_dns:?}");
        }
        assert!(parse_ac(&["serve", "--dns", "--dns-upstream", "not-an-ip"]).is_err());
    }

    #[test]
    fn router_steps_say_set_revert_and_power_cycle() {
        for steps in [RouterSteps::Setup, RouterSteps::Serve] {
            let text = router_steps(steps);
            for needle in [
                "specific DNS server",
                "back to automatic",
                "power-cycle",
                "lease",
            ] {
                assert!(text.contains(needle), "{steps:?} lacks {needle}: {text}");
            }
            assert_eq!(text.lines().count(), 5, "{text}");
        }
        assert!(router_steps(RouterSteps::Setup).contains("before this setup"));
        assert!(router_steps(RouterSteps::Serve).contains("1. now"));
    }

    fn parse_ipc(argv: &[String]) -> IpcCmd {
        IpcRequest::try_parse_from(std::iter::once("ac".to_owned()).chain(argv.iter().cloned()))
            .unwrap()
            .cmd
    }

    #[test]
    fn set_args_round_trip_through_ipc() {
        let wanted = SetArgs {
            power: Some(true),
            mode: Some(AcMode::Auto),
            temp: None,
            fan: Some(FanSpeed::LowMid),
            offset: Some(-1),
            light: Some(false),
        };
        let argv = wanted.to_argv();
        assert_eq!(
            argv,
            [
                "set", "--power", "on", "--mode", "auto", "--fan", "low-mid", "--offset", "-1",
                "--light", "off"
            ]
        );
        let IpcCmd::Set(parsed) = parse_ipc(&argv) else {
            panic!("not a set");
        };
        assert_eq!(parsed, wanted);

        let temp = SetArgs {
            temp: Some(22.5),
            ..SetArgs::default()
        };
        let IpcCmd::Set(parsed) = parse_ipc(&temp.to_argv()) else {
            panic!("not a set");
        };
        assert_eq!(parsed, temp);
        assert_eq!(
            parsed
                .to_change()
                .unwrap()
                .temp
                .map(TargetTemp::half_degrees),
            Some(45)
        );
        assert!(matches!(parse_ipc(&["status".to_owned()]), IpcCmd::Status));
        assert!(
            IpcRequest::try_parse_from(["ac", "serve"]).is_err(),
            "only status and set over IPC"
        );
    }

    #[test]
    fn bad_set_values_are_refused() {
        for (temp, offset) in [(Some(31.0), None), (Some(22.3), None), (None, Some(3))] {
            let args = SetArgs {
                temp,
                offset,
                ..SetArgs::default()
            };
            assert!(args.to_change().is_err(), "{args:?}");
        }
        assert_eq!(parse_on_off("ON"), Ok(true));
        assert!(parse_on_off("maybe").is_err());
    }

    #[test]
    fn status_renders_state_and_link() {
        let mut state = AcState {
            power: Some(true),
            mode: Some(AcMode::Cool),
            fan: Some(FanSpeed::Auto),
            setpoint_raw: Some(48),
            light: Some(true),
            ..AcState::default()
        };
        let status = AcStatus {
            state: state.clone(),
            connected: true,
            provisioned: true,
            last_report_age: Some(Duration::from_secs(3)),
        };
        assert_eq!(
            render_status(&status),
            "AC: connected\npower: on\nmode: cool\ntarget: 24.0 °C\nfan: auto\nroom: ?\n\
             light: on\nlast report: 3 s ago\n"
        );
        state.mode = Some(AcMode::Auto);
        state.setpoint_raw = Some(36);
        assert_eq!(
            summary(&state),
            "power on, mode auto, offset +1, fan auto, room ?"
        );
        let offline = AcStatus {
            state: AcState::default(),
            connected: false,
            provisioned: false,
            last_report_age: None,
        };
        assert_eq!(
            render_status(&offline),
            "AC: not connected to this Mac\nno state report yet\n"
        );
    }
}
