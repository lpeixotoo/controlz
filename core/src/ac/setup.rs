//! `SoftAP` setup client for the LG Wi-Fi module (KB: AC — local control
//! options, setup protocol).
//!
//! While the AC is in setup mode, the module serves TLS on port 5500 of its
//! `SoftAP` gateway. Messages are JSON objects written back to back with no
//! delimiter: `{"type":"request"|"response","cmd":…,"data":{…}}`. The module
//! also sends unsolicited `ping` requests, which we answer with `pong`.
//!
//! [`read_device_info`] and [`check_module`] send nothing that changes the
//! module. [`provision`] runs the whole setup in three phases: the check
//! ([`check_module`]), the confirmation with no connection open (the module
//! drops an idle setup connection), and [`provision_confirmed`] on a new
//! connection (`getDeviceInfo` with our servers, `setCertInfo`, `setApInfo`,
//! `releaseDev`); after it the module stores a `registered` flag that only a
//! Wi-Fi reset clears, and it talks only to our local cloud.
//!
//! Who gets the Wi-Fi password (B2): on the first setup of an AC, the module
//! whose setup key (its TLS certificate) the user confirms; that key and the
//! uuid are then remembered, and a remembered AC must come back with the same
//! uuid and key unless [`ModuleTrust::new_device`] is set. A first trust
//! needs a person: [`ModuleTrust::unattended`] (`--yes`) accepts only the
//! remembered AC. The caller confirms (the hook of [`provision`]) between the
//! check and the setup, and the second connection must present exactly the
//! confirmed setup key and uuid. The bundled setup-key list
//! ([`KnownSetupKeys`]) ships empty.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::future::Future;
use std::sync::LazyLock;
use std::time::Duration;

use openssl::base64;
use openssl::rsa::Rsa;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use super::tls::{self, CertFingerprints, short_sha256};
use crate::error::{ControlError, Result};
use crate::secret::Secret;

/// The module's setup port on its `SoftAP` gateway.
pub const SETUP_PORT: u16 = 5500;

/// Upper bound for the TCP connect to the module.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Upper bound for the module's reply to one request.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);

/// Upper bound for sending TLS `close_notify`; a peer that stopped reading
/// could otherwise block it on a full send buffer.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);

/// Longest `result`/`code`/`errorCode` value quoted in an error message.
const MAX_STATUS_CHARS: usize = 32;

/// Largest JSON object we buffer before giving up on the peer.
const MAX_FRAME: usize = 64 * 1024;

/// Bytes read from the socket per call.
const READ_CHUNK: usize = 4096;

/// `constantConnect:"Y"` keeps the connection open between commands.
const CONSTANT_CONNECT: &str = "Y";

/// Splits a byte stream of concatenated JSON objects into single objects.
#[derive(Debug, Default)]
struct FrameSplitter {
    buf: Vec<u8>,
}

impl FrameSplitter {
    fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// The next complete object, or `None` if more bytes are needed.
    ///
    /// # Errors
    /// [`ControlError::Device`] for anything that is not a JSON object, or
    /// for an object larger than [`MAX_FRAME`].
    fn next_frame(&mut self) -> Result<Option<Value>> {
        let start = self
            .buf
            .iter()
            .position(|b| !b.is_ascii_whitespace())
            .unwrap_or(self.buf.len());
        self.buf.drain(..start);
        match self.buf.first() {
            None => return Ok(None),
            Some(b'{') => {}
            Some(_) => return Err(device("setup: module sent non-JSON data")),
        }
        let mut stream = serde_json::Deserializer::from_slice(&self.buf).into_iter::<Value>();
        match stream.next() {
            Some(Ok(value)) => {
                let consumed = stream.byte_offset();
                self.buf.drain(..consumed);
                Ok(Some(value))
            }
            Some(Err(e)) if e.is_eof() => {
                if self.buf.len() > MAX_FRAME {
                    Err(device(format!(
                        "setup: module frame exceeds {MAX_FRAME} bytes"
                    )))
                } else {
                    Ok(None)
                }
            }
            Some(Err(e)) => Err(device(format!("setup: invalid JSON from module: {e}"))),
            None => Ok(None),
        }
    }
}

/// A request we send to the module (or `pong`, our answer to its `ping`).
enum Request {
    SetDeviceInit,
    GetDeviceInfo {
        public_key: String,
        api_server: Option<String>,
        mqtt_server: Option<String>,
    },
    SetCertInfo {
        otp: Secret,
        svccode: String,
        svcphase: String,
    },
    SetApInfo {
        ssid: String,
        password: Secret,
    },
    ReleaseDev,
    Pong,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Only the command name: payloads carry keys, OTPs and passwords.
        write!(f, "Request({})", self.cmd())
    }
}

#[derive(Serialize)]
struct Envelope<'a, D> {
    #[serde(rename = "type")]
    kind: &'a str,
    cmd: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<D>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SetDeviceInitData {
    set: &'static str,
    constant_connect: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GetDeviceInfoData<'a> {
    public_key: &'a str,
    constant_connect: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    mqtt_server: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    api_server: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SetCertInfoData<'a> {
    otp: &'a str,
    svccode: &'a str,
    svcphase: &'a str,
    constant_connect: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SetApInfoData<'a> {
    format: &'static str,
    ssid: &'a str,
    security: &'static str,
    cipher: &'static str,
    password: &'a str,
    constant_connect: &'static str,
}

impl Request {
    fn cmd(&self) -> &'static str {
        match self {
            Self::SetDeviceInit => "setDeviceInit",
            Self::GetDeviceInfo { .. } => "getDeviceInfo",
            Self::SetCertInfo { .. } => "setCertInfo",
            Self::SetApInfo { .. } => "setApInfo",
            Self::ReleaseDev => "releaseDev",
            Self::Pong => "pong",
        }
    }

    /// The wire bytes, with fields in the order the rethink wiki shows.
    fn to_frame(&self) -> Result<Vec<u8>> {
        let cmd = self.cmd();
        match self {
            Self::SetDeviceInit => frame(
                "request",
                cmd,
                Some(SetDeviceInitData {
                    set: "true",
                    constant_connect: CONSTANT_CONNECT,
                }),
            ),
            Self::GetDeviceInfo {
                public_key,
                api_server,
                mqtt_server,
            } => frame(
                "request",
                cmd,
                Some(GetDeviceInfoData {
                    public_key,
                    constant_connect: CONSTANT_CONNECT,
                    mqtt_server: mqtt_server.as_deref(),
                    api_server: api_server.as_deref(),
                }),
            ),
            Self::SetCertInfo {
                otp,
                svccode,
                svcphase,
            } => frame(
                "request",
                cmd,
                Some(SetCertInfoData {
                    otp: otp.expose(),
                    svccode,
                    svcphase,
                    constant_connect: CONSTANT_CONNECT,
                }),
            ),
            Self::SetApInfo { ssid, password } => {
                let ssid = base64::encode_block(ssid.as_bytes());
                let password = base64::encode_block(password.expose().as_bytes());
                frame(
                    "request",
                    cmd,
                    Some(SetApInfoData {
                        format: "B64",
                        ssid: &ssid,
                        security: "WPA2_PSK",
                        cipher: "AES",
                        password: &password,
                        constant_connect: CONSTANT_CONNECT,
                    }),
                )
            }
            Self::ReleaseDev => frame::<()>("request", cmd, None),
            Self::Pong => frame::<()>("response", cmd, None),
        }
    }
}

fn frame<D: Serialize>(kind: &str, cmd: &str, data: Option<D>) -> Result<Vec<u8>> {
    serde_json::to_vec(&Envelope { kind, cmd, data })
        .map_err(|e| ControlError::invalid(format!("setup: encoding {cmd}: {e}")))
}

/// A message from the module.
#[derive(Debug)]
enum Incoming {
    Response {
        cmd: String,
        data: Value,
        /// [`summarize`] of the whole frame, for error messages.
        summary: String,
        /// [`refusal`] of the frame's top-level status fields.
        refused: Option<String>,
    },
    Ping,
    /// A frame without `cmd` (possibly an error reply); skipped, but its
    /// [`summarize`] is kept so a later timeout can report it.
    Unnamed {
        summary: String,
    },
    /// Any other request; ignored.
    Other {
        kind: String,
        cmd: String,
    },
}

impl Incoming {
    fn parse(value: Value) -> Result<Self> {
        let Value::Object(mut obj) = value else {
            return Err(device("setup: module sent a non-object frame"));
        };
        let summary = summarize(&obj);
        let refused = refusal(&obj);
        let text = |v: Option<Value>| match v {
            Some(Value::String(s)) => s,
            _ => String::new(),
        };
        let kind = text(obj.remove("type"));
        let cmd = text(obj.remove("cmd"));
        if cmd.is_empty() {
            return Ok(Self::Unnamed { summary });
        }
        Ok(match kind.as_str() {
            "response" => Self::Response {
                cmd,
                data: obj.remove("data").unwrap_or(Value::Null),
                summary,
                refused,
            },
            "request" if cmd == "ping" => Self::Ping,
            _ => Self::Other { kind, cmd },
        })
    }
}

/// Fields whose values are status, not data.
const STATUS_FIELDS: [&str; 3] = ["result", "code", "errorCode"];

/// Describes a frame for errors and logs without leaking identifiers: the
/// key names, plus short [`STATUS_FIELDS`] values.
fn summarize(obj: &Map<String, Value>) -> String {
    let keys: Vec<&str> = obj.keys().map(String::as_str).collect();
    let mut parts = vec![format!("keys [{}]", keys.join(", "))];
    for field in STATUS_FIELDS {
        if let Some(value) = obj.get(field).and_then(status_text) {
            parts.push(format!("{field}={value}"));
        }
    }
    parts.join(", ")
}

/// A short status value as text; `None` for objects, arrays and null.
fn status_text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.chars().take(MAX_STATUS_CHARS).collect()),
        Value::Number(_) | Value::Bool(_) => Some(value.to_string()),
        _ => None,
    }
}

/// The first [`STATUS_FIELDS`] value that is not a success (`0`, `"0"`,
/// `"OK"`, `"success"`, `true` or empty), as `field=value`. The module's
/// reply shapes for `setCertInfo`/`setApInfo`/`releaseDev` are not known
/// (KB), so anything else counts as a refusal.
fn refusal(obj: &Map<String, Value>) -> Option<String> {
    STATUS_FIELDS.iter().find_map(|&field| {
        let value = obj.get(field)?;
        let text = status_text(value)?;
        (!is_success(value)).then(|| format!("{field}={text}"))
    })
}

fn is_success(value: &Value) -> bool {
    match value {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_i64() == Some(0),
        Value::String(s) => {
            let s = s.trim();
            s.is_empty()
                || s.eq_ignore_ascii_case("ok")
                || s.eq_ignore_ascii_case("success")
                || s.parse::<i64>() == Ok(0)
        }
        _ => true,
    }
}

/// What the module reports in its `getDeviceInfo` response.
///
/// `Debug` hides `uuid`, `encrypt_val` and the values in `other` (which
/// include the MAC address), so this can be logged safely.
#[derive(Clone)]
pub struct DeviceInfo {
    /// `ThinQ` model, e.g. `RAC_056905_WW`.
    pub model_name: String,
    /// The module's `ThinQ` device id. Private: keep it out of logs and the repo.
    pub uuid: Option<String>,
    pub software_ver: Option<String>,
    /// Base64 token encrypted with the public key we sent.
    pub encrypt_val: Option<String>,
    /// `|`-separated diagnostics; ends in `encryptRes:0` when the key was accepted.
    pub extra: Option<String>,
    /// Every other field, as text (non-string values are JSON-encoded).
    pub other: BTreeMap<String, String>,
}

impl fmt::Debug for DeviceInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mask = |v: &Option<String>| v.as_ref().map(|_| "***");
        f.debug_struct("DeviceInfo")
            .field("model_name", &self.model_name)
            .field("uuid", &mask(&self.uuid))
            .field("software_ver", &self.software_ver)
            .field("encrypt_val", &mask(&self.encrypt_val))
            .field("extra", &self.extra)
            .field("other", &self.other.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl DeviceInfo {
    /// `summary` describes the enclosing frame, for the error message.
    fn from_data(data: Value, summary: &str) -> Result<Self> {
        let Value::Object(obj) = data else {
            return Err(device(format!(
                "setup: getDeviceInfo response has no data ({summary})"
            )));
        };
        let data_summary = summarize(&obj);
        let mut fields: BTreeMap<String, String> = obj
            .into_iter()
            .map(|(k, v)| {
                let v = match v {
                    Value::String(s) => s,
                    other => other.to_string(),
                };
                (k, v)
            })
            .collect();
        let model_name = fields.remove("modelName").ok_or_else(|| {
            device(format!(
                "setup: getDeviceInfo response has no modelName (data {data_summary})"
            ))
        })?;
        Ok(Self {
            model_name,
            uuid: fields.remove("uuid"),
            software_ver: fields.remove("softwareVer"),
            encrypt_val: fields.remove("encrypt_val"),
            extra: fields.remove("extra"),
            other: fields,
        })
    }
}

/// The module's response to one request.
#[derive(Debug)]
struct Reply {
    data: Value,
    /// [`summarize`] of the whole frame.
    summary: String,
    /// [`refusal`] of the frame's top-level status fields.
    refused: Option<String>,
}

impl Reply {
    /// Logs the reply's redacted summary and fails if the frame or its
    /// `data` carries a refusal (see [`refusal`]).
    fn check(self, cmd: &str) -> Result<()> {
        let (data_summary, data_refused) = match &self.data {
            Value::Object(obj) => (summarize(obj), refusal(obj)),
            Value::Null => ("none".to_owned(), None),
            _ => ("not an object".to_owned(), None),
        };
        tracing::info!(cmd, frame = %self.summary, data = %data_summary, "setup: reply");
        match self.refused.or(data_refused) {
            None => Ok(()),
            Some(why) => Err(device(format!(
                "setup: the module refused {cmd} ({why}; frame {}, data {data_summary})",
                self.summary
            ))),
        }
    }
}

/// A setup-protocol session over any byte stream (TLS in production).
struct SetupClient<S> {
    stream: S,
    splitter: FrameSplitter,
    response_timeout: Duration,
    shutdown_timeout: Duration,
}

impl<S> fmt::Debug for SetupClient<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetupClient")
            .field("buffered", &self.splitter.buf.len())
            .finish_non_exhaustive()
    }
}

impl<S> SetupClient<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn new(stream: S) -> Self {
        Self {
            stream,
            splitter: FrameSplitter::default(),
            response_timeout: RESPONSE_TIMEOUT,
            shutdown_timeout: SHUTDOWN_TIMEOUT,
        }
    }

    async fn send(&mut self, request: &Request) -> Result<()> {
        let bytes = request.to_frame()?;
        tracing::debug!(cmd = request.cmd(), "setup: send");
        self.stream
            .write_all(&bytes)
            .await
            .map_err(|e| ControlError::network(format!("setup: write failed: {e}")))?;
        self.stream
            .flush()
            .await
            .map_err(|e| ControlError::network(format!("setup: write failed: {e}")))
    }

    async fn next_frame(&mut self) -> Result<Value> {
        let mut chunk = [0u8; READ_CHUNK];
        loop {
            if let Some(value) = self.splitter.next_frame()? {
                return Ok(value);
            }
            let n = self
                .stream
                .read(&mut chunk)
                .await
                .map_err(|e| ControlError::network(format!("setup: read failed: {e}")))?;
            if n == 0 {
                return Err(ControlError::network("setup: module closed the connection"));
            }
            self.splitter.push(&chunk[..n]);
        }
    }

    /// Sends `request` and returns the matching response.
    async fn request(&mut self, request: &Request) -> Result<Reply> {
        self.send(request).await?;
        self.response(request.cmd()).await
    }

    /// Waits for the response to `expected`. Pings that arrive meanwhile
    /// are answered; other frames are skipped.
    async fn response(&mut self, expected: &'static str) -> Result<Reply> {
        let limit = self.response_timeout;
        let mut last_unnamed: Option<String> = None;
        let wait = async {
            loop {
                match Incoming::parse(self.next_frame().await?)? {
                    Incoming::Response {
                        cmd,
                        data,
                        summary,
                        refused,
                    } if cmd == expected => {
                        return Ok(Reply {
                            data,
                            summary,
                            refused,
                        });
                    }
                    Incoming::Ping => {
                        tracing::debug!("setup: ping");
                        self.send(&Request::Pong).await?;
                    }
                    Incoming::Response { cmd, .. } => {
                        tracing::debug!(cmd, "setup: skipping unexpected response");
                    }
                    Incoming::Other { kind, cmd } => {
                        tracing::debug!(kind, cmd, "setup: skipping frame");
                    }
                    Incoming::Unnamed { summary } => {
                        tracing::debug!(summary, "setup: skipping frame without cmd");
                        last_unnamed = Some(summary);
                    }
                }
            }
        };
        let outcome = tokio::time::timeout(limit, wait).await;
        outcome.unwrap_or_else(|_| {
            let message = match last_unnamed {
                Some(summary) => format!(
                    "setup: no {expected} response in time; last frame without cmd had {summary}"
                ),
                None => format!("setup: no {expected} response in time"),
            };
            Err(ControlError::network(message))
        })
    }

    async fn set_device_init(&mut self) -> Result<()> {
        self.request(&Request::SetDeviceInit).await.map(drop)
    }

    /// Sends a provisioning step and checks its reply (see [`Reply::check`]).
    async fn step(&mut self, request: &Request) -> Result<()> {
        self.request(request).await?.check(request.cmd())
    }

    async fn get_device_info(
        &mut self,
        public_key: String,
        api_server: Option<String>,
        mqtt_server: Option<String>,
    ) -> Result<DeviceInfo> {
        let reply = self
            .request(&Request::GetDeviceInfo {
                public_key,
                api_server,
                mqtt_server,
            })
            .await?;
        DeviceInfo::from_data(reply.data, &reply.summary)
    }

    async fn set_cert_info(&mut self, otp: Secret, svccode: String) -> Result<()> {
        self.step(&Request::SetCertInfo {
            otp,
            svccode,
            svcphase: "OP".to_owned(),
        })
        .await
    }

    #[cfg(test)]
    async fn set_ap_info(&mut self, ssid: String, password: Secret) -> Result<()> {
        self.step(&Request::SetApInfo { ssid, password }).await
    }

    async fn release_dev(&mut self) -> Result<()> {
        self.step(&Request::ReleaseDev).await
    }

    async fn shutdown(&mut self) {
        // Best effort: we already have what we came for, so a failed or
        // stuck close_notify is ignored.
        let _ = tokio::time::timeout(self.shutdown_timeout, self.stream.shutdown()).await;
    }
}

/// `svccode` sent in `setCertInfo` (rethink wiki, SetupProtocol:JSON).
const SVC_CODE: &str = "SVC202";

/// Random bytes in the `setCertInfo` OTP (sent as 48 hex characters). The
/// real cloud would check it; ours ignores it, so it only has to look right.
const OTP_BYTES: usize = 24;

/// What [`provision`] tells the module.
///
/// `Debug` hides the SSID (private) and the password (secret).
#[derive(Clone)]
pub struct ProvisionRequest {
    /// `https://<host>:443`, see `CloudConfig::api_server`.
    pub api_server: String,
    /// `ssl://<host>:8883`, see `CloudConfig::mqtt_server`.
    pub mqtt_server: String,
    /// The home Wi-Fi network the module joins.
    pub ssid: String,
    /// Its WPA2 password. Sent base64-encoded, never logged.
    pub password: Secret,
    /// Send `setDeviceInit` first (retry option if the module refuses).
    pub init: bool,
}

impl fmt::Debug for ProvisionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProvisionRequest")
            .field("api_server", &self.api_server)
            .field("mqtt_server", &self.mqtt_server)
            .field("ssid", &"***")
            .field("password", &self.password)
            .field("init", &self.init)
            .finish()
    }
}

/// How the end of [`provision_confirmed`] went, once the Wi-Fi settings were sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Release {
    /// The module answered both `setApInfo` and `releaseDev`.
    Acknowledged,
    /// After `setApInfo` was sent, the module closed the connection or went
    /// quiet. It may have dropped its hotspot to join the home Wi-Fi (the KB
    /// does not say whether it answers first), so this is not a failure.
    NoReply {
        /// The first network error seen (no identifiers).
        reason: String,
    },
}

/// What [`provision`] and [`provision_confirmed`] return.
#[derive(Clone, Debug)]
pub struct Provisioned {
    /// What was checked and confirmed: the `getDeviceInfo` reply (its `uuid`
    /// is set), the module's setup key and both statuses.
    pub check: SetupCheck,
    /// Whether the module confirmed the release.
    pub release: Release,
}

/// How long [`provision`] waits for its confirmation hook by default.
pub const CONFIRM_TIMEOUT: Duration = Duration::from_mins(2);

/// The bundled setup-key list (like a CA bundle; see the file's header). It
/// ships empty: no setup key is known to controlz.
const BUNDLED_SETUP_KEYS: &str = include_str!("lg_setup_keys.toml");

static BUNDLED: LazyLock<std::result::Result<KnownSetupKeys, String>> =
    LazyLock::new(|| KnownSetupKeys::parse(BUNDLED_SETUP_KEYS).map_err(|e| e.to_string()));

/// What a [`KnownSetupKey`] hash is taken over.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SetupKeyKind {
    /// SHA-256 of the certificate's DER.
    CertSha256,
    /// SHA-256 of the certificate's DER `SubjectPublicKeyInfo`.
    SpkiSha256,
}

/// One entry of the bundled setup-key list.
///
/// `Debug` shows only a [`short_sha256`] prefix of the hash.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownSetupKey {
    /// What [`KnownSetupKey::sha256`] is a hash of.
    pub kind: SetupKeyKind,
    /// 64 lowercase hex characters.
    pub sha256: String,
    /// The module family it was seen on.
    pub family: String,
    /// Where it was seen and why it is LG-wide.
    pub source: String,
    /// When the entry was added (`YYYY-MM-DD`).
    pub added: String,
}

impl fmt::Debug for KnownSetupKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KnownSetupKey")
            .field("kind", &self.kind)
            .field("sha256", &short_sha256(&self.sha256))
            .field("family", &self.family)
            .field("source", &self.source)
            .field("added", &self.added)
            .finish()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KnownSetupKeysFile {
    #[serde(default)]
    key: Vec<KnownSetupKey>,
}

/// Setup keys shown public and shared by a whole LG module family. A listed
/// key is only reported as such ([`KeyStatus::Listed`] in
/// [`read_device_info`]); it never skips the first-setup confirmation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KnownSetupKeys {
    keys: Vec<KnownSetupKey>,
}

impl KnownSetupKeys {
    /// The list compiled into the core (`lg_setup_keys.toml`, empty).
    ///
    /// # Errors
    /// [`ControlError::Invalid`] if the bundled file is malformed (a test
    /// keeps that from shipping).
    pub fn bundled() -> Result<Self> {
        BUNDLED
            .clone()
            .map_err(|e| ControlError::invalid(format!("bundled setup keys: {e}")))
    }

    /// Parses a setup-key file in the `lg_setup_keys.toml` format.
    ///
    /// # Errors
    /// [`ControlError::Invalid`] for bad TOML, an unknown field or kind, a
    /// hash that is not 64 lowercase hex characters, or a repeated entry.
    pub fn parse(text: &str) -> Result<Self> {
        let file: KnownSetupKeysFile =
            toml::from_str(text).map_err(|e| ControlError::invalid(format!("setup keys: {e}")))?;
        let mut seen = HashSet::new();
        for key in &file.key {
            if !is_sha256_hex(&key.sha256) {
                // Only a prefix: an uppercase or colon form is still a key.
                return Err(ControlError::invalid(format!(
                    "setup keys: {} is not 64 lowercase hex characters",
                    short_sha256(&key.sha256)
                )));
            }
            if !seen.insert((key.kind, key.sha256.as_str())) {
                return Err(ControlError::invalid(format!(
                    "setup keys: {} is listed twice",
                    short_sha256(&key.sha256)
                )));
            }
        }
        Ok(Self { keys: file.key })
    }

    /// Every entry, in file order.
    #[must_use]
    pub fn keys(&self) -> &[KnownSetupKey] {
        &self.keys
    }

    /// The entry matching `key`, if any.
    #[must_use]
    pub fn find(&self, key: &CertFingerprints) -> Option<&KnownSetupKey> {
        self.keys.iter().find(|known| match known.kind {
            SetupKeyKind::CertSha256 => known.sha256 == key.cert_sha256,
            SetupKeyKind::SpkiSha256 => known.sha256 == key.spki_sha256,
        })
    }
}

/// Whether `s` is a SHA-256 in lowercase hex (64 characters, no colons).
#[must_use]
pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The first four characters of a uuid and `…`: enough to recognise it on
/// screen, too little to identify the device (its tail is the MAC).
#[must_use]
pub fn mask_uuid(uuid: &str) -> String {
    let head: String = uuid.chars().take(4).collect();
    format!("{head}…")
}

/// Hex characters at the end of an LG module uuid that are its MAC address.
const MAC_HEX: usize = 12;

/// Characters of the MAC tail shown for the sticker check.
const MAC_TAIL: usize = 4;

/// The last four characters of the module's MAC, uppercase, for the sticker
/// check (B2): `Some` only if `uuid` ends in 12 hex characters (LG module
/// uuids end in the MAC). Private: show it on screen only, never log, store
/// or put it in an error.
#[must_use]
pub fn mac_tail(uuid: &str) -> Option<String> {
    let chars: Vec<char> = uuid.chars().collect();
    let start = chars.len().checked_sub(MAC_HEX)?;
    let mac = &chars[start..];
    if !mac.iter().all(char::is_ascii_hexdigit) {
        return None;
    }
    Some(
        mac[MAC_HEX - MAC_TAIL..]
            .iter()
            .map(char::to_ascii_uppercase)
            .collect(),
    )
}

/// The AC remembered from its last confirmed setup (stored in
/// `config.toml [ac]`).
///
/// `Debug` masks the uuid and shows only a [`short_sha256`] prefix of the
/// setup key.
#[derive(Clone, PartialEq, Eq)]
pub struct RememberedModule {
    /// Its `ThinQ` uuid (`ac.uuid`). Private.
    pub uuid: String,
    /// Its setup key's certificate SHA-256 (lowercase hex). `None` for an AC
    /// set up before B2: it is then remembered by uuid only, and the next
    /// setup is a first setup for the key.
    pub setup_key: Option<String>,
}

impl fmt::Debug for RememberedModule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RememberedModule")
            .field("uuid", &mask_uuid(&self.uuid))
            .field("setup_key", &self.setup_key.as_deref().map(short_sha256))
            .finish()
    }
}

/// What [`provision`] (and, for display, [`read_device_info`]) accepts.
#[derive(Clone, Debug)]
pub struct ModuleTrust {
    /// The bundled setup-key list ([`KnownSetupKeys::bundled`] in
    /// production; empty).
    pub known: KnownSetupKeys,
    /// The AC set up before, if any.
    pub remembered: Option<RememberedModule>,
    /// Accept a uuid or setup key that differs from the remembered one (the
    /// caller then replaces what is remembered). The new key is a first
    /// trust, so it needs a person to confirm it.
    pub new_device: bool,
    /// The confirmation hook answers without asking anyone (`--yes`). Then
    /// only the remembered AC with its remembered key is accepted: a first
    /// setup or a new device is refused before any byte is sent.
    pub unattended: bool,
    /// Upper bound for the confirmation hook.
    pub confirm_timeout: Duration,
}

impl ModuleTrust {
    /// The bundled list, `remembered`, no flags and [`CONFIRM_TIMEOUT`].
    ///
    /// # Errors
    /// See [`KnownSetupKeys::bundled`].
    pub fn new(remembered: Option<RememberedModule>) -> Result<Self> {
        Ok(Self {
            known: KnownSetupKeys::bundled()?,
            remembered,
            new_device: false,
            unattended: false,
            confirm_timeout: CONFIRM_TIMEOUT,
        })
    }

    fn remembered_key(&self) -> Option<&str> {
        self.remembered.as_ref()?.setup_key.as_deref()
    }
}

/// How the module's setup key relates to the remembered AC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyStatus {
    /// Not remembered, but in the bundled list ([`read_device_info`] only;
    /// [`provision`] treats it as a [`KeyStatus::FirstTrust`]).
    Listed { family: String },
    /// The key remembered for this AC, on the remembered AC.
    Remembered,
    /// Not remembered for this AC; trusted once the user confirms, then
    /// remembered ([`provision`] only).
    FirstTrust {
        /// `true` with `new_device` and an AC remembered before (another AC,
        /// or the same AC with a new key); `false` for a first setup.
        new_device: bool,
    },
    /// Not remembered yet ([`read_device_info`] only; a full setup asks the
    /// user to confirm it).
    NotRemembered,
    /// Differs from the key remembered for this AC ([`read_device_info`]
    /// only; [`provision`] refuses it or, with `new_device`, makes it a
    /// [`KeyStatus::FirstTrust`]).
    Changed,
}

/// How the module's uuid relates to the remembered AC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UuidStatus {
    /// The remembered AC.
    Matches,
    /// No AC is remembered yet.
    FirstSetup,
    /// Another AC, accepted because of `new_device`.
    NewDevice,
    /// Another AC ([`read_device_info`] only).
    Differs,
    /// `getDeviceInfo` had no uuid ([`read_device_info`] only).
    Missing,
}

/// What was learned about the module before anything that provisions it is
/// sent; handed to the confirmation hook of [`provision`].
#[derive(Clone, Debug)]
pub struct SetupCheck {
    /// The `getDeviceInfo` reply.
    pub info: DeviceInfo,
    /// The module's setup-port certificate.
    pub setup_key: CertFingerprints,
    /// How the setup key relates to the remembered AC.
    pub key_status: KeyStatus,
    /// How the uuid relates to the remembered AC.
    pub uuid_status: UuidStatus,
}

impl SetupCheck {
    /// What to remember for this AC once the setup is confirmed: its uuid and
    /// its setup key. `None` without a uuid.
    #[must_use]
    pub fn to_remember(&self) -> Option<RememberedModule> {
        let uuid = self.info.uuid.clone().filter(|u| !u.is_empty())?;
        Some(RememberedModule {
            uuid,
            setup_key: Some(self.setup_key.cert_sha256.clone()),
        })
    }
}

/// The key's status from what is remembered and listed alone (no flags), for
/// display.
fn classify_key(trust: &ModuleTrust, key: &CertFingerprints) -> KeyStatus {
    match trust.remembered_key() {
        Some(r) if r.eq_ignore_ascii_case(&key.cert_sha256) => KeyStatus::Remembered,
        Some(_) => KeyStatus::Changed,
        None => trust
            .known
            .find(key)
            .map_or(KeyStatus::NotRemembered, |known| KeyStatus::Listed {
                family: known.family.clone(),
            }),
    }
}

/// Whether [`check_module`] may talk to a module with this setup key; runs
/// before any byte is sent.
///
/// # Errors
/// [`ControlError::Device`] for a key that differs from the remembered one
/// without `new_device`; [`ControlError::Invalid`] when `unattended` would
/// have to confirm a first trust (first setup, uuid-only memory or
/// `new_device`).
fn check_key(trust: &ModuleTrust, key: &CertFingerprints) -> Result<KeyStatus> {
    if trust.unattended && trust.new_device {
        return Err(ControlError::invalid(
            "setup: refused: --yes can't confirm a new device; nothing was sent. Run the setup \
             in a terminal without --yes and confirm the module there",
        ));
    }
    let status = match classify_key(trust, key) {
        KeyStatus::Remembered => KeyStatus::Remembered,
        KeyStatus::Changed if !trust.new_device => {
            return Err(device(format!(
                "setup: refused: this module's setup key (cert sha256 {}) differs from the one \
                 remembered for this AC ({}); nothing was sent to it. If this is another AC, or \
                 the module really got a new key, re-run with --new-device",
                short_sha256(&key.cert_sha256),
                short_sha256(trust.remembered_key().unwrap_or_default())
            )));
        }
        _ => KeyStatus::FirstTrust {
            new_device: trust.new_device && trust.remembered.is_some(),
        },
    };
    if trust.unattended && status != KeyStatus::Remembered {
        return Err(ControlError::invalid(
            "setup: refused: this is the first setup of this AC (no setup key remembered yet), \
             and --yes can't confirm it; nothing was sent. Run the setup in a terminal without \
             --yes and confirm the module's setup key there",
        ));
    }
    Ok(status)
}

/// The uuid's status from what is remembered alone (no flags).
fn classify_uuid(trust: &ModuleTrust, uuid: Option<&str>) -> UuidStatus {
    let Some(uuid) = uuid.filter(|u| !u.is_empty()) else {
        return UuidStatus::Missing;
    };
    match &trust.remembered {
        None => UuidStatus::FirstSetup,
        Some(r) if r.uuid == uuid => UuidStatus::Matches,
        Some(_) => UuidStatus::Differs,
    }
}

/// Whether [`check_module`] accepts the module `uuid` (the password goes only to it).
///
/// # Errors
/// [`ControlError::Device`] for a uuid that differs from the remembered one
/// (without `new_device`) or is missing.
fn check_uuid(trust: &ModuleTrust, uuid: Option<&str>) -> Result<UuidStatus> {
    match classify_uuid(trust, uuid) {
        UuidStatus::Differs if trust.new_device => Ok(UuidStatus::NewDevice),
        UuidStatus::Differs => Err(device(format!(
            "setup: refused: this module (uuid {}) is not the remembered AC ({}); the Wi-Fi \
             password was not sent. To set up another AC, re-run with --new-device",
            mask_uuid(uuid.unwrap_or_default()),
            trust
                .remembered
                .as_ref()
                .map_or_else(String::new, |r| mask_uuid(&r.uuid))
        ))),
        UuidStatus::Missing => Err(device(
            "setup: getDeviceInfo reply has no uuid; stopped before provisioning",
        )),
        status => Ok(status),
    }
}

/// Re-rates the setup key once the uuid is known: a key remembered for the
/// old AC proves nothing about a new device, so on another AC it is a first
/// trust again (the user confirms it, then it is remembered for the new AC).
fn key_for_uuid(key_status: KeyStatus, uuid_status: UuidStatus) -> KeyStatus {
    match (key_status, uuid_status) {
        (KeyStatus::Remembered, UuidStatus::NewDevice) => {
            KeyStatus::FirstTrust { new_device: true }
        }
        (status, _) => status,
    }
}

/// TCP connect plus TLS handshake to the module's setup port.
async fn connect_module(host: &str, port: u16) -> Result<tokio_openssl::SslStream<TcpStream>> {
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .map_err(|_| ControlError::network(format!("setup: connect to {host}:{port} timed out")))?
        .map_err(|e| ControlError::network(format!("setup: connect to {host}:{port}: {e}")))?;
    let connector = tls::module_connector()?;
    tls::connect(&connector, host, tcp).await
}

/// A TLS session with the module's setup port, and the setup key (the
/// certificate) it presented. Nothing is sent yet.
async fn open_session(
    host: &str,
    port: u16,
) -> Result<(
    SetupClient<tokio_openssl::SslStream<TcpStream>>,
    CertFingerprints,
)> {
    let tls = connect_module(host, port).await?;
    let setup_key = tls::peer_cert_fingerprints(tls.ssl())?;
    Ok((SetupClient::new(tls), setup_key))
}

/// Why [`provision`] or [`provision_confirmed`] failed, and whether the
/// Wi-Fi password had been sent by then.
///
/// Displays as [`ProvisionError::error`]; converts into it with `?`.
#[derive(Debug, thiserror::Error)]
#[error("{error}")]
pub struct ProvisionError {
    /// What went wrong.
    pub error: ControlError,
    /// `true` once `setApInfo` (with the password) was written to the
    /// module: the module may have left its hotspot for the home Wi-Fi.
    /// `false` means it was not sent, so the module is still in setup mode
    /// (or back in it after a timeout) and the setup can simply be re-run.
    pub wifi_sent: bool,
}

impl ProvisionError {
    fn not_sent(error: ControlError) -> Self {
        Self {
            error,
            wifi_sent: false,
        }
    }

    fn sent(error: ControlError) -> Self {
        Self {
            error,
            wifi_sent: true,
        }
    }
}

impl From<ProvisionError> for ControlError {
    fn from(e: ProvisionError) -> Self {
        e.error
    }
}

/// Phase 1 of [`provision`]: checks the module and closes the connection.
///
/// Before any byte is sent, the module's setup key is checked against
/// `trust`: the remembered key passes, a different one needs `new_device`,
/// and any key not remembered for this AC is a [`KeyStatus::FirstTrust`]
/// (refused when `unattended`). Then it sends `[setDeviceInit]` (with
/// `init`) → `getDeviceInfo` with a throwaway public key and no
/// `apiServer`/`mqttServer`, checks the uuid against the remembered AC (a
/// different one needs `new_device`, and the old AC's key is then a first
/// trust too) and closes the session. Nothing that provisions the module is
/// sent, and no `releaseDev`.
///
/// The module drops an idle setup connection after a while (KB, Gotchas), so
/// the caller asks the user with no connection open and then hands the
/// returned check to [`provision_confirmed`].
///
/// # Errors
/// [`ControlError::Network`] if the module cannot be reached, the TLS
/// handshake fails or a reply times out; [`ControlError::Device`] if a reply
/// is malformed, the setup key or uuid is refused, or `getDeviceInfo` has no
/// `uuid`; [`ControlError::Invalid`] if `unattended` meets a first trust.
pub async fn check_module(
    host: &str,
    port: u16,
    init: bool,
    trust: &ModuleTrust,
) -> Result<SetupCheck> {
    check_with(&|| open_session(host, port), init, trust).await
}

/// Phase 3 of [`provision`]: provisions the module the user confirmed.
///
/// `check` must come from [`check_module`] and have been confirmed by a
/// person (or, with `unattended`, be the remembered AC with its remembered
/// key). Opens a new TLS session; a setup key other than `check.setup_key`
/// is refused before any byte is sent. Then `[setDeviceInit]` (with
/// `request.init`) → `getDeviceInfo` (a throwaway public key plus
/// `apiServer`/`mqttServer`); a uuid other than the confirmed one is refused
/// with nothing more sent. Then `setCertInfo` (random OTP, `svccode`
/// `SVC202`) → `setApInfo` (SSID and password) → `releaseDev`. Each reply's
/// redacted summary is logged at info; a reply whose `result`, `code` or
/// `errorCode` is not a success stops the sequence.
///
/// Once `setApInfo` is sent, a closed connection or a missing reply ends
/// the sequence with [`Release::NoReply`] instead of an error. After that
/// the module joins the home network and talks only to our local cloud; the
/// official `ThinQ` app no longer works with it until its Wi-Fi is reset.
///
/// # Errors
/// [`ProvisionError::wifi_sent`] tells whether the password went out. Not
/// sent: [`ControlError::Network`] if the module cannot be reached, the TLS
/// handshake fails or a reply before `setApInfo` times out;
/// [`ControlError::Device`] if `check` was not accepted by [`check_module`],
/// the module changed since the check (setup key or uuid), or a reply is
/// malformed or refuses a step. Sent: [`ControlError::Device`] if the module
/// refuses `setApInfo` or `releaseDev`.
pub async fn provision_confirmed(
    host: &str,
    port: u16,
    request: &ProvisionRequest,
    check: &SetupCheck,
) -> std::result::Result<Provisioned, ProvisionError> {
    confirmed_with(&|| open_session(host, port), request, check).await
}

/// Provisions the module to our local cloud and its home Wi-Fi, in three
/// phases so that no connection idles while the user decides:
///
/// 1. [`check_module`] (with `request.init`), then the connection is closed.
/// 2. `confirm` gets the [`SetupCheck`] and decides: `Ok(true)` continues;
///    `Ok(false)`, an error or no answer within `trust.confirm_timeout`
///    stops with nothing more sent. `confirm` is also where the caller saves
///    the uuid the local cloud and broker must expect (and what to remember
///    for this AC), so it is kept even if a later step fails.
/// 3. [`provision_confirmed`] on a new connection, which must present the
///    confirmed setup key and uuid.
///
/// # Errors
/// [`ProvisionError::wifi_sent`] tells whether the password went out. Phase
/// 1 and 3 errors as there; [`ControlError::Invalid`] if the setup was not
/// confirmed in time or declined; whatever `confirm` returns.
pub async fn provision<C, Fut>(
    host: &str,
    port: u16,
    request: &ProvisionRequest,
    trust: &ModuleTrust,
    confirm: C,
) -> std::result::Result<Provisioned, ProvisionError>
where
    C: FnOnce(SetupCheck) -> Fut,
    Fut: Future<Output = Result<bool>>,
{
    provision_with(&|| open_session(host, port), request, trust, confirm).await
}

/// [`provision`] over sessions opened by `connect`.
async fn provision_with<K, KFut, S, C, Fut>(
    connect: &K,
    request: &ProvisionRequest,
    trust: &ModuleTrust,
    confirm: C,
) -> std::result::Result<Provisioned, ProvisionError>
where
    K: Fn() -> KFut,
    KFut: Future<Output = Result<(SetupClient<S>, CertFingerprints)>>,
    S: AsyncRead + AsyncWrite + Unpin,
    C: FnOnce(SetupCheck) -> Fut,
    Fut: Future<Output = Result<bool>>,
{
    let check = check_with(connect, request.init, trust)
        .await
        .map_err(ProvisionError::not_sent)?;
    await_confirmation(check.clone(), trust.confirm_timeout, confirm)
        .await
        .map_err(ProvisionError::not_sent)?;
    confirmed_with(connect, request, &check).await
}

/// [`check_module`] over a session opened by `connect`.
async fn check_with<K, KFut, S>(connect: &K, init: bool, trust: &ModuleTrust) -> Result<SetupCheck>
where
    K: Fn() -> KFut,
    KFut: Future<Output = Result<(SetupClient<S>, CertFingerprints)>>,
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Generated before connecting, so the session does not idle meanwhile.
    let public_key = throwaway_public_key()?;
    let (mut client, setup_key) = connect().await?;
    let result = run_check(&mut client, setup_key, init, trust, public_key).await;
    client.shutdown().await;
    result
}

/// The check over an open session (see [`check_module`]).
async fn run_check<S>(
    client: &mut SetupClient<S>,
    setup_key: CertFingerprints,
    init: bool,
    trust: &ModuleTrust,
    public_key: String,
) -> Result<SetupCheck>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Before any byte goes to the module.
    let key_status = check_key(trust, &setup_key)?;
    if init {
        client.set_device_init().await?;
    }
    let info = client.get_device_info(public_key, None, None).await?;
    let uuid_status = check_uuid(trust, info.uuid.as_deref())?;
    let key_status = key_for_uuid(key_status, uuid_status);
    tracing::info!(
        model = %info.model_name,
        key = ?key_status,
        uuid = ?uuid_status,
        "setup: device info received"
    );
    Ok(SetupCheck {
        info,
        setup_key,
        key_status,
        uuid_status,
    })
}

/// Awaits `confirm` (bounded by `limit`) with no connection open.
async fn await_confirmation<C, Fut>(check: SetupCheck, limit: Duration, confirm: C) -> Result<()>
where
    C: FnOnce(SetupCheck) -> Fut,
    Fut: Future<Output = Result<bool>>,
{
    match tokio::time::timeout(limit, confirm(check)).await {
        Ok(Ok(true)) => Ok(()),
        Ok(Ok(false)) => Err(ControlError::invalid(
            "setup: not confirmed; the Wi-Fi password was not sent",
        )),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(ControlError::invalid(format!(
            "setup: no confirmation within {} s; the Wi-Fi password was not sent",
            limit.as_secs()
        ))),
    }
}

/// [`provision_confirmed`] over a session opened by `connect`.
async fn confirmed_with<K, KFut, S>(
    connect: &K,
    request: &ProvisionRequest,
    check: &SetupCheck,
) -> std::result::Result<Provisioned, ProvisionError>
where
    K: Fn() -> KFut,
    KFut: Future<Output = Result<(SetupClient<S>, CertFingerprints)>>,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let prepared = async {
        accepted_by_check_module(check)?;
        // Generated before connecting, so the session does not idle meanwhile.
        Ok::<_, ControlError>((throwaway_public_key()?, random_otp()?))
    };
    let (public_key, otp) = prepared.await.map_err(ProvisionError::not_sent)?;
    let (mut client, setup_key) = connect().await.map_err(ProvisionError::not_sent)?;
    let result = run_confirmed(&mut client, &setup_key, public_key, otp, request, check).await;
    client.shutdown().await;
    Ok(Provisioned {
        check: check.clone(),
        release: result?,
    })
}

/// Whether `check` is one [`check_module`] returns (it refuses everything
/// else); a [`read_device_info`] report does not qualify.
fn accepted_by_check_module(check: &SetupCheck) -> Result<()> {
    let key_ok = matches!(
        check.key_status,
        KeyStatus::Remembered | KeyStatus::FirstTrust { .. }
    );
    let uuid_ok = matches!(
        check.uuid_status,
        UuidStatus::Matches | UuidStatus::FirstSetup | UuidStatus::NewDevice
    );
    let has_uuid = check.info.uuid.as_deref().is_some_and(|u| !u.is_empty());
    if key_ok && uuid_ok && has_uuid {
        Ok(())
    } else {
        Err(device(format!(
            "setup: refused: this check was not accepted by check_module (key {:?}, uuid {:?}); \
             the Wi-Fi password was not sent",
            check.key_status, check.uuid_status
        )))
    }
}

/// The module changed between the check and the setup.
fn changed_module(what: &str, now: &str, confirmed: &str) -> ControlError {
    device(format!(
        "setup: refused: the module changed between the check and the setup ({what} {now} ≠ \
         {confirmed}); the Wi-Fi password was not sent"
    ))
}

/// The confirmed sequence over an open session (see [`provision_confirmed`]).
async fn run_confirmed<S>(
    client: &mut SetupClient<S>,
    setup_key: &CertFingerprints,
    public_key: String,
    otp: Secret,
    request: &ProvisionRequest,
    check: &SetupCheck,
) -> std::result::Result<Release, ProvisionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let before_wifi = async {
        // Before any byte goes to the module: exactly the confirmed key.
        if *setup_key != check.setup_key {
            return Err(changed_module(
                "setup key",
                &short_sha256(&setup_key.cert_sha256),
                &short_sha256(&check.setup_key.cert_sha256),
            ));
        }
        if request.init {
            client.set_device_init().await?;
        }
        let info = client
            .get_device_info(
                public_key,
                Some(request.api_server.clone()),
                Some(request.mqtt_server.clone()),
            )
            .await?;
        if info.uuid.is_none() || info.uuid != check.info.uuid {
            return Err(changed_module(
                "uuid",
                &info
                    .uuid
                    .as_deref()
                    .map_or_else(|| "none".to_owned(), mask_uuid),
                &check
                    .info
                    .uuid
                    .as_deref()
                    .map_or_else(String::new, mask_uuid),
            ));
        }
        client.set_cert_info(otp, SVC_CODE.to_owned()).await?;
        tracing::info!("setup: certificate info accepted");
        Ok(())
    };
    before_wifi.await.map_err(ProvisionError::not_sent)?;
    send_wifi_and_release(client, request).await
}

/// `setApInfo` then `releaseDev`. Network errors after `setApInfo` was
/// written become [`Release::NoReply`]; a refusal is still an error.
async fn send_wifi_and_release<S>(
    client: &mut SetupClient<S>,
    request: &ProvisionRequest,
) -> std::result::Result<Release, ProvisionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let ap = Request::SetApInfo {
        ssid: request.ssid.clone(),
        password: request.password.clone(),
    };
    // Not written means not delivered: that is still a plain failure.
    client.send(&ap).await.map_err(ProvisionError::not_sent)?;
    let ap_reply = client.response(ap.cmd()).await;
    let mut no_reply = match ap_reply.and_then(|reply| reply.check(ap.cmd())) {
        Ok(()) => {
            tracing::info!("setup: Wi-Fi settings accepted");
            None
        }
        Err(e @ ControlError::Network { .. }) => {
            tracing::warn!(error = %e, "setup: no setApInfo reply; sending releaseDev anyway");
            Some(e.to_string())
        }
        Err(e) => return Err(ProvisionError::sent(e)),
    };
    match client.release_dev().await {
        Ok(()) => {
            tracing::info!("setup: module released; it now joins the home Wi-Fi");
        }
        Err(e @ ControlError::Network { .. }) => {
            tracing::warn!(
                error = %e,
                "setup: no releaseDev reply; assuming the module left its hotspot"
            );
            no_reply.get_or_insert_with(|| e.to_string());
        }
        Err(e) => return Err(ProvisionError::sent(e)),
    }
    Ok(match no_reply {
        None => Release::Acknowledged,
        Some(reason) => Release::NoReply { reason },
    })
}

/// A fresh random OTP for `setCertInfo` (48 lowercase hex characters).
fn random_otp() -> Result<Secret> {
    let mut bytes = [0_u8; OTP_BYTES];
    openssl::rand::rand_bytes(&mut bytes)
        .map_err(|e| ControlError::invalid(format!("setup otp: {e}")))?;
    Ok(Secret::new(hex::encode(bytes)))
}

/// Connects to the module's setup port and reads its device info.
///
/// Sends only `getDeviceInfo` (without `apiServer`/`mqttServer`), preceded by
/// `setDeviceInit` when `init` is set. Neither provisions the module. The
/// public key sent is a throwaway RSA-2048 key that is never stored.
///
/// Refuses nothing: the returned [`SetupCheck`] rates the setup key and uuid
/// against `trust` for display (its flags are ignored), so
/// [`KeyStatus::Listed`], [`KeyStatus::NotRemembered`],
/// [`KeyStatus::Changed`], [`UuidStatus::Differs`] and
/// [`UuidStatus::Missing`] can occur, but no [`KeyStatus::FirstTrust`].
///
/// # Errors
/// [`ControlError::Network`] if the module cannot be reached, the TLS
/// handshake fails or a reply times out; [`ControlError::Device`] if the
/// module's reply is malformed or it presented no certificate.
pub async fn read_device_info(
    host: &str,
    port: u16,
    init: bool,
    trust: &ModuleTrust,
) -> Result<SetupCheck> {
    let tls = connect_module(host, port).await?;
    let setup_key = tls::peer_cert_fingerprints(tls.ssl())?;
    let key_status = classify_key(trust, &setup_key);
    let mut client = SetupClient::new(tls);
    let public_key = throwaway_public_key()?;
    let result = async {
        if init {
            client.set_device_init().await?;
        }
        client.get_device_info(public_key, None, None).await
    }
    .await;
    client.shutdown().await;
    let info = result?;
    let uuid_status = classify_uuid(trust, info.uuid.as_deref());
    Ok(SetupCheck {
        info,
        setup_key,
        key_status,
        uuid_status,
    })
}

/// A PEM public key (`SubjectPublicKeyInfo`) for a fresh RSA-2048 key that is
/// dropped right away. PEM lines never start with whitespace, which the
/// module rejects (`extra` ends in `ffff`).
fn throwaway_public_key() -> Result<String> {
    let invalid = |e: openssl::error::ErrorStack| ControlError::invalid(format!("setup key: {e}"));
    let rsa = Rsa::generate(2048).map_err(invalid)?;
    let pem = rsa.public_key_to_pem().map_err(invalid)?;
    String::from_utf8(pem).map_err(ControlError::invalid)
}

fn device(message: impl fmt::Display) -> ControlError {
    ControlError::Device {
        message: message.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ac::pki::test_fixture::{FIXTURE, FOREIGN_CA};
    use tokio::io::DuplexStream;

    const FAKE_KEY: &str =
        "-----BEGIN PUBLIC KEY-----\nRkFLRS1QVUJMSUMtS0VZ\n-----END PUBLIC KEY-----\n";
    const FAKE_OTP: &str = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
    const FAKE_SSID: &str = "fake-ssid";
    const FAKE_PASSWORD: &str = "fake-password";
    const FAKE_UUID: &str = "00000000-0000-0000-0000-000000000000";
    const OTHER_UUID: &str = "ffffffff-0000-0000-0000-000000000000";

    /// A fake setup key (not a real certificate's).
    fn fake_key() -> CertFingerprints {
        CertFingerprints {
            cert_sha256: "11".repeat(32),
            spki_sha256: "22".repeat(32),
        }
    }

    /// A fake setup-key list with one `cert-sha256` entry.
    fn known(cert_sha256: &str) -> KnownSetupKeys {
        KnownSetupKeys::parse(&format!(
            "[[key]]\nkind = \"cert-sha256\"\nsha256 = \"{cert_sha256}\"\n\
             family = \"Fake family\"\nsource = \"test\"\nadded = \"2026-01-01\"\n"
        ))
        .unwrap()
    }

    /// Nothing remembered and an empty list: a first setup that the hook
    /// confirms (interactive, no flags).
    fn trusting() -> ModuleTrust {
        ModuleTrust {
            known: KnownSetupKeys::default(),
            remembered: None,
            new_device: false,
            unattended: false,
            confirm_timeout: Duration::from_secs(5),
        }
    }

    /// The status of a confirmed first setup (no AC remembered before).
    const FIRST: KeyStatus = KeyStatus::FirstTrust { new_device: false };

    fn remembered(uuid: &str, setup_key: Option<&str>) -> RememberedModule {
        RememberedModule {
            uuid: uuid.to_owned(),
            setup_key: setup_key.map(str::to_owned),
        }
    }

    /// A confirmation hook that must never run.
    fn never(_: SetupCheck) -> std::future::Ready<Result<bool>> {
        panic!("the confirmation hook must not run")
    }

    macro_rules! fixture {
        ($name:literal) => {
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/ac_setup/",
                $name,
                ".json"
            ))
        };
    }

    fn json(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    fn encoded(request: &Request) -> Value {
        serde_json::from_slice(&request.to_frame().unwrap()).unwrap()
    }

    fn get_device_info(servers: bool) -> Request {
        Request::GetDeviceInfo {
            public_key: FAKE_KEY.to_owned(),
            api_server: servers.then(|| "https://controlz.test:443".to_owned()),
            mqtt_server: servers.then(|| "ssl://controlz.test:8883".to_owned()),
        }
    }

    fn set_cert_info() -> Request {
        Request::SetCertInfo {
            otp: Secret::new(FAKE_OTP),
            svccode: "SVC202".to_owned(),
            svcphase: "OP".to_owned(),
        }
    }

    fn set_ap_info() -> Request {
        Request::SetApInfo {
            ssid: FAKE_SSID.to_owned(),
            password: Secret::new(FAKE_PASSWORD),
        }
    }

    #[test]
    fn requests_match_fixtures() {
        let cases = [
            (Request::SetDeviceInit, fixture!("set_device_init")),
            (get_device_info(false), fixture!("get_device_info")),
            (get_device_info(true), fixture!("get_device_info_servers")),
            (set_cert_info(), fixture!("set_cert_info")),
            (set_ap_info(), fixture!("set_ap_info")),
            (Request::ReleaseDev, fixture!("release_dev")),
            (Request::Pong, fixture!("pong")),
        ];
        for (request, expected) in cases {
            assert_eq!(encoded(&request), json(expected), "{}", request.cmd());
        }
    }

    #[test]
    fn requests_keep_wiki_field_order() {
        let text = String::from_utf8(set_ap_info().to_frame().unwrap()).unwrap();
        assert!(
            text.starts_with(r#"{"type":"request","cmd":"setApInfo","data":{"format":"B64","#),
            "{text}"
        );
    }

    #[test]
    fn request_debug_hides_payload() {
        for request in [set_cert_info(), set_ap_info()] {
            let out = format!("{request:?}");
            assert!(
                !out.contains(FAKE_OTP) && !out.contains(FAKE_PASSWORD),
                "{out}"
            );
        }
    }

    #[test]
    fn incoming_frames_parse() {
        assert!(matches!(
            Incoming::parse(json(fixture!("ping"))).unwrap(),
            Incoming::Ping
        ));
        let Incoming::Response {
            cmd,
            data,
            summary,
            refused,
        } = Incoming::parse(json(fixture!("get_device_info_response"))).unwrap()
        else {
            panic!("not a response");
        };
        assert_eq!(cmd, "getDeviceInfo");
        assert_eq!(refused, None);
        assert_eq!(summary, "keys [cmd, data, type]");
        let info = DeviceInfo::from_data(data, &summary).unwrap();
        assert_eq!(info.model_name, "RAC_000000_WW");
        assert_eq!(info.uuid.as_deref(), Some(FAKE_UUID));
        assert_eq!(info.software_ver.as_deref(), Some("000000"));
        assert_eq!(
            info.encrypt_val.as_deref(),
            Some("ZmFrZS1lbmNyeXB0LXZhbA==")
        );
        assert_eq!(
            info.extra.as_deref(),
            Some("FAKE_RESET_REASON|0|encryptRes:0")
        );
        assert_eq!(info.other["protocolVer"], "4.5");
        assert!(!info.other.contains_key("modelName"));
        assert!(matches!(
            Incoming::parse(json(r#"{"type":"request","cmd":"other"}"#)).unwrap(),
            Incoming::Other { .. }
        ));
        // A top-level status is a refusal too.
        let Incoming::Response { refused, .. } =
            Incoming::parse(json(r#"{"type":"response","cmd":"releaseDev","code":5}"#)).unwrap()
        else {
            panic!("not a response");
        };
        assert_eq!(refused.as_deref(), Some("code=5"));
    }

    #[test]
    fn frame_without_cmd_is_kept_as_summary() {
        let frame = json(&format!(
            r#"{{"type":"response","result":"FAIL","code":-3,"uuid":"{FAKE_UUID}","data":{{"x":1}}}}"#
        ));
        let Incoming::Unnamed { summary } = Incoming::parse(frame).unwrap() else {
            panic!("not unnamed");
        };
        assert_eq!(
            summary,
            "keys [code, data, result, type, uuid], result=FAIL, code=-3"
        );
    }

    #[test]
    fn summary_truncates_status_and_skips_objects() {
        let long = "E".repeat(100);
        let frame = json(&format!(r#"{{"result":"{long}","code":{{"a":1}}}}"#));
        let Value::Object(obj) = frame else {
            unreachable!()
        };
        assert_eq!(
            summarize(&obj),
            format!(
                "keys [code, result], result={}",
                "E".repeat(MAX_STATUS_CHARS)
            )
        );
    }

    #[test]
    fn device_info_errors_keep_status_not_ids() {
        let err = DeviceInfo::from_data(
            json(&format!(
                r#"{{"uuid":"{FAKE_UUID}","result":"NG","code":7}}"#
            )),
            "keys [cmd, data, type]",
        )
        .unwrap_err();
        assert!(matches!(err, ControlError::Device { .. }), "{err:?}");
        let text = err.to_string();
        assert!(
            text.contains("no modelName (data keys [code, result, uuid], result=NG, code=7)"),
            "{text}"
        );
        assert!(!text.contains(FAKE_UUID), "{text}");

        let err =
            DeviceInfo::from_data(Value::Null, "keys [cmd, code, type], code=12").unwrap_err();
        assert!(
            err.to_string()
                .contains("has no data (keys [cmd, code, type], code=12)"),
            "{err}"
        );
    }

    #[test]
    fn device_info_debug_hides_ids() {
        let data = json(fixture!("get_device_info_response"))["data"].clone();
        let out = format!("{:?}", DeviceInfo::from_data(data, "").unwrap());
        assert!(out.contains("RAC_000000_WW"), "{out}");
        for secret in [FAKE_UUID, "ZmFrZS1lbmNyeXB0LXZhbA==", "xx:xx:xx"] {
            assert!(!out.contains(secret), "leaked {secret}: {out}");
        }
    }

    fn drain(splitter: &mut FrameSplitter) -> Vec<Value> {
        std::iter::from_fn(|| splitter.next_frame().unwrap()).collect()
    }

    #[test]
    fn splitter_byte_by_byte() {
        let text = fixture!("get_device_info_response");
        let mut splitter = FrameSplitter::default();
        let mut frames = Vec::new();
        for byte in text.as_bytes() {
            splitter.push(std::slice::from_ref(byte));
            frames.extend(drain(&mut splitter));
        }
        assert_eq!(frames, vec![json(text)]);
    }

    #[test]
    fn splitter_merged_and_whitespace() {
        let mut splitter = FrameSplitter::default();
        let merged = format!(
            "{}{}\n \r\n{}",
            fixture!("ping").trim(),
            fixture!("get_device_info_response").trim(),
            fixture!("ping").trim()
        );
        splitter.push(merged.as_bytes());
        let frames = drain(&mut splitter);
        assert_eq!(
            frames,
            vec![
                json(fixture!("ping")),
                json(fixture!("get_device_info_response")),
                json(fixture!("ping")),
            ]
        );
        assert_eq!(splitter.buf, b"");
    }

    #[test]
    fn splitter_caps_frame_size() {
        let mut splitter = FrameSplitter::default();
        splitter.push(br#"{"cmd":""#);
        splitter.push(&vec![b'a'; MAX_FRAME]);
        assert!(matches!(
            splitter.next_frame(),
            Err(ControlError::Device { .. })
        ));
    }

    #[test]
    fn splitter_rejects_non_json() {
        for bad in [&b"<xml/>"[..], b"[1,2]", b"{\"a\":}"] {
            let mut splitter = FrameSplitter::default();
            splitter.push(bad);
            assert!(splitter.next_frame().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn throwaway_key_is_unindented_pem() {
        let pem = throwaway_public_key().unwrap();
        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\n"), "{pem}");
        assert!(pem.lines().all(|l| !l.starts_with(char::is_whitespace)));
    }

    /// The module side of a session: reads frames and writes raw replies.
    struct MockModule<S = DuplexStream> {
        stream: S,
        splitter: FrameSplitter,
    }

    impl<S: AsyncRead + AsyncWrite + Unpin> MockModule<S> {
        async fn expect(&mut self, cmd: &str) -> Value {
            let mut chunk = [0u8; 512];
            loop {
                if let Some(v) = self.splitter.next_frame().unwrap() {
                    assert_eq!(v["cmd"], cmd, "unexpected frame {v}");
                    return v;
                }
                let n = self.stream.read(&mut chunk).await.unwrap();
                assert!(n > 0, "client closed while waiting for {cmd}");
                self.splitter.push(&chunk[..n]);
            }
        }

        async fn write(&mut self, bytes: &[u8]) {
            self.stream.write_all(bytes).await.unwrap();
            self.stream.flush().await.unwrap();
        }

        async fn respond(&mut self, cmd: &str) {
            let frame = format!(r#"{{"type":"response","cmd":"{cmd}","data":{{"result":"OK"}}}}"#);
            self.write(frame.as_bytes()).await;
        }
    }

    #[tokio::test]
    async fn mock_module_full_sequence() {
        let (client_end, module_end) = tokio::io::duplex(1024);
        let module = tokio::spawn(async move {
            let mut m = MockModule {
                stream: module_end,
                splitter: FrameSplitter::default(),
            };
            let init = m.expect("setDeviceInit").await;
            assert_eq!(init, json(fixture!("set_device_init")));
            m.respond("setDeviceInit").await;

            // Unsolicited ping, then the response split in two writes.
            let info = m.expect("getDeviceInfo").await;
            assert_eq!(info, json(fixture!("get_device_info_servers")));
            m.write(fixture!("ping").trim().as_bytes()).await;
            m.expect("pong").await;
            let reply = fixture!("get_device_info_response").as_bytes();
            let (a, b) = reply.split_at(reply.len() / 2);
            m.write(a).await;
            tokio::task::yield_now().await;
            m.write(b).await;

            // Ping, a stray response and the real one merged in one write.
            m.expect("setCertInfo").await;
            let merged = format!(
                r#"{}{{"type":"response","cmd":"other"}}{{"type":"response","cmd":"setCertInfo","data":{{}}}}"#,
                fixture!("ping").trim()
            );
            m.write(merged.as_bytes()).await;
            m.expect("pong").await;

            let ap = m.expect("setApInfo").await;
            assert_eq!(ap, json(fixture!("set_ap_info")));
            let password = ap["data"]["password"].as_str().unwrap();
            assert_eq!(
                base64::decode_block(password).unwrap(),
                FAKE_PASSWORD.as_bytes()
            );
            m.respond("setApInfo").await;

            m.expect("releaseDev").await;
            m.respond("releaseDev").await;
        });

        let mut client = SetupClient::new(client_end);
        client.set_device_init().await.unwrap();
        let info = client
            .get_device_info(
                FAKE_KEY.to_owned(),
                Some("https://controlz.test:443".to_owned()),
                Some("ssl://controlz.test:8883".to_owned()),
            )
            .await
            .unwrap();
        assert_eq!(info.model_name, "RAC_000000_WW");
        client
            .set_cert_info(Secret::new(FAKE_OTP), "SVC202".to_owned())
            .await
            .unwrap();
        client
            .set_ap_info(FAKE_SSID.to_owned(), Secret::new(FAKE_PASSWORD))
            .await
            .unwrap();
        client.release_dev().await.unwrap();
        module.await.unwrap();
    }

    fn provision_request(init: bool) -> ProvisionRequest {
        ProvisionRequest {
            api_server: "https://controlz.test:443".to_owned(),
            mqtt_server: "ssl://controlz.test:8883".to_owned(),
            ssid: FAKE_SSID.to_owned(),
            password: Secret::new(FAKE_PASSWORD),
            init,
        }
    }

    #[derive(Clone, Default)]
    struct LogBuffer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for LogBuffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Sessions handed out one per connect, in order, as the module's
    /// listener would; counts the connects. A connect with none left fails.
    struct Sessions {
        queue: std::sync::Mutex<std::collections::VecDeque<(DuplexStream, CertFingerprints)>>,
        opened: std::sync::atomic::AtomicUsize,
        response_timeout: Duration,
    }

    impl Sessions {
        fn new(sessions: Vec<(DuplexStream, CertFingerprints)>) -> Self {
            Self {
                queue: std::sync::Mutex::new(sessions.into()),
                opened: std::sync::atomic::AtomicUsize::new(0),
                response_timeout: Duration::from_secs(5),
            }
        }

        fn connect(
            &self,
        ) -> std::future::Ready<Result<(SetupClient<DuplexStream>, CertFingerprints)>> {
            self.opened
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let next = self.queue.lock().unwrap().pop_front();
            std::future::ready(match next {
                Some((stream, key)) => {
                    let mut client = SetupClient::new(stream);
                    client.response_timeout = self.response_timeout;
                    Ok((client, key))
                }
                None => Err(ControlError::network("setup: connection refused (test)")),
            })
        }

        fn opened(&self) -> usize {
            self.opened.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    /// One session whose module side, presenting `key`, runs `script`.
    fn session<F, Fut, T>(
        key: CertFingerprints,
        script: F,
    ) -> ((DuplexStream, CertFingerprints), tokio::task::JoinHandle<T>)
    where
        F: FnOnce(MockModule) -> Fut,
        Fut: std::future::Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        let (client_end, module_end) = tokio::io::duplex(4096);
        let module = MockModule {
            stream: module_end,
            splitter: FrameSplitter::default(),
        };
        ((client_end, key), tokio::spawn(script(module)))
    }

    /// `request` with its (random, throwaway) public key replaced by
    /// `FAKE_KEY`, to compare with a fixture.
    fn with_fake_key(mut request: Value) -> Value {
        let key = &mut request["data"]["publicKey"];
        assert!(
            key.as_str()
                .unwrap()
                .starts_with("-----BEGIN PUBLIC KEY-----\n"),
            "{key}"
        );
        *key = Value::String(FAKE_KEY.to_owned());
        request
    }

    /// The module side of the check (phase 1): `getDeviceInfo` without our
    /// servers, answered with `FAKE_UUID`; returns what it got after that.
    async fn check_script(mut m: MockModule) -> Vec<u8> {
        let info = m.expect("getDeviceInfo").await;
        assert_eq!(with_fake_key(info), json(fixture!("get_device_info")));
        m.write(fixture!("get_device_info_response").as_bytes())
            .await;
        rest_of(&mut m.stream).await
    }

    /// The module side of the setup (phase 3) up to `setCertInfo`, without
    /// `setDeviceInit`.
    async fn setup_until_wifi(m: &mut MockModule) {
        let info = m.expect("getDeviceInfo").await;
        assert_eq!(
            with_fake_key(info),
            json(fixture!("get_device_info_servers"))
        );
        m.write(fixture!("get_device_info_response").as_bytes())
            .await;
        m.expect("setCertInfo").await;
        m.respond("setCertInfo").await;
    }

    /// A hook that confirms.
    fn yes(_: SetupCheck) -> std::future::Ready<Result<bool>> {
        std::future::ready(Ok(true))
    }

    #[tokio::test]
    async fn provision_runs_the_whole_sequence() {
        let logs = LogBuffer::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        // With --init, setDeviceInit goes first on both connections.
        let (first, check_module) = session(fake_key(), |mut m| async move {
            let init = m.expect("setDeviceInit").await;
            assert_eq!(init, json(fixture!("set_device_init")));
            m.respond("setDeviceInit").await;
            check_script(m).await
        });
        let (second, setup_module) = session(fake_key(), |mut m| async move {
            let init = m.expect("setDeviceInit").await;
            assert_eq!(init, json(fixture!("set_device_init")));
            m.respond("setDeviceInit").await;
            let info = m.expect("getDeviceInfo").await;
            assert_eq!(
                with_fake_key(info),
                json(fixture!("get_device_info_servers"))
            );
            m.write(fixture!("get_device_info_response").as_bytes())
                .await;
            let cert = m.expect("setCertInfo").await;
            let otp = cert["data"]["otp"].as_str().unwrap().to_owned();
            assert_eq!(cert["data"]["svccode"], "SVC202");
            assert_eq!(cert["data"]["svcphase"], "OP");
            // A ping mid-sequence is answered before the next request.
            m.write(fixture!("ping").trim().as_bytes()).await;
            m.respond("setCertInfo").await;
            m.expect("pong").await;
            let ap = m.expect("setApInfo").await;
            assert_eq!(ap, json(fixture!("set_ap_info")));
            // The password travels only base64-encoded.
            let raw = serde_json::to_string(&ap).unwrap();
            assert!(!raw.contains(FAKE_PASSWORD), "{raw}");
            assert_eq!(
                base64::decode_block(ap["data"]["password"].as_str().unwrap()).unwrap(),
                FAKE_PASSWORD.as_bytes()
            );
            m.respond("setApInfo").await;
            m.expect("releaseDev").await;
            m.respond("releaseDev").await;
            otp
        });
        let sessions = Sessions::new(vec![first, second]);
        let mut saved = None;
        let done = provision_with(
            &|| sessions.connect(),
            &provision_request(true),
            &trusting(),
            |check: SetupCheck| {
                saved = check.info.uuid.clone();
                std::future::ready(Ok(true))
            },
        )
        .await
        .unwrap();
        assert_eq!(saved.as_deref(), Some(FAKE_UUID));
        assert_eq!(done.release, Release::Acknowledged);
        assert_eq!(done.check.info.uuid.as_deref(), Some(FAKE_UUID));
        assert_eq!(done.check.info.model_name, "RAC_000000_WW");
        assert_eq!(done.check.key_status, FIRST);
        assert_eq!(done.check.uuid_status, UuidStatus::FirstSetup);
        assert_eq!(sessions.opened(), 2);
        assert_eq!(check_module.await.unwrap(), b"", "no releaseDev in phase 1");
        let otp = setup_module.await.unwrap();
        assert_eq!(otp.len(), 2 * OTP_BYTES);
        assert!(otp.bytes().all(|c| c.is_ascii_hexdigit()), "{otp}");

        let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        assert!(text.contains("setup: module released"), "{text}");
        // Each step's reply summary is logged at info.
        for cmd in ["setCertInfo", "setApInfo", "releaseDev"] {
            let line = text
                .lines()
                .find(|l| l.contains("setup: reply") && l.contains(&format!("cmd=\"{cmd}\"")))
                .unwrap_or_else(|| panic!("no reply line for {cmd}: {text}"));
            assert!(line.contains(" INFO "), "{line}");
            assert!(line.contains("data=keys [result], result=OK"), "{line}");
        }
        let b64_password = base64::encode_block(FAKE_PASSWORD.as_bytes());
        for secret in [
            FAKE_PASSWORD,
            FAKE_SSID,
            otp.as_str(),
            FAKE_UUID,
            b64_password.as_str(),
        ] {
            assert!(!text.contains(secret), "leaked {secret}: {text}");
        }
    }

    #[tokio::test]
    async fn confirmation_happens_while_disconnected() {
        // Like the real module: it drops the idle connection right after
        // getDeviceInfo, before the user has answered.
        let (closed, was_closed) = tokio::sync::oneshot::channel::<()>();
        let (first, check_module) = session(fake_key(), |mut m| async move {
            let info = m.expect("getDeviceInfo").await;
            assert_eq!(with_fake_key(info), json(fixture!("get_device_info")));
            m.write(fixture!("get_device_info_response").as_bytes())
                .await;
            drop(m);
            closed.send(()).unwrap();
        });
        let (second, setup_module) = session(fake_key(), |mut m| async move {
            setup_until_wifi(&mut m).await;
            m.expect("setApInfo").await;
            m.respond("setApInfo").await;
            m.expect("releaseDev").await;
            m.respond("releaseDev").await;
        });
        let sessions = Sessions::new(vec![first, second]);
        let done = provision_with(
            &|| sessions.connect(),
            &provision_request(false),
            &trusting(),
            |_| async move {
                // The user answers only after the module hung up.
                was_closed.await.unwrap();
                Ok(true)
            },
        )
        .await
        .unwrap();
        assert_eq!(done.release, Release::Acknowledged);
        assert_eq!(done.check.info.uuid.as_deref(), Some(FAKE_UUID));
        assert_eq!(sessions.opened(), 2);
        check_module.await.unwrap();
        setup_module.await.unwrap();
    }

    #[tokio::test]
    async fn changed_key_on_the_second_connection_is_refused() {
        let other = CertFingerprints {
            cert_sha256: "33".repeat(32),
            spki_sha256: "44".repeat(32),
        };
        let (first, check_module) = session(fake_key(), |mut m| async move {
            m.expect("setDeviceInit").await;
            m.respond("setDeviceInit").await;
            check_script(m).await
        });
        // The second module presents another key: it must get no byte, not
        // even setDeviceInit.
        let (second, setup_module) = session(other.clone(), |mut m| async move {
            rest_of(&mut m.stream).await
        });
        let sessions = Sessions::new(vec![first, second]);
        let err = provision_with(
            &|| sessions.connect(),
            &provision_request(true),
            &trusting(),
            yes,
        )
        .await
        .unwrap_err();
        assert!(!err.wifi_sent);
        assert!(matches!(err.error, ControlError::Device { .. }), "{err:?}");
        let text = err.to_string();
        assert_eq!(
            text,
            "Device returned an error: setup: refused: the module changed between the check and \
             the setup (setup key 3333333333333333… ≠ 1111111111111111…); the Wi-Fi password \
             was not sent"
        );
        for full in [
            &other.cert_sha256,
            &other.spki_sha256,
            &fake_key().cert_sha256,
            &fake_key().spki_sha256,
        ] {
            assert!(!text.contains(full.as_str()), "{text}");
        }
        assert_eq!(sessions.opened(), 2);
        assert_eq!(check_module.await.unwrap(), b"");
        assert_eq!(setup_module.await.unwrap(), b"", "0 bytes on connection 2");
    }

    #[tokio::test]
    async fn changed_key_is_refused_even_if_only_the_spki_differs() {
        let mut other = fake_key();
        other.spki_sha256 = "44".repeat(32);
        let (first, _) = session(fake_key(), check_script);
        let (second, setup_module) =
            session(other, |mut m| async move { rest_of(&mut m.stream).await });
        let sessions = Sessions::new(vec![first, second]);
        let err = provision_with(
            &|| sessions.connect(),
            &provision_request(false),
            &trusting(),
            yes,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("module changed"), "{err}");
        assert_eq!(setup_module.await.unwrap(), b"");
    }

    #[tokio::test]
    async fn changed_uuid_on_the_second_connection_is_refused() {
        let (first, check_module) = session(fake_key(), check_script);
        let (second, setup_module) = session(fake_key(), |mut m| async move {
            m.expect("getDeviceInfo").await;
            let reply = fixture!("get_device_info_response").replace(FAKE_UUID, OTHER_UUID);
            m.write(reply.as_bytes()).await;
            rest_of(&mut m.stream).await
        });
        let sessions = Sessions::new(vec![first, second]);
        let err = provision_with(
            &|| sessions.connect(),
            &provision_request(false),
            &trusting(),
            yes,
        )
        .await
        .unwrap_err();
        assert!(!err.wifi_sent);
        assert!(matches!(err.error, ControlError::Device { .. }), "{err:?}");
        let text = err.to_string();
        assert_eq!(
            text,
            "Device returned an error: setup: refused: the module changed between the check and \
             the setup (uuid ffff… ≠ 0000…); the Wi-Fi password was not sent"
        );
        assert!(
            !text.contains(OTHER_UUID) && !text.contains(FAKE_UUID),
            "{text}"
        );
        assert_eq!(check_module.await.unwrap(), b"");
        assert_eq!(
            setup_module.await.unwrap(),
            b"",
            "no setCertInfo, no setApInfo"
        );
    }

    #[tokio::test]
    async fn second_connection_failure_sends_no_password() {
        let (first, _) = session(fake_key(), check_script);
        // No second session: the module is gone.
        let sessions = Sessions::new(vec![first]);
        let err = provision_with(
            &|| sessions.connect(),
            &provision_request(false),
            &trusting(),
            yes,
        )
        .await
        .unwrap_err();
        assert!(!err.wifi_sent);
        assert!(matches!(err.error, ControlError::Network { .. }), "{err:?}");
        assert_eq!(sessions.opened(), 2);
    }

    #[tokio::test]
    async fn only_a_check_from_check_module_is_provisioned() {
        let data = json(fixture!("get_device_info_response"))["data"].clone();
        let reported = SetupCheck {
            info: DeviceInfo::from_data(data, "").unwrap(),
            setup_key: fake_key(),
            key_status: KeyStatus::Changed,
            uuid_status: UuidStatus::Matches,
        };
        let accepted = SetupCheck {
            key_status: KeyStatus::Remembered,
            ..reported.clone()
        };
        assert!(accepted_by_check_module(&accepted).is_ok());
        let no_uuid = SetupCheck {
            info: DeviceInfo {
                uuid: None,
                ..accepted.info.clone()
            },
            ..accepted.clone()
        };
        let differs = SetupCheck {
            uuid_status: UuidStatus::Differs,
            ..accepted
        };
        for check in [reported, no_uuid, differs] {
            let sessions = Sessions::new(Vec::new());
            let err = confirmed_with(&|| sessions.connect(), &provision_request(false), &check)
                .await
                .unwrap_err();
            assert!(!err.wifi_sent);
            assert!(
                err.to_string().contains("not accepted by check_module"),
                "{err}"
            );
            assert_eq!(sessions.opened(), 0, "refused before connecting");
        }
    }

    #[tokio::test]
    async fn provision_stops_without_a_uuid() {
        let (first, module) = session(fake_key(), |mut m| async move {
            m.expect("getDeviceInfo").await;
            m.write(br#"{"type":"response","cmd":"getDeviceInfo","data":{"modelName":"RAC_000000_WW"}}"#)
                .await;
            // Nothing else may arrive: the client closes instead.
            rest_of(&mut m.stream).await
        });
        let sessions = Sessions::new(vec![first]);
        let err = provision_with(
            &|| sessions.connect(),
            &provision_request(false),
            &trusting(),
            never,
        )
        .await
        .unwrap_err();
        assert!(matches!(err.error, ControlError::Device { .. }), "{err:?}");
        assert!(err.to_string().contains("no uuid"), "{err}");
        assert!(!err.wifi_sent);
        assert_eq!(module.await.unwrap(), b"", "sent after a missing uuid");
        assert_eq!(sessions.opened(), 1);
    }

    /// A first setup that the hook confirms (saving the uuid it saw); the
    /// second module answers up to `setCertInfo`, then runs `rest`.
    async fn run_until_wifi<F, Fut>(
        rest: F,
        timeout: Duration,
    ) -> (
        std::result::Result<Provisioned, ProvisionError>,
        Option<String>,
    )
    where
        F: FnOnce(MockModule) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()> + Send,
    {
        let (first, check_module) = session(fake_key(), check_script);
        let (second, setup_module) = session(fake_key(), |mut m| async move {
            setup_until_wifi(&mut m).await;
            rest(m).await;
        });
        let mut sessions = Sessions::new(vec![first, second]);
        sessions.response_timeout = timeout;
        let mut saved = None;
        let result = provision_with(
            &|| sessions.connect(),
            &provision_request(false),
            &trusting(),
            |check: SetupCheck| {
                saved = check.info.uuid.clone();
                std::future::ready(Ok(true))
            },
        )
        .await;
        assert_eq!(check_module.await.unwrap(), b"");
        setup_module.await.unwrap();
        (result, saved)
    }

    #[tokio::test]
    async fn module_closing_after_release_dev_is_released_without_reply() {
        let (result, saved) = run_until_wifi(
            |mut m| async move {
                m.expect("setApInfo").await;
                m.respond("setApInfo").await;
                m.expect("releaseDev").await;
                // Drops its hotspot: the connection closes, no reply.
                drop(m);
            },
            Duration::from_secs(5),
        )
        .await;
        let done = result.unwrap();
        assert_eq!(saved.as_deref(), Some(FAKE_UUID), "uuid saved first");
        assert_eq!(done.check.info.uuid.as_deref(), Some(FAKE_UUID));
        assert_eq!(
            done.release,
            Release::NoReply {
                reason: "Network error: setup: module closed the connection".to_owned()
            }
        );
    }

    #[tokio::test]
    async fn module_closing_after_set_ap_info_is_released_without_reply() {
        let (result, saved) = run_until_wifi(
            |mut m| async move {
                m.expect("setApInfo").await;
                drop(m);
            },
            Duration::from_secs(5),
        )
        .await;
        let done = result.unwrap();
        assert_eq!(saved.as_deref(), Some(FAKE_UUID));
        assert_eq!(
            done.release,
            Release::NoReply {
                reason: "Network error: setup: module closed the connection".to_owned()
            }
        );
    }

    #[tokio::test]
    async fn quiet_module_after_set_ap_info_still_gets_release_dev() {
        let (result, _) = run_until_wifi(
            |mut m| async move {
                m.expect("setApInfo").await;
                // No reply in time, but releaseDev still arrives.
                m.expect("releaseDev").await;
                m.respond("releaseDev").await;
            },
            Duration::from_millis(200),
        )
        .await;
        assert_eq!(
            result.unwrap().release,
            Release::NoReply {
                reason: "Network error: setup: no setApInfo response in time".to_owned()
            }
        );
    }

    #[tokio::test]
    async fn refused_set_ap_info_stops_before_release_dev() {
        let (result, saved) = run_until_wifi(
            |mut m| async move {
                m.expect("setApInfo").await;
                m.write(br#"{"type":"response","cmd":"setApInfo","data":{"result":"FAIL"}}"#)
                    .await;
                assert_eq!(rest_of(&mut m.stream).await, b"", "sent after a refusal");
            },
            Duration::from_secs(5),
        )
        .await;
        let err = result.unwrap_err();
        assert_eq!(saved.as_deref(), Some(FAKE_UUID));
        // The password was written before the refusal.
        assert!(err.wifi_sent);
        assert!(matches!(err.error, ControlError::Device { .. }), "{err:?}");
        assert_eq!(
            err.to_string(),
            "Device returned an error: setup: the module refused setApInfo (result=FAIL; \
             frame keys [cmd, data, type], data keys [result], result=FAIL)"
        );
        // `?` turns it into the plain error.
        let plain: ControlError = err.into();
        assert!(matches!(plain, ControlError::Device { .. }));
    }

    #[tokio::test]
    async fn failing_callback_stops_before_set_cert_info() {
        let (first, module) = session(fake_key(), check_script);
        let sessions = Sessions::new(vec![first]);
        let err = provision_with(
            &|| sessions.connect(),
            &provision_request(false),
            &trusting(),
            |_| std::future::ready(Err(ControlError::invalid("disk full"))),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("disk full"), "{err}");
        assert!(!err.wifi_sent);
        assert_eq!(module.await.unwrap(), b"", "sent after the callback failed");
        assert_eq!(sessions.opened(), 1, "no second connection");
    }

    #[test]
    fn refusal_reads_status_fields() {
        let refused = |text: &str| {
            let Value::Object(obj) = json(text) else {
                unreachable!()
            };
            refusal(&obj)
        };
        for ok in [
            "{}",
            r#"{"result":"OK"}"#,
            r#"{"result":"success","code":0}"#,
            r#"{"result":0,"errorCode":"0000"}"#,
            r#"{"result":"","code":"0"}"#,
            r#"{"result":true,"code":{"a":1}}"#,
        ] {
            assert_eq!(refused(ok), None, "{ok}");
        }
        assert_eq!(refused(r#"{"result":"NG"}"#).as_deref(), Some("result=NG"));
        assert_eq!(
            refused(r#"{"result":"OK","code":-3}"#).as_deref(),
            Some("code=-3")
        );
        assert_eq!(
            refused(r#"{"errorCode":"0105"}"#).as_deref(),
            Some("errorCode=0105")
        );
        assert_eq!(
            refused(r#"{"result":false}"#).as_deref(),
            Some("result=false")
        );
    }

    #[test]
    fn otp_is_fresh_hex() {
        let a = random_otp().unwrap();
        let b = random_otp().unwrap();
        assert_eq!(a.expose().len(), 2 * OTP_BYTES);
        assert!(a.expose().bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a.expose(), b.expose());
    }

    #[test]
    fn provision_request_debug_hides_ssid_and_password() {
        let out = format!("{:?}", provision_request(false));
        assert!(out.contains("https://controlz.test:443"), "{out}");
        assert!(
            !out.contains(FAKE_SSID) && !out.contains(FAKE_PASSWORD),
            "{out}"
        );
    }

    #[tokio::test]
    async fn closed_connection_is_a_network_error() {
        let (client_end, module_end) = tokio::io::duplex(1024);
        drop(module_end);
        let mut client = SetupClient::new(client_end);
        assert!(matches!(
            client.set_device_init().await,
            Err(ControlError::Network { .. })
        ));
    }

    #[tokio::test]
    async fn silent_module_times_out() {
        let (client_end, _module_end) = tokio::io::duplex(1024);
        let mut client = SetupClient::new(client_end);
        client.response_timeout = Duration::from_millis(50);
        let err = client.set_device_init().await.unwrap_err();
        assert!(err.to_string().contains("in time"), "{err}");
    }

    #[tokio::test]
    async fn frame_without_cmd_is_skipped_and_reported_on_timeout() {
        let (client_end, module_end) = tokio::io::duplex(1024);
        let module = tokio::spawn(async move {
            let mut m = MockModule {
                stream: module_end,
                splitter: FrameSplitter::default(),
            };
            m.expect("setDeviceInit").await;
            m.write(br#"{"type":"response","result":"FAIL"}"#).await;
            m.respond("setDeviceInit").await;
            m.expect("releaseDev").await;
            m.write(br#"{"type":"response","code":500}"#).await;
            m
        });
        let mut client = SetupClient::new(client_end);
        client.response_timeout = Duration::from_millis(200);
        client.set_device_init().await.unwrap();
        let err = client.release_dev().await.unwrap_err();
        assert!(matches!(err, ControlError::Network { .. }), "{err:?}");
        assert!(
            err.to_string()
                .contains("no releaseDev response in time; last frame without cmd had keys [code, type], code=500"),
            "{err}"
        );
        drop(module.await.unwrap());
    }

    /// A stream whose `shutdown` never completes, like a TLS `close_notify`
    /// stuck behind a full send buffer.
    struct StuckShutdown(DuplexStream);

    impl AsyncRead for StuckShutdown {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for StuckShutdown {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }

    #[tokio::test]
    async fn stuck_shutdown_is_bounded() {
        let (client_end, _module_end) = tokio::io::duplex(1024);
        let mut client = SetupClient::new(StuckShutdown(client_end));
        client.shutdown_timeout = Duration::from_millis(50);
        tokio::time::timeout(Duration::from_secs(5), client.shutdown())
            .await
            .expect("shutdown must give up on its own");
    }

    #[test]
    fn shutdown_timeout_is_one_second() {
        let (client_end, _module_end) = tokio::io::duplex(8);
        let client = SetupClient::new(client_end);
        assert_eq!(client.shutdown_timeout, Duration::from_secs(1));
    }

    #[tokio::test]
    async fn read_device_info_over_tls() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = tls::server_acceptor(FIXTURE.server.cert(), FIXTURE.server.key()).unwrap();
        let module = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = tls::accept(&acceptor, tcp).await.unwrap();
            let mut splitter = FrameSplitter::default();
            let mut chunk = [0u8; 4096];
            let request = loop {
                if let Some(v) = splitter.next_frame().unwrap() {
                    break v;
                }
                let n = tls.read(&mut chunk).await.unwrap();
                splitter.push(&chunk[..n]);
            };
            tls.write_all(fixture!("get_device_info_response").as_bytes())
                .await
                .unwrap();
            tls.flush().await.unwrap();
            request
        });
        // A key and uuid that differ from the remembered ones: reported, not
        // refused.
        let trust = ModuleTrust {
            remembered: Some(remembered(OTHER_UUID, Some(&"33".repeat(32)))),
            ..trusting()
        };
        let check = read_device_info("127.0.0.1", port, false, &trust)
            .await
            .unwrap();
        assert_eq!(check.info.model_name, "RAC_000000_WW");
        assert_eq!(check.key_status, KeyStatus::Changed);
        assert_eq!(check.uuid_status, UuidStatus::Differs);
        assert_eq!(
            check.setup_key,
            tls::cert_fingerprints(FIXTURE.server.cert()).unwrap()
        );
        let request = module.await.unwrap();
        assert_eq!(request["cmd"], "getDeviceInfo");
        let data = request["data"].as_object().unwrap();
        assert_eq!(data["constantConnect"], "Y");
        assert!(!data.contains_key("apiServer") && !data.contains_key("mqttServer"));
        assert!(
            data["publicKey"]
                .as_str()
                .unwrap()
                .starts_with("-----BEGIN PUBLIC KEY-----")
        );
    }

    // ---- Setup authentication (B2) ----

    #[test]
    fn bundled_setup_keys_ship_empty() {
        let bundled = KnownSetupKeys::bundled().expect("lg_setup_keys.toml parses");
        assert_eq!(bundled.keys(), &[], "no setup key ships with controlz");
        assert_eq!(bundled, KnownSetupKeys::default());
        assert_eq!(ModuleTrust::new(None).unwrap().known, bundled);
        // The format header stays, with the rule for adding an entry.
        assert!(BUNDLED_SETUP_KEYS.contains("ships EMPTY"));
        assert!(BUNDLED_SETUP_KEYS.contains("Adding an entry:"));
        assert!(!BUNDLED_SETUP_KEYS.contains("[[key]]"));
        // An empty file and a header-only file parse to an empty list.
        assert_eq!(
            KnownSetupKeys::parse("").unwrap(),
            KnownSetupKeys::default()
        );
        assert_eq!(
            KnownSetupKeys::parse("# only a comment\n\n# another\n").unwrap(),
            KnownSetupKeys::default()
        );
    }

    #[test]
    fn setup_key_file_rejects_bad_entries() {
        let entry = |kind: &str, sha: &str| {
            format!(
                "[[key]]\nkind = \"{kind}\"\nsha256 = \"{sha}\"\nfamily = \"f\"\n\
                 source = \"s\"\nadded = \"2026-01-01\"\n"
            )
        };
        let good = "ab".repeat(32);
        assert!(KnownSetupKeys::parse(&entry("cert-sha256", &good)).is_ok());
        assert!(KnownSetupKeys::parse(&entry("spki-sha256", &good)).is_ok());
        let colons = vec!["ab"; 32].join(":");
        for bad in [
            entry("cert-sha256", &good.to_uppercase()),
            entry("cert-sha256", &colons),
            entry("cert-sha256", &good[..62]),
            entry("cert-sha512", &good),
            format!("{}extra = 1\n", entry("cert-sha256", &good)),
            [entry("cert-sha256", &good), entry("cert-sha256", &good)].concat(),
            "[[key]]\nkind = \"cert-sha256\"\n".to_owned(),
            "unknown = 1\n".to_owned(),
        ] {
            assert!(KnownSetupKeys::parse(&bad).is_err(), "{bad}");
        }
        // The same hash under both kinds is two different entries.
        let both = [entry("cert-sha256", &good), entry("spki-sha256", &good)].concat();
        assert_eq!(KnownSetupKeys::parse(&both).unwrap().keys().len(), 2);
    }

    #[test]
    fn listed_keys_match_by_kind() {
        let key = fake_key();
        let spki = KnownSetupKeys::parse(&format!(
            "[[key]]\nkind = \"spki-sha256\"\nsha256 = \"{}\"\nfamily = \"F\"\n\
             source = \"s\"\nadded = \"2026-01-01\"\n",
            key.spki_sha256
        ))
        .unwrap();
        assert_eq!(spki.find(&key).map(|k| k.family.as_str()), Some("F"));
        assert!(known(&key.spki_sha256).find(&key).is_none(), "cert kind");
        assert!(known(&key.cert_sha256).find(&key).is_some());
        assert!(KnownSetupKeys::default().find(&key).is_none());

        // Listed is shown by --info-only for a key not remembered yet...
        let listed = ModuleTrust {
            known: known(&key.cert_sha256),
            ..trusting()
        };
        assert_eq!(
            classify_key(&listed, &key),
            KeyStatus::Listed {
                family: "Fake family".to_owned()
            }
        );
        // ...but a full setup still treats it as a first trust.
        assert_eq!(check_key(&listed, &key).unwrap(), FIRST);
        let unattended = ModuleTrust {
            unattended: true,
            ..listed
        };
        assert!(check_key(&unattended, &key).is_err());
    }

    #[test]
    fn check_key_policy() {
        let key = fake_key();
        let other = "33".repeat(32);

        // Nothing remembered: a first trust, never refused interactively.
        assert_eq!(check_key(&trusting(), &key).unwrap(), FIRST);
        assert_eq!(classify_key(&trusting(), &key), KeyStatus::NotRemembered);
        // Remembered before B2 (uuid only): the key is a first trust too.
        let uuid_only = ModuleTrust {
            remembered: Some(remembered(FAKE_UUID, None)),
            ..trusting()
        };
        assert_eq!(check_key(&uuid_only, &key).unwrap(), FIRST);
        // The remembered key (any case in the config).
        for stored in [key.cert_sha256.clone(), key.cert_sha256.to_uppercase()] {
            let same = ModuleTrust {
                remembered: Some(remembered(FAKE_UUID, Some(&stored))),
                ..trusting()
            };
            assert_eq!(check_key(&same, &key).unwrap(), KeyStatus::Remembered);
            assert_eq!(classify_key(&same, &key), KeyStatus::Remembered);
        }

        // A key that differs from the remembered one: refused without
        // --new-device, even if it is listed.
        for listed in [false, true] {
            let changed = ModuleTrust {
                known: if listed {
                    known(&key.cert_sha256)
                } else {
                    KnownSetupKeys::default()
                },
                remembered: Some(remembered(FAKE_UUID, Some(&other))),
                ..trusting()
            };
            let err = check_key(&changed, &key).unwrap_err();
            assert!(matches!(err, ControlError::Device { .. }), "{err:?}");
            let text = err.to_string();
            assert!(text.contains("--new-device"), "{text}");
            assert!(text.contains("nothing was sent"), "{text}");
            // Both keys as 16-hex prefixes, never in full.
            assert!(
                text.contains("(cert sha256 1111111111111111…) differs")
                    && text.contains("remembered for this AC (3333333333333333…)"),
                "{text}"
            );
            assert!(
                !text.contains(&other) && !text.contains(&key.cert_sha256),
                "{text}"
            );
            assert_eq!(classify_key(&changed, &key), KeyStatus::Changed);
            // With --new-device, the new key is a first trust (new device).
            let new_device = ModuleTrust {
                new_device: true,
                ..changed
            };
            assert_eq!(
                check_key(&new_device, &key).unwrap(),
                KeyStatus::FirstTrust { new_device: true }
            );
        }
        // --new-device with nothing remembered is just a first setup.
        let nothing = ModuleTrust {
            new_device: true,
            ..trusting()
        };
        assert_eq!(check_key(&nothing, &key).unwrap(), FIRST);

        // --yes (unattended): only the remembered key passes.
        let unattended = |remembered: Option<RememberedModule>, new_device: bool| ModuleTrust {
            remembered,
            new_device,
            unattended: true,
            ..trusting()
        };
        assert_eq!(
            check_key(
                &unattended(Some(remembered(FAKE_UUID, Some(&key.cert_sha256))), false),
                &key
            )
            .unwrap(),
            KeyStatus::Remembered
        );
        for (trust, expect) in [
            (unattended(None, false), "first setup"),
            (
                unattended(Some(remembered(FAKE_UUID, None)), false),
                "first setup",
            ),
            (
                unattended(Some(remembered(FAKE_UUID, Some(&key.cert_sha256))), true),
                "new device",
            ),
        ] {
            let err = check_key(&trust, &key).unwrap_err();
            assert!(matches!(err, ControlError::Invalid { .. }), "{err:?}");
            let text = err.to_string();
            assert!(text.contains(expect), "{text}");
            assert!(text.contains("--yes can't confirm"), "{text}");
            assert!(text.contains("nothing was sent"), "{text}");
        }
        // A changed key with --yes is still the plain refusal.
        let text = check_key(
            &unattended(Some(remembered(FAKE_UUID, Some(&other))), false),
            &key,
        )
        .unwrap_err()
        .to_string();
        assert!(text.contains("--new-device"), "{text}");
    }

    #[test]
    fn check_uuid_policy() {
        assert_eq!(
            check_uuid(&trusting(), Some(FAKE_UUID)).unwrap(),
            UuidStatus::FirstSetup
        );
        let known_ac = ModuleTrust {
            remembered: Some(remembered(FAKE_UUID, None)),
            ..trusting()
        };
        assert_eq!(
            check_uuid(&known_ac, Some(FAKE_UUID)).unwrap(),
            UuidStatus::Matches
        );
        let err = check_uuid(&known_ac, Some(OTHER_UUID)).unwrap_err();
        let text = err.to_string();
        assert!(matches!(err, ControlError::Device { .. }), "{err:?}");
        assert!(text.contains("--new-device"), "{text}");
        assert!(text.contains("the Wi-Fi password was not sent"), "{text}");
        assert!(text.contains("ffff…") && text.contains("0000…"), "{text}");
        assert!(
            !text.contains(OTHER_UUID) && !text.contains(FAKE_UUID),
            "{text}"
        );
        let new_device = ModuleTrust {
            new_device: true,
            ..known_ac
        };
        assert_eq!(
            check_uuid(&new_device, Some(OTHER_UUID)).unwrap(),
            UuidStatus::NewDevice
        );
        assert_eq!(
            check_uuid(&new_device, Some(FAKE_UUID)).unwrap(),
            UuidStatus::Matches
        );
        for missing in [None, Some("")] {
            assert!(check_uuid(&new_device, missing).is_err());
            assert_eq!(classify_uuid(&new_device, missing), UuidStatus::Missing);
        }
    }

    #[test]
    fn uuid_mask_and_remembered_debug_hide_the_uuid() {
        assert_eq!(mask_uuid(FAKE_UUID), "0000…");
        assert_eq!(mask_uuid("ab"), "ab…");
        let out = format!("{:?}", remembered(FAKE_UUID, Some("ab")));
        assert!(!out.contains(FAKE_UUID), "{out}");
    }

    #[test]
    fn to_remember_records_the_uuid_and_key() {
        let data = json(fixture!("get_device_info_response"))["data"].clone();
        let mut check = SetupCheck {
            info: DeviceInfo::from_data(data, "").unwrap(),
            setup_key: fake_key(),
            key_status: FIRST,
            uuid_status: UuidStatus::FirstSetup,
        };
        assert_eq!(
            check.to_remember(),
            Some(RememberedModule {
                uuid: FAKE_UUID.to_owned(),
                setup_key: Some(fake_key().cert_sha256),
            })
        );
        check.info.uuid = None;
        assert_eq!(check.to_remember(), None);
    }

    #[test]
    fn mac_tail_is_the_last_four_of_a_mac_shaped_uuid() {
        // Fake uuids; the last 12 characters stand for the MAC.
        assert_eq!(
            mac_tail("00000000-0000-0000-0000-0000feed7f3a").as_deref(),
            Some("7F3A")
        );
        assert_eq!(
            mac_tail("00000000-0000-0000-0000-00000000C0DE").as_deref(),
            Some("C0DE")
        );
        assert_eq!(mac_tail("abcdef012345").as_deref(), Some("2345"));
        assert_eq!(mac_tail(FAKE_UUID).as_deref(), Some("0000"));
        for no_mac in [
            "",
            "7f3a",
            "abcdef01234",                          // 11 hex
            "00000000-0000-0000-0000-0000feed7f3g", // not hex
            "00000000-0000-0000-0000-00000-ed7f3a", // a dash inside the 12
            "00000000-0000-0000-0000-0000feed7f3a ",
            "00000000-0000-0000-0000-0000feed7f3é",
        ] {
            assert_eq!(mac_tail(no_mac), None, "{no_mac:?}");
        }
    }

    /// Reads whatever the client still sends until it closes.
    async fn rest_of<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
        let mut rest = Vec::new();
        let mut chunk = [0_u8; 512];
        // A TLS peer may end with an error instead of close_notify.
        while let Ok(n @ 1..) = stream.read(&mut chunk).await {
            rest.extend_from_slice(&chunk[..n]);
        }
        rest
    }

    #[tokio::test]
    async fn yes_on_a_first_setup_is_refused_before_any_byte() {
        let key = fake_key();
        for (remembered, new_device) in [
            (None, false),
            (Some(remembered(FAKE_UUID, None)), false),
            (Some(remembered(FAKE_UUID, Some(&key.cert_sha256))), true),
        ] {
            let (first, module) =
                session(
                    key.clone(),
                    |mut m| async move { rest_of(&mut m.stream).await },
                );
            let sessions = Sessions::new(vec![first]);
            let trust = ModuleTrust {
                remembered,
                new_device,
                unattended: true,
                ..trusting()
            };
            let err = provision_with(
                &|| sessions.connect(),
                &provision_request(true),
                &trust,
                never,
            )
            .await
            .unwrap_err();
            assert!(err.to_string().contains("--yes can't confirm"), "{err}");
            assert!(!err.wifi_sent);
            assert_eq!(module.await.unwrap(), b"", "nothing sent");
            assert_eq!(sessions.opened(), 1);
        }
    }

    #[tokio::test]
    async fn another_uuid_is_refused_before_the_password() {
        let (first, module) = session(fake_key(), check_script);
        let sessions = Sessions::new(vec![first]);
        let trust = ModuleTrust {
            remembered: Some(remembered(OTHER_UUID, Some(&fake_key().cert_sha256))),
            ..trusting()
        };
        let err = provision_with(
            &|| sessions.connect(),
            &provision_request(false),
            &trust,
            never,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("--new-device"), "{err}");
        assert_eq!(module.await.unwrap(), b"", "no setCertInfo, no setApInfo");
        assert_eq!(sessions.opened(), 1);
    }

    #[test]
    fn remembered_key_is_not_carried_to_a_new_device() {
        assert_eq!(
            key_for_uuid(KeyStatus::Remembered, UuidStatus::NewDevice),
            KeyStatus::FirstTrust { new_device: true }
        );
        // The same AC keeps its remembered key; other statuses pass through.
        for (status, uuid) in [
            (KeyStatus::Remembered, UuidStatus::Matches),
            (FIRST, UuidStatus::FirstSetup),
            (FIRST, UuidStatus::Matches),
            (
                KeyStatus::FirstTrust { new_device: true },
                UuidStatus::NewDevice,
            ),
            (
                KeyStatus::FirstTrust { new_device: true },
                UuidStatus::Matches,
            ),
        ] {
            assert_eq!(key_for_uuid(status.clone(), uuid), status, "{uuid:?}");
        }
    }

    #[tokio::test]
    async fn new_device_with_the_old_key_is_a_first_trust() {
        // The remembered AC is OTHER_UUID with the fake key; the module
        // answers with FAKE_UUID and the same key.
        let carried = ModuleTrust {
            remembered: Some(remembered(OTHER_UUID, Some(&fake_key().cert_sha256))),
            new_device: true,
            ..trusting()
        };
        let (first, module) = session(fake_key(), check_script);
        let sessions = Sessions::new(vec![first]);
        let mut seen = None;
        provision_with(
            &|| sessions.connect(),
            &provision_request(false),
            &carried,
            |check: SetupCheck| {
                seen = Some(check);
                std::future::ready(Ok(false))
            },
        )
        .await
        .unwrap_err();
        let seen = seen.expect("the hook saw the module");
        assert_eq!(seen.key_status, KeyStatus::FirstTrust { new_device: true });
        assert_eq!(seen.uuid_status, UuidStatus::NewDevice);
        assert_eq!(
            seen.to_remember(),
            Some(remembered(FAKE_UUID, Some(&fake_key().cert_sha256)))
        );
        assert_eq!(module.await.unwrap(), b"", "declined: nothing more sent");
        assert_eq!(sessions.opened(), 1);
    }

    #[tokio::test]
    async fn declined_confirmation_sends_no_password() {
        let (first, module) = session(fake_key(), check_script);
        let sessions = Sessions::new(vec![first]);
        let mut seen = None;
        let err = provision_with(
            &|| sessions.connect(),
            &provision_request(false),
            &trusting(),
            |check: SetupCheck| {
                seen = Some(check);
                std::future::ready(Ok(false))
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err.error, ControlError::Invalid { .. }), "{err:?}");
        assert!(!err.wifi_sent);
        assert_eq!(
            err.to_string(),
            "Invalid input: setup: not confirmed; the Wi-Fi password was not sent"
        );
        let seen = seen.expect("the hook saw the module");
        assert_eq!(seen.info.model_name, "RAC_000000_WW");
        assert_eq!(seen.uuid_status, UuidStatus::FirstSetup);
        assert_eq!(seen.setup_key, fake_key());
        assert_eq!(module.await.unwrap(), b"", "nothing after getDeviceInfo");
        assert_eq!(sessions.opened(), 1, "no second connection");
    }

    #[tokio::test]
    async fn unanswered_confirmation_times_out_without_the_password() {
        let (first, module) = session(fake_key(), check_script);
        let sessions = Sessions::new(vec![first]);
        let trust = ModuleTrust {
            confirm_timeout: Duration::from_millis(100),
            ..trusting()
        };
        let err = provision_with(
            &|| sessions.connect(),
            &provision_request(false),
            &trust,
            |_| std::future::pending(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err.error, ControlError::Invalid { .. }), "{err:?}");
        assert!(!err.wifi_sent);
        assert_eq!(
            err.to_string(),
            "Invalid input: setup: no confirmation within 0 s; the Wi-Fi password was not sent"
        );
        assert_eq!(module.await.unwrap(), b"");
        assert_eq!(sessions.opened(), 1, "no second connection");
    }

    /// What [`tls_module`] serves.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Serves {
        /// One connection; answers nothing.
        Nothing,
        /// One connection; answers `getDeviceInfo`.
        Check,
        /// The check, then the whole setup on a second connection.
        Setup,
    }

    async fn accept_module(
        listener: &tokio::net::TcpListener,
        acceptor: &openssl::ssl::SslAcceptor,
    ) -> MockModule<tokio_openssl::SslStream<TcpStream>> {
        let (tcp, _) = listener.accept().await.unwrap();
        MockModule {
            stream: tls::accept(acceptor, tcp).await.unwrap(),
            splitter: FrameSplitter::default(),
        }
    }

    /// A TLS module on loopback presenting `identity`'s certificate (a
    /// generated test certificate); returns everything it received on the
    /// first connection (the requests it parsed, re-encoded, then the rest).
    async fn tls_module(
        identity: &crate::ac::pki::Identity,
        serves: Serves,
    ) -> (u16, tokio::task::JoinHandle<Vec<u8>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = tls::server_acceptor(identity.cert(), identity.key()).unwrap();
        let module = tokio::spawn(async move {
            let mut m = accept_module(&listener, &acceptor).await;
            if serves == Serves::Nothing {
                return rest_of(&mut m.stream).await;
            }
            let info = m.expect("getDeviceInfo").await;
            m.write(fixture!("get_device_info_response").as_bytes())
                .await;
            let mut received = serde_json::to_vec(&info).unwrap();
            received.extend(rest_of(&mut m.stream).await);
            if serves == Serves::Check {
                return received;
            }
            let mut m = accept_module(&listener, &acceptor).await;
            m.expect("getDeviceInfo").await;
            m.write(fixture!("get_device_info_response").as_bytes())
                .await;
            for cmd in ["setCertInfo", "setApInfo", "releaseDev"] {
                m.expect(cmd).await;
                m.respond(cmd).await;
            }
            received
        });
        (port, module)
    }

    #[tokio::test]
    async fn setup_keys_never_appear_in_full() {
        let logs = LogBuffer::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let first = tls::cert_fingerprints(FOREIGN_CA.cert()).unwrap();
        let second = tls::cert_fingerprints(FIXTURE.server.cert()).unwrap();
        // A first setup, confirmed and remembered.
        let (port, module) = tls_module(FOREIGN_CA.identity(), Serves::Setup).await;
        let trust = ModuleTrust::new(None).unwrap();
        let done = provision("127.0.0.1", port, &provision_request(false), &trust, yes)
            .await
            .unwrap();
        module.await.unwrap();
        let mut cfg = crate::Config::default();
        cfg.remember_module(&done.check.to_remember().unwrap())
            .unwrap();
        // Another key for the remembered AC, also listed: refused.
        let listed = ModuleTrust {
            known: known(&second.cert_sha256),
            ..ModuleTrust::new(cfg.remembered_module()).unwrap()
        };
        let (port, module) = tls_module(&FIXTURE.server, Serves::Nothing).await;
        let refused = provision("127.0.0.1", port, &provision_request(false), &listed, never)
            .await
            .unwrap_err();
        module.await.unwrap();
        // The module changes its key between the check and the setup.
        let (check_session, _) = session(first.clone(), check_script);
        let (setup_session, _) = session(second.clone(), |mut m| async move {
            rest_of(&mut m.stream).await
        });
        let sessions = Sessions::new(vec![check_session, setup_session]);
        let changed = provision_with(
            &|| sessions.connect(),
            &provision_request(false),
            &trusting(),
            yes,
        )
        .await
        .unwrap_err();
        // Bad list entries name the key in their errors.
        let entry = |sha: &str| {
            format!(
                "[[key]]\nkind = \"cert-sha256\"\nsha256 = \"{sha}\"\nfamily = \"f\"\n\
                 source = \"s\"\nadded = \"2026-01-01\"\n"
            )
        };
        let twice = KnownSetupKeys::parse(&entry(&first.cert_sha256).repeat(2)).unwrap_err();
        let upper = KnownSetupKeys::parse(&entry(&first.cert_sha256.to_uppercase())).unwrap_err();
        assert!(twice.to_string().contains("listed twice"), "{twice}");

        let logged = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        let texts = [
            refused.to_string(),
            format!("{refused:?}"),
            format!("{done:?}"),
            format!("{:?}", done.check),
            format!("{:?}", done.check.to_remember()),
            format!("{listed:?}"),
            format!("{cfg:?}"),
            twice.to_string(),
            format!("{upper:?}"),
            changed.to_string(),
            format!("{changed:?}"),
            logged,
        ];
        for key in [&first, &second] {
            for hex in [&key.cert_sha256, &key.spki_sha256] {
                for text in &texts {
                    assert!(!text.contains(hex.as_str()), "{hex} in {text}");
                    assert!(!text.contains(&hex.to_uppercase()), "{hex} in {text}");
                }
            }
        }
        // The prefixes are there to compare.
        for (i, text) in [(0, &texts[0]), (9, &texts[9])] {
            assert!(
                text.contains(&short_sha256(&second.cert_sha256))
                    && text.contains(&short_sha256(&first.cert_sha256)),
                "{i}: {text}"
            );
        }
        assert!(
            texts[4].contains(&short_sha256(&first.cert_sha256)),
            "{}",
            texts[4]
        );
    }

    #[tokio::test]
    async fn self_signed_first_setup_is_confirmed_remembered_then_required() {
        let self_signed = tls::cert_fingerprints(FOREIGN_CA.cert()).unwrap();
        let bundled = ModuleTrust::new(None).unwrap();
        let unattended = ModuleTrust {
            unattended: true,
            ..bundled.clone()
        };

        // 1. --yes on a first setup: refused, nothing sent after the handshake.
        let (port, module) = tls_module(FOREIGN_CA.identity(), Serves::Nothing).await;
        let err = provision(
            "127.0.0.1",
            port,
            &provision_request(false),
            &unattended,
            never,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("--yes can't confirm"), "{err}");
        assert_eq!(
            module.await.unwrap(),
            b"",
            "nothing sent before a person confirms"
        );

        // 2. Interactive first setup: the hook sees a first trust and confirms.
        let (port, module) = tls_module(FOREIGN_CA.identity(), Serves::Setup).await;
        let done = provision("127.0.0.1", port, &provision_request(false), &bundled, yes)
            .await
            .unwrap();
        module.await.unwrap();
        assert_eq!(done.check.key_status, FIRST);
        assert_eq!(done.check.uuid_status, UuidStatus::FirstSetup);
        assert_eq!(done.check.setup_key, self_signed);

        // 3. Remembered in the config, the next setup passes even with --yes.
        let mut cfg = crate::Config::default();
        cfg.remember_module(&done.check.to_remember().unwrap())
            .unwrap();
        let remembered = cfg.remembered_module().unwrap();
        assert_eq!(
            remembered.setup_key.as_deref(),
            Some(self_signed.cert_sha256.as_str())
        );
        let (port, module) = tls_module(FOREIGN_CA.identity(), Serves::Setup).await;
        let next = ModuleTrust {
            unattended: true,
            ..ModuleTrust::new(Some(remembered.clone())).unwrap()
        };
        let again = provision("127.0.0.1", port, &provision_request(false), &next, yes)
            .await
            .unwrap();
        module.await.unwrap();
        assert_eq!(again.check.key_status, KeyStatus::Remembered);
        assert_eq!(again.check.uuid_status, UuidStatus::Matches);

        // 4. Another self-signed key for the remembered AC: refused before any
        // byte without --new-device, interactive or not.
        for trust in [next.clone(), ModuleTrust::new(Some(remembered)).unwrap()] {
            let (port, module) = tls_module(&FIXTURE.server, Serves::Nothing).await;
            let err = provision("127.0.0.1", port, &provision_request(false), &trust, never)
                .await
                .unwrap_err();
            let text = err.to_string();
            assert!(text.contains("differs from the one remembered"), "{text}");
            assert!(text.contains("--new-device"), "{text}");
            assert_eq!(module.await.unwrap(), b"", "nothing sent to another key");
        }
    }

    #[tokio::test]
    async fn check_module_over_tls_closes_before_anything_provisions() {
        let (port, module) = tls_module(FOREIGN_CA.identity(), Serves::Check).await;
        let check = check_module("127.0.0.1", port, false, &trusting())
            .await
            .unwrap();
        let sent = module.await.unwrap();
        assert_eq!(check.key_status, FIRST);
        assert_eq!(check.uuid_status, UuidStatus::FirstSetup);
        // Exactly one request: getDeviceInfo without our servers.
        let mut splitter = FrameSplitter::default();
        splitter.push(&sent);
        let frames = std::iter::from_fn(|| splitter.next_frame().unwrap()).collect::<Vec<_>>();
        assert_eq!(frames.len(), 1, "{frames:?}");
        assert_eq!(
            with_fake_key(frames[0].clone()),
            json(fixture!("get_device_info"))
        );
    }
}
