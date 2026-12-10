//! `credentials.discover` (api.md): the AI credentials this machine's user has, read from where
//! the vendors' own tools keep them. Only reads; starts nothing but the login shell and, on
//! macOS, `security`. A source that cannot be read is skipped. No secret, and nothing read from
//! a file, is ever logged or put in an error.

use std::collections::{BTreeMap, HashSet};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde_json::Value as Json;

use crate::error::{Error, ErrorKind, Result};
use crate::protocol::{
    AwsKeys, CredentialSource, DiscoverParams, DiscoverResult, FoundCredential, Secret, Vendor,
};

/// The largest file read: anything bigger is not what it claims to be.
const MAX_FILE_BYTES: u64 = 256 * 1024;
/// The most a login shell or `security` may print.
const MAX_OUTPUT_BYTES: usize = 1 << 20;
/// How long the login shell may take to print its environment, and `security` to answer.
const PROGRAM_TIMEOUT: Duration = Duration::from_secs(10);
/// What the login shell prints before its environment, so that whatever its startup files print
/// stays out of it.
const SHELL_MARKER: &str = "\0HAPPY_ENV\0";
const CLAUDE_KEYCHAIN: &str = "Claude Code-credentials";

/// The variables that hold a credential, as the vendors' own tools read them.
const ENV_KEYS: [(&str, Vendor, Kind); 12] = [
    ("OPENAI_API_KEY", Vendor::Openai, Kind::ApiKey),
    ("ANTHROPIC_API_KEY", Vendor::Anthropic, Kind::ApiKey),
    ("XAI_API_KEY", Vendor::Grok, Kind::ApiKey),
    ("AWS_BEARER_TOKEN_BEDROCK", Vendor::Bedrock, Kind::ApiKey),
    (
        "CLAUDE_CODE_OAUTH_TOKEN",
        Vendor::ClaudeCode,
        Kind::OauthToken,
    ),
    ("OPENROUTER_API_KEY", Vendor::Openrouter, Kind::ApiKey),
    ("DEEPSEEK_API_KEY", Vendor::Deepseek, Kind::ApiKey),
    ("MISTRAL_API_KEY", Vendor::Mistral, Kind::ApiKey),
    ("GROQ_API_KEY", Vendor::Groq, Kind::ApiKey),
    ("TOGETHER_API_KEY", Vendor::Together, Kind::ApiKey),
    ("FIREWORKS_API_KEY", Vendor::Fireworks, Kind::ApiKey),
    ("MOONSHOT_API_KEY", Vendor::Moonshot, Kind::ApiKey),
];

/// The inline secrets a Happy Agent provider of each type holds. Every other field is a setting
/// or names a file or a variable.
const HAPPY_PROVIDER_SECRETS: [(&str, &str, Vendor, Kind); 5] = [
    (
        "claude",
        "oauth_token",
        Vendor::ClaudeCode,
        Kind::OauthToken,
    ),
    ("claude", "api_key", Vendor::Anthropic, Kind::ApiKey),
    ("codex", "api_key", Vendor::Openai, Kind::ApiKey),
    ("grok", "api_key", Vendor::Grok, Kind::ApiKey),
    ("bedrock", "bearer_token", Vendor::Bedrock, Kind::ApiKey),
];

/// The provider IDs whose type Happy Agent infers when none is written.
const HAPPY_PROVIDER_TYPES: [&str; 4] = ["claude", "codex", "grok", "bedrock"];

/// OpenAI-compatible providers Happy Agent adds under these IDs.
const HAPPY_COMPATIBLE: [(&str, Vendor); 7] = [
    ("openrouter", Vendor::Openrouter),
    ("deepseek", Vendor::Deepseek),
    ("mistral", Vendor::Mistral),
    ("groq", Vendor::Groq),
    ("together", Vendor::Together),
    ("fireworks", Vendor::Fireworks),
    ("moonshot", Vendor::Moonshot),
];

/// The kinds a plain string secret can be.
#[derive(Clone, Copy)]
enum Kind {
    ApiKey,
    OauthToken,
}

impl Kind {
    fn secret(self, value: String) -> Secret {
        match self {
            Kind::ApiKey => Secret::ApiKey(value),
            Kind::OauthToken => Secret::OauthToken(value),
        }
    }
}

/// Discovers the credentials of the user the supervisor runs as. Blocking work runs on a
/// blocking thread.
pub async fn discover(params: DiscoverParams) -> Result<DiscoverResult> {
    tokio::task::spawn_blocking(move || {
        let machine = Machine::current()?;
        let shell = if params.login_shell {
            login_shell_env(&machine.env)
        } else {
            None
        };
        let credentials = scan(&machine, shell.as_ref(), &claude_keychain);
        Ok(DiscoverResult { credentials })
    })
    .await
    .map_err(|err| Error::new(ErrorKind::Io, format!("credential discovery failed: {err}")))?
}

/// What the scan reads besides files: the home directory, the supervisor's environment, and
/// whether this is a Mac.
pub(crate) struct Machine {
    home: PathBuf,
    env: BTreeMap<String, String>,
    macos: bool,
}

impl Machine {
    fn current() -> Result<Machine> {
        let env: BTreeMap<String, String> = std::env::vars().collect();
        let home = ["HOME", "USERPROFILE"]
            .iter()
            .find_map(|name| env.get(*name).filter(|home| !home.is_empty()))
            .map(PathBuf::from)
            .ok_or_else(|| Error::new(ErrorKind::Io, "no home directory: HOME is not set"))?;
        Ok(Machine {
            home,
            env,
            macos: cfg!(target_os = "macos"),
        })
    }

    fn var(&self, name: &str) -> Option<String> {
        string_of(self.env.get(name).map(String::as_str))
    }
}

/// Every credential found, the first of each vendor and secret, in api.md's order.
/// `keychain` reads Claude Code's keychain item on macOS.
pub(crate) fn scan(
    machine: &Machine,
    shell: Option<&BTreeMap<String, String>>,
    keychain: &dyn Fn() -> Option<String>,
) -> Vec<FoundCredential> {
    let mut found = Found::default();
    let home = &machine.home;

    let environments = std::iter::once((&machine.env, false))
        .chain(shell.map(|shell| (shell, true)))
        .collect::<Vec<_>>();
    for (env, login_shell) in environments {
        let source = |name: &str| match login_shell {
            true => CredentialSource::LoginShell { name: name.into() },
            false => CredentialSource::Env { name: name.into() },
        };
        let var = |name: &str| string_of(env.get(name).map(String::as_str));
        for (name, vendor, kind) in ENV_KEYS {
            if let Some(value) = var(name) {
                found.add(vendor, kind.secret(value), name.into(), None, source(name));
            }
        }
        if let (Some(access_key_id), Some(secret_access_key)) =
            (var("AWS_ACCESS_KEY_ID"), var("AWS_SECRET_ACCESS_KEY"))
        {
            let keys = AwsKeys {
                access_key_id,
                secret_access_key,
                session_token: var("AWS_SESSION_TOKEN"),
                region: var("AWS_REGION").or_else(|| var("AWS_DEFAULT_REGION")),
            };
            found.add(
                Vendor::Bedrock,
                Secret::AwsKeys(keys),
                "AWS environment".into(),
                None,
                source("AWS_ACCESS_KEY_ID"),
            );
        }
    }

    for (id, fields, path) in happy_providers(home, machine.macos) {
        let source = CredentialSource::File {
            path: display(&path),
            entry: Some(id.clone()),
        };
        let label = format!("Happy Agent {id}");
        let field = |name: &str| string_of(fields.get(name).and_then(toml::Value::as_str));
        let kind = field("type").or_else(|| {
            HAPPY_PROVIDER_TYPES
                .contains(&id.as_str())
                .then(|| id.clone())
        });
        if kind.as_deref() == Some("openai_compatible") {
            let vendor = HAPPY_COMPATIBLE.iter().find(|(name, _)| *name == id);
            if let (Some((_, vendor)), Some(key)) = (vendor, field("api_key")) {
                found.add(*vendor, Secret::ApiKey(key), label, None, source);
            }
            continue;
        }
        for (provider, name, vendor, secret_kind) in HAPPY_PROVIDER_SECRETS {
            if Some(provider) != kind.as_deref() {
                continue;
            }
            if let Some(value) = field(name) {
                found.add(
                    vendor,
                    secret_kind.secret(value),
                    label.clone(),
                    None,
                    source.clone(),
                );
            }
        }
    }

    let codex_home = machine
        .var("CODEX_HOME")
        .map_or_else(|| home.join(".codex"), PathBuf::from);
    let codex_path = codex_home.join("auth.json");
    if let Some(text) = read_file(&codex_path)
        && let Some(codex) = json_object(&text)
    {
        let file = || CredentialSource::File {
            path: display(&codex_path),
            entry: None,
        };
        if let Some(key) = string_of(codex.get("OPENAI_API_KEY").and_then(Json::as_str)) {
            found.add(
                Vendor::Openai,
                Secret::ApiKey(key),
                "Codex API key".into(),
                None,
                file(),
            );
        }
        let tokens = codex.get("tokens");
        let token = |name: &str| string_of(tokens.and_then(|t| t.get(name)).and_then(Json::as_str));
        if token("refresh_token").is_some() {
            let claims = token("id_token").as_deref().and_then(jwt_claims);
            let email = claims
                .as_ref()
                .and_then(|c| string_of(c.get("email").and_then(Json::as_str)));
            let plan = claims.as_ref().and_then(|c| {
                plan_of(
                    c.get("https://api.openai.com/auth")
                        .and_then(|auth| auth.get("chatgpt_plan_type"))
                        .and_then(Json::as_str),
                )
            });
            found.add(
                Vendor::Codex,
                Secret::Oauth(text),
                "ChatGPT subscription".into(),
                account(email, plan),
                file(),
            );
        }
    }

    let grok_path = home.join(".grok").join("auth.json");
    if let Some(grok) = read_file(&grok_path).as_deref().and_then(json_object)
        && let Some(key) = string_of(
            grok.get("xai::api_key")
                .and_then(|entry| entry.get("key"))
                .and_then(Json::as_str),
        )
    {
        found.add(
            Vendor::Grok,
            Secret::ApiKey(key),
            "Grok API key".into(),
            None,
            CredentialSource::File {
                path: display(&grok_path),
                entry: None,
            },
        );
    }

    let claude_home = machine.var("CLAUDE_CONFIG_DIR").map(PathBuf::from);
    let claude_dir = claude_home.clone().unwrap_or_else(|| home.join(".claude"));
    let settings = read_file(
        &claude_home
            .clone()
            .unwrap_or(home.clone())
            .join(".claude.json"),
    )
    .as_deref()
    .and_then(json_object);
    let claude_file = claude_dir.join(".credentials.json");
    let signed_in = |text: &str| {
        let sign_in = json_object(text)?.get("claudeAiOauth")?.clone();
        string_of(sign_in.get("refreshToken").and_then(Json::as_str))?;
        Some(sign_in)
    };
    let from_file = read_file(&claude_file).and_then(|text| {
        let sign_in = signed_in(&text)?;
        let source = CredentialSource::File {
            path: display(&claude_file),
            entry: None,
        };
        Some((text, sign_in, source))
    });
    let sign_in = from_file.or_else(|| {
        if claude_home.is_some() || !machine.macos {
            return None;
        }
        let text = keychain()?.trim().to_owned();
        let sign_in = signed_in(&text)?;
        let source = CredentialSource::Keychain {
            service: CLAUDE_KEYCHAIN.into(),
        };
        Some((text, sign_in, source))
    });
    if let Some((text, sign_in, source)) = sign_in {
        let email = settings.as_ref().and_then(|settings| {
            string_of(
                settings
                    .get("oauthAccount")
                    .and_then(|account| account.get("emailAddress"))
                    .and_then(Json::as_str),
            )
        });
        let plan = plan_of(sign_in.get("subscriptionType").and_then(Json::as_str));
        found.add(
            Vendor::ClaudeCode,
            Secret::Oauth(text),
            "Claude subscription".into(),
            account(email, plan),
            source,
        );
    }

    let aws_path = machine
        .var("AWS_SHARED_CREDENTIALS_FILE")
        .map_or_else(|| home.join(".aws").join("credentials"), PathBuf::from);
    if let Some(text) = read_file(&aws_path) {
        let config_path = machine
            .var("AWS_CONFIG_FILE")
            .map_or_else(|| home.join(".aws").join("config"), PathBuf::from);
        let config = read_file(&config_path)
            .map(|text| ini_sections(&text))
            .unwrap_or_default();
        for (profile, values) in ini_sections(&text) {
            let value = |name: &str| values.get(name).filter(|v| !v.is_empty()).cloned();
            let (Some(access_key_id), Some(secret_access_key)) =
                (value("aws_access_key_id"), value("aws_secret_access_key"))
            else {
                continue;
            };
            let section = match profile.as_str() {
                "default" => "default".to_owned(),
                profile => format!("profile {profile}"),
            };
            let region = value("region").or_else(|| {
                config
                    .iter()
                    .find(|(name, _)| *name == section)
                    .and_then(|(_, values)| values.get("region").cloned())
            });
            let keys = AwsKeys {
                access_key_id,
                secret_access_key,
                session_token: value("aws_session_token"),
                region,
            };
            found.add(
                Vendor::Bedrock,
                Secret::AwsKeys(keys),
                format!("AWS {profile}"),
                None,
                CredentialSource::File {
                    path: display(&aws_path),
                    entry: Some(profile),
                },
            );
        }
    }

    found.credentials
}

/// The credentials found so far, each vendor and secret once.
#[derive(Default)]
struct Found {
    credentials: Vec<FoundCredential>,
    seen: HashSet<(Vendor, Secret)>,
}

impl Found {
    fn add(
        &mut self,
        vendor: Vendor,
        secret: Secret,
        label: String,
        account: Option<String>,
        source: CredentialSource,
    ) {
        if !self.seen.insert((vendor, secret.clone())) {
            return;
        }
        self.credentials.push(FoundCredential {
            vendor,
            secret,
            label,
            account,
            source,
        });
    }
}

/// Happy Agent's providers, `runtime.toml` merged over `happy.toml` one field at a time, as its
/// daemon reads them, with the last file that set each.
fn happy_providers(home: &Path, macos: bool) -> Vec<(String, toml::Table, PathBuf)> {
    let config = match macos {
        true => home.join("Happy").join("Config").join("happy.toml"),
        false => home.join("happy").join("config").join("happy.toml"),
    };
    let runtime = home.join(".happy").join("agent").join("runtime.toml");
    let mut providers: Vec<(String, toml::Table, PathBuf)> = Vec::new();
    for path in [config, runtime] {
        let Some(table) = read_file(&path).and_then(|text| text.parse::<toml::Table>().ok()) else {
            continue;
        };
        let Some(toml::Value::Table(listed)) = table.get("providers") else {
            continue;
        };
        for (id, fields) in listed {
            let toml::Value::Table(fields) = fields else {
                continue;
            };
            match providers.iter_mut().find(|(known, ..)| known == id) {
                Some((_, merged, source)) => {
                    merged.extend(fields.clone());
                    *source = path.clone();
                }
                None => providers.push((id.clone(), fields.clone(), path.clone())),
            }
        }
    }
    providers
}

/// The environment the user's login shell sets up, or nothing when it cannot be read in time.
/// Not on Windows, which has no login shell.
fn login_shell_env(env: &BTreeMap<String, String>) -> Option<BTreeMap<String, String>> {
    if cfg!(windows) {
        return None;
    }
    let shell = string_of(env.get("SHELL").map(String::as_str))?;
    let script = format!("printf '{}'; env -0", SHELL_MARKER.replace('\0', "\\0"));
    let mut command = Command::new(shell);
    command.args(["-ilc", &script]);
    let out = output(command)?;
    let at = out.rfind(SHELL_MARKER)?;
    let vars = out[at + SHELL_MARKER.len()..]
        .split('\0')
        .filter_map(|entry| {
            let (name, value) = entry.split_once('=')?;
            (!name.is_empty()).then(|| (name.to_owned(), value.to_owned()))
        })
        .collect();
    Some(vars)
}

/// Claude Code's sign-in from the macOS login keychain. macOS may ask the person to allow it.
fn claude_keychain() -> Option<String> {
    let mut command = Command::new("/usr/bin/security");
    command.args(["find-generic-password", "-s", CLAUDE_KEYCHAIN, "-w"]);
    output(command)
}

/// What a program printed on stdout, when it exits `0` within [`PROGRAM_TIMEOUT`] and prints
/// at most [`MAX_OUTPUT_BYTES`].
fn output(command: Command) -> Option<String> {
    output_within(command, PROGRAM_TIMEOUT)
}

/// [`output`] within `timeout`. Its stdin is empty and its stderr dropped. On Unix it is a
/// process group of its own, killed whole when it ends or overruns, so nothing it started holds
/// its stdout open.
fn output_within(mut command: Command, timeout: Duration) -> Option<String> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    let mut child = command.spawn().ok()?;
    let mut stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut out = Vec::new();
        let read = (&mut stdout)
            .take(MAX_OUTPUT_BYTES as u64 + 1)
            .read_to_end(&mut out);
        read.ok().map(|_| out)
    });
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if started.elapsed() < timeout => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => break None,
        }
    };
    let Some(status) = status else {
        kill(&mut child);
        let _ = child.wait();
        return None;
    };
    // The group, in case something the program started still holds stdout open.
    kill(&mut child);
    let out = reader.join().ok()??;
    (status.success() && out.len() <= MAX_OUTPUT_BYTES)
        .then(|| String::from_utf8(out).ok())
        .flatten()
}

fn kill(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        let group = nix::unistd::Pid::from_raw(-(child.id() as i32));
        let _ = nix::sys::signal::kill(group, nix::sys::signal::Signal::SIGKILL);
    }
    #[cfg(not(unix))]
    let _ = child.kill();
}

/// A regular file of at most [`MAX_FILE_BYTES`], as UTF-8.
fn read_file(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
        return None;
    }
    let mut text = String::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_FILE_BYTES)
        .read_to_string(&mut text)
        .ok()?;
    Some(text)
}

fn json_object(text: &str) -> Option<serde_json::Map<String, Json>> {
    match serde_json::from_str(text).ok()? {
        Json::Object(map) => Some(map),
        _ => None,
    }
}

/// A non-blank string, trimmed.
fn string_of(value: Option<&str>) -> Option<String> {
    let value = value?.trim();
    (!value.is_empty()).then(|| value.to_owned())
}

/// A plan as its vendor writes it, capitalized for a label.
fn plan_of(value: Option<&str>) -> Option<String> {
    let plan = string_of(value)?;
    let mut chars = plan.chars();
    let first = chars.next()?;
    Some(first.to_uppercase().chain(chars).collect())
}

/// `email · Plan`, of what is known.
fn account(email: Option<String>, plan: Option<String>) -> Option<String> {
    let parts: Vec<String> = email.into_iter().chain(plan).collect();
    (!parts.is_empty()).then(|| parts.join(" · "))
}

/// The claims of a JWT, read without checking it: only for a label.
fn jwt_claims(token: &str) -> Option<serde_json::Map<String, Json>> {
    let payload = token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .ok()?;
    json_object(std::str::from_utf8(&bytes).ok()?)
}

/// The sections of an INI file in order, with their keys lowercased.
fn ini_sections(text: &str) -> Vec<(String, BTreeMap<String, String>)> {
    let mut sections: Vec<(String, BTreeMap<String, String>)> = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            sections.push((name.trim().to_owned(), BTreeMap::new()));
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let valid = !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_');
        if let (true, Some((_, values))) = (valid, sections.last_mut()) {
            values.insert(key.to_ascii_lowercase(), value.trim().to_owned());
        }
    }
    sections
}

fn display(path: &Path) -> String {
    path.display().to_string()
}

#[cfg(all(test, unix))]
mod tests {
    use serde_json::json;

    use super::*;

    fn machine(home: &Path, env: &[(&str, &str)], macos: bool) -> Machine {
        Machine {
            home: home.to_path_buf(),
            env: env
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            macos,
        }
    }

    fn write(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn wire(found: &[FoundCredential]) -> serde_json::Value {
        serde_json::to_value(found).unwrap()
    }

    fn no_keychain() -> Option<String> {
        None
    }

    /// An unsigned JWT with these claims.
    fn jwt(claims: serde_json::Value) -> String {
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        format!(
            "{}.{}.sig",
            engine.encode(br#"{"alg":"none"}"#),
            engine.encode(claims.to_string())
        )
    }

    #[test]
    fn every_source_in_order_each_secret_once() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let p = |rel: &str| home.join(rel).display().to_string();
        write(
            &home.join("happy/config/happy.toml"),
            "[providers.claude]\noauth_token = \"sk-ant-oat01-happy\"\nmodel = \"opus\"\n\
             [providers.openrouter]\ntype = \"openai_compatible\"\napi_key = \"sk-or-1\"\n\
             [providers.acme]\ntype = \"openai_compatible\"\napi_key = \"ignored\"\n\
             [providers.work]\ntype = \"bedrock\"\n",
        );
        write(
            &home.join(".happy/agent/runtime.toml"),
            "[providers.work]\nbearer_token = \"bedrock-bearer\"\n",
        );
        let codex = json!({
            "OPENAI_API_KEY": "sk-openai",
            "tokens": { "id_token": jwt(json!({ "email": "me@example.com",
                "https://api.openai.com/auth": { "chatgpt_plan_type": "plus" } })),
                "access_token": "at", "refresh_token": "rt" }
        })
        .to_string();
        write(&home.join(".codex/auth.json"), &codex);
        write(
            &home.join(".grok/auth.json"),
            r#"{"xai::api_key":{"key":"xai-1"},"xai::oauth":{"refresh_token":"r"}}"#,
        );
        let claude =
            r#"{"claudeAiOauth":{"accessToken":"a","refreshToken":"r","subscriptionType":"max"}}"#;
        write(&home.join(".claude/.credentials.json"), claude);
        write(
            &home.join(".claude.json"),
            r#"{"oauthAccount":{"emailAddress":"me@example.com"}}"#,
        );
        write(
            &home.join(".aws/credentials"),
            "[default]\naws_access_key_id = AKIA1\naws_secret_access_key = s1\n\
             [temp]\nAWS_ACCESS_KEY_ID=ASIA2\naws_secret_access_key=s2\naws_session_token=t2\n\
             region=eu-west-1\n[empty]\naws_access_key_id = AKIA3\n",
        );
        write(
            &home.join(".aws/config"),
            "[default]\nregion = us-east-1\n[profile temp]\nregion = us-west-2\n",
        );
        let machine = machine(
            home,
            &[
                ("OPENAI_API_KEY", "sk-openai"),
                ("ANTHROPIC_API_KEY", "  "),
                ("CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat01-env"),
            ],
            false,
        );
        let shell: BTreeMap<String, String> = [
            ("OPENAI_API_KEY", "sk-openai"),
            ("XAI_API_KEY", "xai-1"),
            ("AWS_ACCESS_KEY_ID", "AKIAENV"),
            ("AWS_SECRET_ACCESS_KEY", "senv"),
            ("AWS_DEFAULT_REGION", "ap-south-1"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        let found = scan(&machine, Some(&shell), &|| panic!("not a Mac"));
        assert_eq!(
            wire(&found),
            json!([
                { "vendor": "openai", "kind": "api_key", "secret": "sk-openai", "label": "OPENAI_API_KEY",
                  "source": { "type": "env", "name": "OPENAI_API_KEY" } },
                { "vendor": "claude-code", "kind": "oauth_token", "secret": "sk-ant-oat01-env",
                  "label": "CLAUDE_CODE_OAUTH_TOKEN", "source": { "type": "env", "name": "CLAUDE_CODE_OAUTH_TOKEN" } },
                { "vendor": "grok", "kind": "api_key", "secret": "xai-1", "label": "XAI_API_KEY",
                  "source": { "type": "loginShell", "name": "XAI_API_KEY" } },
                { "vendor": "bedrock", "kind": "aws_keys", "label": "AWS environment",
                  "secret": { "accessKeyId": "AKIAENV", "secretAccessKey": "senv", "region": "ap-south-1" },
                  "source": { "type": "loginShell", "name": "AWS_ACCESS_KEY_ID" } },
                { "vendor": "claude-code", "kind": "oauth_token", "secret": "sk-ant-oat01-happy",
                  "label": "Happy Agent claude",
                  "source": { "type": "file", "path": p("happy/config/happy.toml"), "entry": "claude" } },
                { "vendor": "openrouter", "kind": "api_key", "secret": "sk-or-1", "label": "Happy Agent openrouter",
                  "source": { "type": "file", "path": p("happy/config/happy.toml"), "entry": "openrouter" } },
                { "vendor": "bedrock", "kind": "api_key", "secret": "bedrock-bearer", "label": "Happy Agent work",
                  "source": { "type": "file", "path": p(".happy/agent/runtime.toml"), "entry": "work" } },
                { "vendor": "codex", "kind": "oauth", "secret": codex, "label": "ChatGPT subscription",
                  "account": "me@example.com · Plus", "source": { "type": "file", "path": p(".codex/auth.json") } },
                { "vendor": "claude-code", "kind": "oauth", "secret": claude, "label": "Claude subscription",
                  "account": "me@example.com · Max", "source": { "type": "file", "path": p(".claude/.credentials.json") } },
                { "vendor": "bedrock", "kind": "aws_keys", "label": "AWS default",
                  "secret": { "accessKeyId": "AKIA1", "secretAccessKey": "s1", "region": "us-east-1" },
                  "source": { "type": "file", "path": p(".aws/credentials"), "entry": "default" } },
                { "vendor": "bedrock", "kind": "aws_keys", "label": "AWS temp",
                  "secret": { "accessKeyId": "ASIA2", "secretAccessKey": "s2", "sessionToken": "t2", "region": "eu-west-1" },
                  "source": { "type": "file", "path": p(".aws/credentials"), "entry": "temp" } }
            ])
        );
    }

    #[test]
    fn nothing_found_is_empty_and_unreadable_sources_are_skipped() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        assert!(scan(&machine(home, &[], false), None, &no_keychain).is_empty());
        write(&home.join(".codex/auth.json"), "{ not json");
        write(&home.join(".grok/auth.json"), "[1, 2]");
        write(&home.join("happy/config/happy.toml"), "providers = [");
        std::fs::create_dir_all(home.join(".aws/credentials")).unwrap();
        let big = format!(
            r#"{{"OPENAI_API_KEY":"sk-big","pad":"{}"}}"#,
            "x".repeat(MAX_FILE_BYTES as usize)
        );
        write(&home.join("codex2/auth.json"), &big);
        let machine = machine(
            home,
            &[("CODEX_HOME", &home.join("codex2").display().to_string())],
            false,
        );
        assert!(scan(&machine, None, &no_keychain).is_empty());
    }

    #[test]
    fn a_mac_reads_claude_from_the_keychain_unless_the_file_or_its_folder_says_otherwise() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let item = r#"{"claudeAiOauth":{"accessToken":"a","refreshToken":"k"}}"#;
        let keychain = || Some(format!("{item}\n"));
        let found = scan(&machine(home, &[], true), None, &keychain);
        assert_eq!(
            wire(&found),
            json!([{ "vendor": "claude-code", "kind": "oauth", "secret": item, "label": "Claude subscription",
                "source": { "type": "keychain", "service": "Claude Code-credentials" } }])
        );
        // Not on Linux, and not with CLAUDE_CONFIG_DIR, which names the file to use.
        assert!(scan(&machine(home, &[], false), None, &keychain).is_empty());
        let dir = home.join("claude-dir").display().to_string();
        let custom = machine(home, &[("CLAUDE_CONFIG_DIR", &dir)], true);
        assert!(scan(&custom, None, &keychain).is_empty());
        let signed_in = r#"{"claudeAiOauth":{"accessToken":"a","refreshToken":"f"}}"#;
        write(&home.join("claude-dir/.credentials.json"), signed_in);
        let found = scan(&custom, None, &|| panic!("the file wins"));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].secret, Secret::Oauth(signed_in.to_owned()));
        // A sign-in without a refresh token is not one to move.
        let found = scan(&machine(home, &[], true), None, &|| {
            Some(r#"{"claudeAiOauth":{"accessToken":"a"}}"#.to_owned())
        });
        assert!(found.is_empty());
    }

    #[test]
    fn the_login_shell_environment_follows_the_marker() {
        let tmp = tempfile::tempdir().unwrap();
        let shell = tmp.path().join("shell");
        // A shell whose startup prints noise, and an `=` in a value.
        write(
            &shell,
            "#!/bin/sh\necho 'welcome FAKE=1'\nprintf '\\0HAPPY_ENV\\0'\n\
             printf 'OPENAI_API_KEY=sk-a=b\\0EMPTY=\\0'\n",
        );
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&shell, std::fs::Permissions::from_mode(0o755)).unwrap();
        let env: BTreeMap<String, String> =
            [("SHELL".to_owned(), shell.display().to_string())].into();
        let vars = login_shell_env(&env).unwrap();
        assert_eq!(
            vars,
            BTreeMap::from([
                ("EMPTY".to_owned(), String::new()),
                ("OPENAI_API_KEY".to_owned(), "sk-a=b".to_owned()),
            ])
        );
        assert_eq!(login_shell_env(&BTreeMap::new()), None);
        let failing: BTreeMap<String, String> =
            [("SHELL".to_owned(), "/bin/false".to_owned())].into();
        assert_eq!(login_shell_env(&failing), None);
    }

    #[test]
    fn a_program_that_overruns_is_killed_with_what_it_started() {
        let run = |script: &str, timeout| {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", script]);
            output_within(command, timeout)
        };
        assert_eq!(run("printf ok", PROGRAM_TIMEOUT).as_deref(), Some("ok"));
        assert_eq!(run("printf no; exit 1", PROGRAM_TIMEOUT), None);
        let started = Instant::now();
        // The background sleep holds stdout open; only killing the group ends the read.
        assert_eq!(
            run("printf part; sleep 60 & wait", Duration::from_millis(200)),
            None
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }
}
