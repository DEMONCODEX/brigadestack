//! The per-user Brigade home, `fleet.toml` and the token files it names.
//!
//! Ports `brigade.fleet_home_guard` and the configuration half of
//! `brigade.fleet_client`. The files, their precedence and their permission
//! checks are the Python client's, so both clients read one configuration.
use crate::error::{FleetError, Result};
use std::{
    ffi::OsString,
    fmt,
    fs::File,
    io::Read,
    path::{Component, Path, PathBuf},
};

pub const RELATIVE_HOME_REFUSAL: &str = "BRIGADE_HOME must be an absolute path: a relative one resolves against the working directory, so a workspace's .brigade/fleet.toml could choose the fleet hub and credentials";
pub const FLEET_CONFIG_FILE: &str = "fleet.toml";
pub const ENV_BRIGADE_HOME: &str = "BRIGADE_HOME";
pub const ENV_HUB_URL: &str = "BRIGADE_FLEET_HUB_URL";
pub const ENV_ADMIN_TOKEN: &str = "BRIGADE_FLEET_TOKEN";
pub const ENV_NODE_TOKEN: &str = "BRIGADE_FLEET_NODE_TOKEN";
pub const ENV_MESSAGE_TOKEN_FILE: &str = "BRIGADE_FLEET_MESSAGE_TOKEN_FILE";
pub const NO_HUB: &str = "no fleet hub configured (~/.brigade/fleet.toml [fleet] hub_url)";
pub const NO_ADMIN_TOKEN: &str = "no fleet admin token configured (~/.brigade/fleet.toml [fleet] token_file or BRIGADE_FLEET_TOKEN)";
pub const NO_NODE_TOKEN: &str = "no fleet node token configured (~/.brigade/fleet.toml [fleet] node_token_file or BRIGADE_FLEET_NODE_TOKEN)";

/// A bearer credential. `Debug` and `Display` never print it.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }
    /// The credential itself, for the `Authorization` header only.
    pub fn expose(&self) -> &str {
        &self.0
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_empty() {
            "Secret(<empty>)"
        } else {
            "Secret(<redacted>)"
        })
    }
}

/// The environment a fleet operation reads. Captured once, so a test never
/// has to mutate the process environment and one operation sees one home.
#[derive(Clone, Debug, Default)]
pub struct Env {
    /// `BRIGADE_HOME`, when set and not empty.
    pub brigade_home: Option<OsString>,
    /// The user's home directory (`Path.home()` in Python).
    pub user_home: Option<PathBuf>,
    pub hub_url: Option<String>,
    pub admin_token: Option<Secret>,
    pub node_token: Option<Secret>,
    pub message_token_file: Option<OsString>,
}

impl Env {
    /// Capture the process environment.
    pub fn from_process() -> Self {
        let text = |name: &str| std::env::var(name).ok();
        let os = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty());
        Self {
            brigade_home: os(ENV_BRIGADE_HOME),
            user_home: user_home_dir(),
            hub_url: text(ENV_HUB_URL),
            admin_token: text(ENV_ADMIN_TOKEN).map(Secret::new),
            node_token: text(ENV_NODE_TOKEN).map(Secret::new),
            // Python tests for presence, so an empty value still counts.
            message_token_file: std::env::var_os(ENV_MESSAGE_TOKEN_FILE),
        }
    }

    /// An environment with only a Brigade home, for tests and embedders.
    pub fn with_brigade_home(home: impl Into<PathBuf>) -> Self {
        Self {
            brigade_home: Some(home.into().into_os_string()),
            ..Self::default()
        }
    }

    fn expand_user(&self, path: &Path) -> PathBuf {
        let mut parts = path.components();
        match (parts.next(), &self.user_home) {
            (Some(Component::Normal(first)), Some(home)) if first == "~" => {
                home.join(parts.as_path())
            }
            _ => path.to_path_buf(),
        }
    }

    /// `brigade_home()`: the override with `~` expanded, else `~/.brigade`.
    /// The result may be relative. Fleet readers use [`Env::fleet_home`].
    pub fn brigade_home(&self) -> Option<PathBuf> {
        match &self.brigade_home {
            Some(raw) => Some(self.expand_user(Path::new(raw))),
            None => self.user_home.as_ref().map(|h| h.join(".brigade")),
        }
    }

    /// `absolute_brigade_home()`: `None` when `BRIGADE_HOME` is relative.
    pub fn absolute_brigade_home(&self) -> Option<PathBuf> {
        self.brigade_home().filter(|h| h.is_absolute())
    }

    /// `fleet_home()`: the home for fleet state, refused when relative.
    pub fn fleet_home(&self) -> Result<PathBuf> {
        self.absolute_brigade_home()
            .ok_or(FleetError::RelativeBrigadeHome)
    }

    /// `fleet_config_path()`: `<home>/fleet.toml`. With a relative home a
    /// strict caller is refused and any other caller sees no file.
    pub fn fleet_config_path(&self, strict: bool) -> Result<Option<PathBuf>> {
        match self.absolute_brigade_home() {
            Some(home) => Ok(Some(home.join(FLEET_CONFIG_FILE))),
            None if strict => Err(FleetError::RelativeBrigadeHome),
            None => Ok(None),
        }
    }

    /// `home_identity_target()`: the directory whose `.brigade/node.toml` is
    /// this machine's hub identity. `~` for the default home, or
    /// `$BRIGADE_HOME` when it does not end in `.brigade`.
    pub fn home_identity_target(&self) -> Result<PathBuf> {
        let home = self.fleet_home()?;
        Ok(match (home.file_name(), home.parent()) {
            (Some(name), Some(parent)) if name == ".brigade" => parent.to_path_buf(),
            _ => home,
        })
    }
}

fn user_home_dir() -> Option<PathBuf> {
    let name = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// The `[fleet]` table of `fleet.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FleetSection {
    pub hub_url: Option<String>,
    pub token_file: Option<String>,
    pub node_token_file: Option<String>,
}

/// `_read_fleet_section`. A missing file is an empty table. Any other failure
/// is an error for a strict caller and an empty table otherwise.
pub fn read_fleet_section(path: &Path, strict: bool) -> Result<FleetSection> {
    let refused = || {
        if strict {
            Err(FleetError::Config(
                "fleet configuration could not be read".into(),
            ))
        } else {
            Ok(FleetSection::default())
        }
    };
    let mut file = match open_nonblocking(path, false) {
        Ok(file) => file,
        Err(e) if missing(&e) => return Ok(FleetSection::default()),
        Err(_) => return refused(),
    };
    match file.metadata() {
        Ok(meta) if meta.is_file() => {}
        _ => return refused(),
    }
    let mut text = String::new();
    if file.read_to_string(&mut text).is_err() {
        return refused();
    }
    let Ok(payload) = text.parse::<toml::Table>() else {
        return refused();
    };
    let Some(toml::Value::Table(section)) = payload.get("fleet") else {
        return Ok(FleetSection::default());
    };
    let text = |key: &str| section.get(key).and_then(|v| v.as_str()).map(String::from);
    Ok(FleetSection {
        hub_url: text("hub_url"),
        token_file: text("token_file"),
        node_token_file: text("node_token_file"),
    })
}

fn missing(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

#[cfg(unix)]
pub(crate) fn open_nonblocking(path: &Path, nofollow: bool) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let flags = libc::O_NONBLOCK | if nofollow { libc::O_NOFOLLOW } else { 0 };
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
}

#[cfg(not(unix))]
pub(crate) fn open_nonblocking(path: &Path, _nofollow: bool) -> std::io::Result<File> {
    File::open(path)
}

/// `token_path`: `~` expanded, and a relative path read under the directory
/// of `fleet.toml`, never under the working directory.
fn token_path(env: &Env, raw: &str, config_path: &Path) -> Option<PathBuf> {
    let path = env.expand_user(Path::new(raw.trim()));
    if path.is_absolute() {
        return Some(path);
    }
    // A Windows drive-relative or root-relative path would still follow the
    // working drive or directory.
    if path.has_root() || matches!(path.components().next(), Some(Component::Prefix(_))) {
        return None;
    }
    Some(config_path.parent()?.join(path))
}

/// `read_token_file`: a configured token, or an empty secret when the file is
/// missing. On POSIX the file must be regular, owned by the effective user
/// and closed to group and other.
pub fn read_token_file(env: &Env, raw: &str, config_path: &Path) -> Result<Secret> {
    let mut candidates = vec![raw.trim().to_string()];
    if raw.contains('\\') {
        candidates.push(raw.trim().replace('\\', "/"));
    }
    for candidate in candidates {
        let unresolvable = || {
            FleetError::TokenFile(format!(
                "{candidate}: unresolvable token file path. Update the configured path."
            ))
        };
        let path = token_path(env, &candidate, config_path).ok_or_else(unresolvable)?;
        let shown = path.display();
        // A configured symlink resolves to a target whose descriptor is checked.
        let target = match std::fs::canonicalize(&path) {
            Ok(target) => target,
            Err(e) if missing(&e) => continue,
            Err(e) if loops(&e) => {
                return Err(FleetError::TokenFile(format!(
                    "{shown}: unresolvable token file path. Check the configured path."
                )));
            }
            Err(_) => return Err(cannot_open(&path)),
        };
        let mut file = match open_nonblocking(&target, true) {
            Ok(file) => file,
            Err(e) if missing(&e) => continue,
            Err(_) => return Err(cannot_open(&path)),
        };
        let label = if target == path {
            shown.to_string()
        } else {
            format!("{shown} (target {})", target.display())
        };
        let meta = file.metadata().map_err(|_| {
            FleetError::TokenFile(format!(
                "{shown}: cannot inspect token file. Check access permissions."
            ))
        })?;
        if !meta.is_file() {
            return Err(FleetError::TokenFile(format!(
                "{label}: expected a regular token file. Update the configured path."
            )));
        }
        check_private(&meta, &label, &target)?;
        let mut text = String::new();
        file.read_to_string(&mut text).map_err(|_| {
            FleetError::TokenFile(format!(
                "{}: cannot read token file. Check access and UTF-8 encoding.",
                raw.trim()
            ))
        })?;
        return Ok(Secret::new(text.trim()));
    }
    Ok(Secret::default())
}

fn cannot_open(path: &Path) -> FleetError {
    FleetError::TokenFile(format!(
        "{}: cannot open token file. Check the path and access permissions.",
        path.display()
    ))
}

#[cfg(unix)]
fn loops(error: &std::io::Error) -> bool {
    error.raw_os_error() == Some(libc::ELOOP)
}
#[cfg(not(unix))]
fn loops(_error: &std::io::Error) -> bool {
    false
}

#[cfg(unix)]
pub(crate) fn effective_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

#[cfg(unix)]
fn check_private(meta: &std::fs::Metadata, label: &str, target: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let quoted = target.display();
    if meta.uid() != effective_uid() {
        return Err(FleetError::TokenFile(format!(
            "{label}: wrong owner (UID {}). Run chown {} {quoted}.",
            meta.uid(),
            effective_uid()
        )));
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(FleetError::TokenFile(format!(
            "{label}: too permissive (mode {mode:04o}). Run chmod 600 {quoted}."
        )));
    }
    Ok(())
}

// Windows uses ACLs and synthesizes mode bits without POSIX ownership.
#[cfg(not(unix))]
fn check_private(_meta: &std::fs::Metadata, _label: &str, _target: &Path) -> Result<()> {
    Ok(())
}

/// Which credentials [`load_fleet_settings`] resolves.
#[derive(Clone, Copy, Debug)]
pub struct SettingsRequest {
    /// Refuse a relative home and an unreadable `fleet.toml`.
    pub strict: bool,
    pub include_node: bool,
    pub include_admin: bool,
    /// Leave the admin token empty when its file is refused.
    pub optional_admin: bool,
}

impl Default for SettingsRequest {
    fn default() -> Self {
        Self {
            strict: false,
            include_node: true,
            include_admin: true,
            optional_admin: false,
        }
    }
}

/// The hub endpoint and the credentials an operation asked for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FleetSettings {
    pub hub_url: String,
    pub admin_token: Secret,
    pub node_token: Secret,
}

impl FleetSettings {
    /// The credential this machine sends as itself: its node token, or the
    /// shared admin token when none is configured (the deprecated
    /// shared-token mode). Python: `load_fleet_config()["token"]`.
    pub fn token(&self) -> &Secret {
        if self.node_token.is_empty() {
            &self.admin_token
        } else {
            &self.node_token
        }
    }

    /// Whether [`FleetSettings::token`] is the deprecated shared admin token.
    pub fn uses_shared_token(&self) -> bool {
        self.node_token.is_empty() && !self.admin_token.is_empty()
    }
}

/// `load_fleet_settings`: a non-empty environment value overrides its file
/// setting, and an excluded credential stays empty.
pub fn load_fleet_settings(env: &Env, request: SettingsRequest) -> Result<FleetSettings> {
    let trimmed = |v: &Option<String>| v.as_deref().unwrap_or("").trim().to_string();
    let secret = |v: &Option<Secret>, wanted: bool| {
        Secret::new(if wanted {
            v.as_ref().map_or("", |s| s.expose()).trim()
        } else {
            ""
        })
    };
    let mut settings = FleetSettings {
        hub_url: trimmed(&env.hub_url),
        admin_token: secret(&env.admin_token, request.include_admin),
        node_token: secret(&env.node_token, request.include_node),
    };
    let need_admin = request.include_admin && settings.admin_token.is_empty();
    let need_node = request.include_node && settings.node_token.is_empty();
    if !settings.hub_url.is_empty() && !need_admin && !need_node {
        return Ok(settings);
    }
    let Some(config_path) = env.fleet_config_path(request.strict)? else {
        return Ok(settings);
    };
    let section = read_fleet_section(&config_path, request.strict)?;
    if settings.hub_url.is_empty() {
        settings.hub_url = section.hub_url.as_deref().unwrap_or("").trim().to_string();
    }
    let named = |file: &Option<String>| file.clone().filter(|f| !f.trim().is_empty());
    if need_admin {
        if let Some(file) = named(&section.token_file) {
            match read_token_file(env, &file, &config_path) {
                Ok(token) => settings.admin_token = token,
                Err(_) if request.optional_admin => {}
                Err(e) => return Err(e),
            }
        }
    }
    if need_node {
        if let Some(file) = named(&section.node_token_file) {
            settings.node_token = read_token_file(env, &file, &config_path)?;
        }
    }
    Ok(settings)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(home: &Path) -> Env {
        Env {
            brigade_home: Some(home.as_os_str().to_owned()),
            user_home: Some(home.to_path_buf()),
            ..Env::default()
        }
    }

    #[cfg(unix)]
    fn write(path: &Path, text: &str, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, text).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn a_relative_home_is_refused_for_strict_loads_and_ignored_otherwise() {
        let env = Env {
            brigade_home: Some("relative/home".into()),
            ..Env::default()
        };
        assert_eq!(env.fleet_home(), Err(FleetError::RelativeBrigadeHome));
        assert_eq!(env.fleet_config_path(false), Ok(None));
        let strict = SettingsRequest {
            strict: true,
            ..SettingsRequest::default()
        };
        assert_eq!(
            load_fleet_settings(&env, strict),
            Err(FleetError::RelativeBrigadeHome)
        );
        assert_eq!(
            load_fleet_settings(&env, SettingsRequest::default()),
            Ok(FleetSettings::default())
        );
    }

    #[test]
    fn the_default_home_and_identity_target_match_python() {
        let env = Env {
            user_home: Some("/srv/op".into()),
            ..Env::default()
        };
        assert_eq!(env.brigade_home(), Some("/srv/op/.brigade".into()));
        assert_eq!(env.home_identity_target(), Ok("/srv/op".into()));
        assert_eq!(
            env.fleet_config_path(true),
            Ok(Some("/srv/op/.brigade/fleet.toml".into()))
        );
        let custom = Env::with_brigade_home("/srv/brigade");
        assert_eq!(custom.home_identity_target(), Ok("/srv/brigade".into()));
        assert_eq!(
            custom.fleet_config_path(true),
            Ok(Some("/srv/brigade/fleet.toml".into()))
        );
        let tilde = Env {
            brigade_home: Some("~/alt".into()),
            user_home: Some("/srv/op".into()),
            ..Env::default()
        };
        assert_eq!(tilde.brigade_home(), Some("/srv/op/alt".into()));
    }

    #[cfg(unix)]
    #[test]
    fn settings_prefer_environment_then_file_and_resolve_relative_token_files() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        write(
            &home.join("fleet.toml"),
            "[fleet]\nhub_url = \" https://hub.example \"\ntoken_file = \"admin.token\"\nnode_token_file = \"~/node.token\"\n",
            0o644,
        );
        write(&home.join("admin.token"), "admin-secret\n", 0o600);
        write(&home.join("node.token"), "  node-secret\n", 0o400);
        let mut env = env(home);
        let settings = load_fleet_settings(&env, SettingsRequest::default()).unwrap();
        assert_eq!(settings.hub_url, "https://hub.example");
        assert_eq!(settings.admin_token.expose(), "admin-secret");
        assert_eq!(settings.node_token.expose(), "node-secret");
        assert_eq!(settings.token().expose(), "node-secret");
        assert!(!settings.uses_shared_token());

        env.hub_url = Some("http://127.0.0.1:9".into()); // <!-- content-guard: allow loopback-ipv4 -->
        env.node_token = Some(Secret::new("env-node"));
        let settings = load_fleet_settings(&env, SettingsRequest::default()).unwrap();
        assert_eq!(settings.hub_url, "http://127.0.0.1:9"); // <!-- content-guard: allow loopback-ipv4 -->
        assert_eq!(settings.node_token.expose(), "env-node");
        assert_eq!(settings.admin_token.expose(), "admin-secret");

        let node_only = SettingsRequest {
            include_admin: false,
            ..SettingsRequest::default()
        };
        let settings = load_fleet_settings(&env, node_only).unwrap();
        assert!(settings.admin_token.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn token_files_must_be_private_regular_files() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let config = home.join("fleet.toml");
        let env = env(home);
        for mode in [0o640, 0o604, 0o660, 0o666] {
            write(&home.join("t"), "secret-value", mode);
            let error = read_token_file(&env, "t", &config).unwrap_err();
            let text = error.to_string();
            assert!(text.contains("too permissive"), "{text}");
            assert!(text.contains(&format!("mode {mode:04o}")), "{text}");
            assert!(!text.contains("secret-value"));
            assert_eq!(error.code(), Some("token-file-refused"));
        }
        write(&home.join("t"), "secret-value", 0o600);
        assert_eq!(
            read_token_file(&env, "t", &config).unwrap().expose(),
            "secret-value"
        );
        // A symlink is followed, and its target is what gets checked.
        std::os::unix::fs::symlink(home.join("t"), home.join("link")).unwrap();
        assert_eq!(
            read_token_file(&env, "link", &config).unwrap().expose(),
            "secret-value"
        );
        // A missing file is an absent credential, not an error.
        assert!(read_token_file(&env, "absent", &config).unwrap().is_empty());
        std::fs::create_dir(home.join("d")).unwrap();
        let error = read_token_file(&env, "d", &config).unwrap_err();
        assert!(error.to_string().contains("expected a regular token file"));
    }

    #[cfg(unix)]
    #[test]
    fn a_refused_admin_file_is_tolerated_only_when_optional() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        write(
            &home.join("fleet.toml"),
            "[fleet]\nhub_url = \"https://hub.example\"\ntoken_file = \"admin.token\"\n",
            0o600,
        );
        write(&home.join("admin.token"), "admin-secret", 0o644);
        let env = env(home);
        assert!(matches!(
            load_fleet_settings(&env, SettingsRequest::default()),
            Err(FleetError::TokenFile(_))
        ));
        let optional = SettingsRequest {
            optional_admin: true,
            ..SettingsRequest::default()
        };
        assert!(
            load_fleet_settings(&env, optional)
                .unwrap()
                .admin_token
                .is_empty()
        );
    }

    #[test]
    fn an_unreadable_config_is_empty_unless_strict() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fleet.toml");
        assert_eq!(read_fleet_section(&path, true), Ok(FleetSection::default()));
        std::fs::write(&path, "not = [valid").unwrap();
        assert_eq!(
            read_fleet_section(&path, false),
            Ok(FleetSection::default())
        );
        assert!(matches!(
            read_fleet_section(&path, true),
            Err(FleetError::Config(_))
        ));
        std::fs::write(&path, "fleet = 3\n").unwrap();
        assert_eq!(read_fleet_section(&path, true), Ok(FleetSection::default()));
    }

    #[test]
    fn a_secret_never_prints() {
        let secret = Secret::new("super-secret-token");
        assert_eq!(format!("{secret:?}"), "Secret(<redacted>)");
        let settings = FleetSettings {
            hub_url: "h".into(),
            admin_token: secret.clone(),
            node_token: secret,
        };
        assert!(!format!("{settings:?}").contains("super-secret-token"));
    }
}
