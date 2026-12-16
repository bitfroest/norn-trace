//! Self-update from GitHub releases of bitfroest/norn-trace.
//!
//! Asset naming scheme (per release tag `vX.Y.Z`):
//!   norn-trace-x86_64-unknown-linux-gnu          CLI, Linux x64
//!   norn-trace-cli-x86_64-pc-windows-msvc.exe    CLI, Windows x64
//!   norn-trace-x86_64-pc-windows-msvc.exe        desktop window, Windows x64
//!   SHA256SUMS                                   `sha256  name` per line
//! The download is accepted only if its SHA-256 matches the line in SHA256SUMS.
//! This is the only code in norn-trace that talks to the network.

use sha2::{Digest, Sha256};
use std::io::Read;
use std::time::Duration;

pub const REPO: &str = "bitfroest/norn-trace";
pub const TOKEN_ENV: &str = "NORN_TRACE_GITHUB_TOKEN";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Cli,
    App,
}

pub fn asset_name(role: Role) -> Option<&'static str> {
    match (role, std::env::consts::OS, std::env::consts::ARCH) {
        (Role::Cli, "linux", "x86_64") => Some("norn-trace-x86_64-unknown-linux-gnu"),
        (Role::Cli, "windows", "x86_64") => Some("norn-trace-cli-x86_64-pc-windows-msvc.exe"),
        (Role::App, "windows", "x86_64") => Some("norn-trace-x86_64-pc-windows-msvc.exe"),
        _ => None,
    }
}

#[derive(Debug, Clone)]
pub struct Available {
    pub tag: String,
    pub version: semver::Version,
    pub newer: bool,
    pub asset: String,
    asset_api: String,
    sums_api: String,
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(15))
        .timeout(Duration::from_secs(300))
        .redirects(0)
        .user_agent(concat!("norn-trace/", env!("CARGO_PKG_VERSION")))
        .build()
}

fn token() -> Option<String> {
    std::env::var(TOKEN_ENV)
        .ok()
        .filter(|t| !t.trim().is_empty())
}

fn get(url: &str, accept: &str) -> Result<ureq::Response, String> {
    let a = agent();
    let mut req = a
        .get(url)
        .set("Accept", accept)
        .set("X-GitHub-Api-Version", "2022-11-28");
    if let Some(t) = token() {
        req = req.set("Authorization", &format!("Bearer {t}"));
    }
    let resp = match req.call() {
        Ok(r) => r,
        Err(ureq::Error::Status(code, r)) if (300..400).contains(&code) => r,
        Err(ureq::Error::Status(404, _)) => {
            return Err(format!(
                "kein öffentliches Release erreichbar ({REPO}: 404). Das Repository ist privat oder hat noch kein Release; für private Repositories ein Token in {TOKEN_ENV} setzen."
            ))
        }
        Err(ureq::Error::Status(code, _)) => return Err(format!("GitHub antwortete mit HTTP {code}")),
        Err(e) => return Err(format!("GitHub nicht erreichbar: {e}")),
    };
    if (300..400).contains(&resp.status()) {
        // follow the redirect to the storage host WITHOUT the GitHub token
        let loc = resp
            .header("Location")
            .ok_or("Weiterleitung ohne Ziel")?
            .to_string();
        return a
            .get(&loc)
            .call()
            .map_err(|e| format!("Download fehlgeschlagen: {e}"));
    }
    Ok(resp)
}

pub fn check(role: Role) -> Result<Available, String> {
    let asset = asset_name(role).ok_or("für diese Plattform gibt es kein Release-Artefakt")?;
    let url = format!("https://api.github.com/repos/{REPO}/releases/latest");
    let v: serde_json::Value = get(&url, "application/vnd.github+json")?
        .into_json()
        .map_err(|e| format!("Antwort nicht lesbar: {e}"))?;
    let tag = v["tag_name"]
        .as_str()
        .ok_or("Release ohne tag_name")?
        .to_string();
    let version = semver::Version::parse(tag.trim_start_matches('v'))
        .map_err(|e| format!("Tag {tag}: {e}"))?;
    let current =
        semver::Version::parse(env!("CARGO_PKG_VERSION")).expect("crate version is semver");
    let assets = v["assets"].as_array().cloned().unwrap_or_default();
    let find = |n: &str| {
        assets
            .iter()
            .find(|a| a["name"].as_str() == Some(n))
            .and_then(|a| a["url"].as_str())
            .map(|s| s.to_string())
    };
    let asset_api =
        find(asset).ok_or_else(|| format!("Release {tag} enthält kein Artefakt {asset}"))?;
    let sums_api =
        find("SHA256SUMS").ok_or_else(|| format!("Release {tag} enthält keine SHA256SUMS"))?;
    Ok(Available {
        newer: version > current,
        tag,
        version,
        asset: asset.to_string(),
        asset_api,
        sums_api,
    })
}

fn download(url: &str, limit: u64) -> Result<Vec<u8>, String> {
    let r = get(url, "application/octet-stream")?;
    let mut buf = Vec::new();
    r.into_reader()
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Download abgebrochen: {e}"))?;
    Ok(buf)
}

/// Expected hash for `name` from a SHA256SUMS text.
pub fn expected_sha(sums: &str, name: &str) -> Option<String> {
    sums.lines().find_map(|l| {
        let mut it = l.split_whitespace();
        let h = it.next()?;
        let n = it.next()?.trim_start_matches('*');
        (n == name && h.len() == 64).then(|| h.to_ascii_lowercase())
    })
}

pub fn sha256_hex(data: &[u8]) -> String {
    let d = Sha256::digest(data);
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// Download, verify and replace the running executable. Returns the new version.
pub fn apply(av: &Available) -> Result<String, String> {
    let sums = String::from_utf8_lossy(&download(&av.sums_api, 1 << 20)?).into_owned();
    let want = expected_sha(&sums, &av.asset)
        .ok_or_else(|| format!("SHA256SUMS enthält {} nicht", av.asset))?;
    let data = download(&av.asset_api, 512 << 20)?;
    let got = sha256_hex(&data);
    if got != want {
        return Err(format!(
            "Prüfsumme stimmt nicht (erwartet {want}, erhalten {got}); Update verworfen"
        ));
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let dir = exe.parent().ok_or("Programmordner unbekannt")?;
    let tmp = dir.join(format!(".norn-trace-update-{}.tmp", std::process::id()));
    std::fs::write(&tmp, &data).map_err(|e| format!("{}: {e}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755));
    }
    let res = self_replace::self_replace(&tmp).map_err(|e| format!("Ersetzen fehlgeschlagen: {e}"));
    let _ = std::fs::remove_file(&tmp);
    res.map(|_| av.tag.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sums_parsing() {
        let s = format!(
            "{}  norn-trace-x86_64-unknown-linux-gnu\n{} *norn-trace-x86_64-pc-windows-msvc.exe\n",
            "a".repeat(64),
            "B".repeat(64)
        );
        assert_eq!(
            expected_sha(&s, "norn-trace-x86_64-unknown-linux-gnu"),
            Some("a".repeat(64))
        );
        assert_eq!(
            expected_sha(&s, "norn-trace-x86_64-pc-windows-msvc.exe"),
            Some("b".repeat(64))
        );
        assert_eq!(expected_sha(&s, "other"), None);
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
