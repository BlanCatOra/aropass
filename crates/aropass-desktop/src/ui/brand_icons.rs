//! Metadata-only brand icons for Windows entry rows and authenticator cards.
//!
//! Only the entry's service/title and website host are inspected. Passwords,
//! OTP secrets, usernames and notes never enter this module. Favicons are
//! fetched directly from the service's own `/favicon.ico` and cached locally.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use gpui_kit::{
    AnyElement, FontWeight, IntoElement, ParentElement, Styled, div, hsla, img, px,
};

use super::palette::Palette;
use super::widgets;

const KNOWN_DOMAINS: &[(&str, &str)] = &[
    ("github", "github.com"),
    ("gitlab", "gitlab.com"),
    ("steam", "steamcommunity.com"),
    ("google", "google.com"),
    ("microsoft", "microsoft.com"),
    ("cloudflare", "cloudflare.com"),
    ("proton", "proton.me"),
    ("figma", "figma.com"),
    ("notion", "notion.so"),
    ("amazon", "aws.amazon.com"),
    ("aws", "aws.amazon.com"),
    ("discord", "discord.com"),
    ("apple", "apple.com"),
    ("dropbox", "dropbox.com"),
    ("slack", "slack.com"),
    ("twitch", "twitch.tv"),
    ("reddit", "reddit.com"),
    ("openai", "openai.com"),
    ("binance", "binance.com"),
];

fn is_local_host(host: &str) -> bool {
    if host == "localhost" || host.ends_with(".local") || !host.contains('.') {
        return true;
    }
    let octets: Option<Vec<u8>> = host.split('.').map(|part| part.parse::<u8>().ok()).collect();
    let Some(octets) = octets else {
        return false;
    };
    if octets.len() != 4 {
        return false;
    }
    let (a, b) = (octets[0], octets[1]);
    a == 127
        || a == 10
        || a == 0
        || (a == 192 && b == 168)
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
}

fn host_from_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let with_scheme = if trimmed.contains("://") {
        trimmed.to_owned()
    } else {
        format!("https://{trimmed}")
    };
    let after_scheme = with_scheme.split_once("://")?.1;
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next()?;
    let host = host_port.split(':').next()?.to_ascii_lowercase();
    let host = host.trim_start_matches("www.").to_owned();
    if host.is_empty() { None } else { Some(host) }
}

/// Resolve a service host from non-secret metadata only.
#[must_use]
pub fn domain_for(name: &str, url: Option<&str>) -> Option<String> {
    if let Some(raw) = url
        && let Some(host) = host_from_url(raw)
        && !is_local_host(&host)
    {
        return Some(host);
    }
    let lowered = name.to_ascii_lowercase();
    KNOWN_DOMAINS
        .iter()
        .find(|(needle, _)| lowered.contains(needle))
        .map(|(_, domain)| (*domain).to_owned())
}

/// Collect the distinct domains a vault would need icons for.
pub fn domains_for_entries<'a>(
    entries: impl Iterator<Item = (&'a str, Option<&'a str>, Option<&'a str>)>,
) -> BTreeSet<String> {
    let mut domains = BTreeSet::new();
    for (title, issuer, url) in entries {
        if let Some(domain) = domain_for(title, url) {
            domains.insert(domain);
        }
        if let Some(issuer) = issuer
            && let Some(domain) = domain_for(issuer, None)
        {
            domains.insert(domain);
        }
    }
    domains
}

/// `%LOCALAPPDATA%\Aropass\brand_icons` (falling back to a temp folder).
#[must_use]
pub fn cache_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("APPDATA"))
        .map_or_else(std::env::temp_dir, PathBuf::from);
    base.join("Aropass").join("brand_icons")
}

fn supported_image(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a])
        || bytes.starts_with(&[0xff, 0xd8, 0xff])
        || bytes.starts_with(b"GIF87a")
        || bytes.starts_with(b"GIF89a")
        || bytes.starts_with(b"BM")
        || (bytes.len() >= 4 && bytes[0] == 0 && bytes[1] == 0 && bytes[2] == 1 && bytes[3] == 0)
        || (bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP")
}

/// Cached icon path when a non-empty, actually-decodable image file exists.
#[must_use]
pub fn cached_icon(domain: &str) -> Option<PathBuf> {
    let path = cache_dir().join(format!("{domain}.ico"));
    let meta = path.metadata().ok().filter(|meta| meta.len() > 0)?;
    if meta.len() > 262_144 {
        return None;
    }
    let mut head = [0u8; 12];
    let mut file = fs::File::open(&path).ok()?;
    use std::io::Read as _;
    let read = file.read(&mut head).ok()?;
    supported_image(&head[..read]).then_some(path)
}

/// Run the async favicon fetch on a dedicated Tokio runtime (the GPUI
/// background executor is not a Tokio reactor).
#[must_use]
pub fn fetch_blocking(domain: &str) -> bool {
    match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(runtime) => runtime.block_on(fetch_to_cache(domain.to_owned())),
        Err(_) => false,
    }
}

/// Download one favicon from the service itself to the local cache.
pub async fn fetch_to_cache(domain: String) -> bool {
    if cached_icon(&domain).is_some() {
        return true;
    }
    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::limited(3))
        .user_agent("Aropass-BrandIcon/1.0")
        .build()
    else {
        return false;
    };
    let Ok(response) = client
        .get(format!("https://{domain}/favicon.ico"))
        .header(reqwest::header::ACCEPT, "image/*")
        .send()
        .await
    else {
        return false;
    };
    if !response.status().is_success() {
        return false;
    }
    let Ok(bytes) = response.bytes().await else {
        return false;
    };
    if bytes.is_empty() || bytes.len() > 262_144 || !supported_image(&bytes) {
        return false;
    }
    let dir = cache_dir();
    if fs::create_dir_all(&dir).is_err() {
        return false;
    }
    let final_path = dir.join(format!("{domain}.ico"));
    let temp_path = dir.join(format!("{domain}.ico.part"));
    if fs::write(&temp_path, &bytes).is_err() {
        return false;
    }
    fs::rename(&temp_path, &final_path).is_ok()
}

/// Circular brand badge: real fetched favicon when cached, monogram fallback.
pub fn badge(
    name: &str,
    url: Option<&str>,
    badge_px: f32,
    p: Palette,
) -> AnyElement {
    let icon = domain_for(name, url).and_then(|domain| cached_icon(&domain));
    let inner = (badge_px * 0.62).round();
    let mut shell = div()
        .w(px(badge_px))
        .h(px(badge_px))
        .flex_shrink_0()
        .rounded_full()
        .bg(p.primary_container)
        .flex()
        .items_center()
        .justify_center()
        .overflow_hidden();
    if let Some(path) = icon {
        // A small warm-paper disc keeps dark navy brand marks (Proton, X,
        // etc.) legible in the dark palette too.
        shell = shell
            .bg(hsla(40.0 / 360.0, 0.20, 0.95, 1.0))
            .child(img(path).w(px(inner)).h(px(inner)));
    } else {
        let initial = name
            .trim()
            .chars()
            .next()
            .map_or_else(|| String::from("?"), |c| c.to_uppercase().collect());
        shell = shell.child(
            widgets::txt(initial)
                .text_size(px(badge_px * 0.40))
                .font_weight(FontWeight::BOLD)
                .text_color(p.on_primary_container),
        );
    }
    shell.into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_from_non_secret_metadata_and_skips_local_hosts() {
        assert_eq!(
            domain_for("GitHub", Some("https://github.com/login")).as_deref(),
            Some("github.com")
        );
        assert_eq!(domain_for("GitHub", None).as_deref(), Some("github.com"));
        assert_eq!(domain_for("Steam", None).as_deref(), Some("steamcommunity.com"));
        assert_eq!(
            domain_for("任意标题", Some("https://www.figma.com/files")).as_deref(),
            Some("figma.com")
        );
        assert_eq!(domain_for("Aropass Local Test", Some("http://127.0.0.1")), None);
        assert_eq!(domain_for("Home Router", Some("http://192.168.1.1")), None);
        assert_eq!(domain_for("Offline Note", None), None);
    }

    #[test]
    fn rejects_non_image_responses_before_caching() {
        assert!(supported_image(&[0, 0, 1, 0, 1, 0]));
        assert!(supported_image(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]));
        assert!(supported_image(&[0xff, 0xd8, 0xff, 0xe0]));
        assert!(!supported_image(b"<html>error</html>"));
        assert!(!supported_image(b""));
    }

    #[test]
    fn collects_unique_domains_from_title_issuer_and_url() {
        let domains = domains_for_entries(
            [
                ("GitHub", Some("GitHub"), Some("https://github.com/login")),
                ("Proton Mail", None, Some("https://mail.proton.me")),
                ("Any", Some("Cloudflare"), None),
                ("Offline", None, None),
            ]
            .into_iter(),
        );
        assert_eq!(
            domains.into_iter().collect::<Vec<_>>(),
            vec!["cloudflare.com", "github.com", "mail.proton.me"]
        );
    }
}
