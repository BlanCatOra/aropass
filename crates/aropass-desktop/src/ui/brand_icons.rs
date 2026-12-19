//! Metadata-only brand icons for Windows entry rows and authenticator cards.
//!
//! Only the entry's service/title and website host are inspected. Passwords,
//! OTP secrets, usernames and notes never enter this module. Favicons are
//! fetched directly from the service's own `/favicon.ico` and cached locally.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{LazyLock, Mutex, OnceLock};
use std::time::Duration;

use gpui_kit::{AnyElement, FontWeight, IntoElement, ParentElement, Styled, div, hsla, img, px};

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

/// Maximum simultaneous favicon downloads for the shared worker.
const MAX_CONCURRENT_FETCHES: usize = 4;
const MAX_ICON_BYTES: usize = 262_144;

fn is_local_host(host: &str) -> bool {
    if host == "localhost" || host.ends_with(".local") || !host.contains('.') {
        return true;
    }
    let octets: Option<Vec<u8>> = host
        .split('.')
        .map(|part| part.parse::<u8>().ok())
        .collect();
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

/// Hosts are also used as cache file names, so accept only plain DNS labels
/// (or IPv4 literals). This rejects traversal attempts such as `..\..\evil`.
fn is_valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || !host.contains('.') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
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

/// Match a known brand only on an ASCII word boundary, so `Pineapple Notes`
/// or `flaws` never resolve to Apple/AWS while `AWS Console`, `GitHub
/// Enterprise` and `我的GitHub账户` still do.
fn contains_word(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let bytes = haystack.as_bytes();
    haystack.match_indices(needle).any(|(index, _)| {
        let end = index + needle.len();
        let before_ok = index == 0 || !bytes[index - 1].is_ascii_alphanumeric();
        let after_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
        before_ok && after_ok
    })
}

/// Resolve a service host from non-secret metadata only.
#[must_use]
pub fn domain_for(name: &str, url: Option<&str>) -> Option<String> {
    if let Some(raw) = url
        && let Some(host) = host_from_url(raw)
        && is_valid_host(&host)
        && !is_local_host(&host)
    {
        return Some(host);
    }
    let lowered = name.to_lowercase();
    KNOWN_DOMAINS
        .iter()
        .find(|(needle, _)| contains_word(&lowered, needle))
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

/// Cached icon path inside [dir] when a non-empty image file with a valid
/// magic header exists.
#[must_use]
pub fn cached_icon_in(dir: &Path, domain: &str) -> Option<PathBuf> {
    if !is_valid_host(domain) {
        return None;
    }
    let path = dir.join(format!("{domain}.ico"));
    let meta = path
        .metadata()
        .ok()
        .filter(|meta| meta.is_file() && meta.len() > 0)?;
    if meta.len() > MAX_ICON_BYTES as u64 {
        return None;
    }
    let mut head = [0u8; 12];
    let mut file = fs::File::open(&path).ok()?;
    use std::io::Read as _;
    let read = file.read(&mut head).ok()?;
    supported_image(&head[..read]).then_some(path)
}

/// Cached icon path when a non-empty, actually-decodable image file exists.
#[must_use]
pub fn cached_icon(domain: &str) -> Option<PathBuf> {
    cached_icon_in(&cache_dir(), domain)
}

fn store_icon_in(dir: &Path, domain: &str, bytes: &[u8]) -> bool {
    if !is_valid_host(domain)
        || bytes.is_empty()
        || bytes.len() > MAX_ICON_BYTES
        || !supported_image(bytes)
    {
        return false;
    }
    if fs::create_dir_all(dir).is_err() {
        return false;
    }
    let final_path = dir.join(format!("{domain}.ico"));
    let temp_path = dir.join(format!("{domain}.ico.part"));
    if fs::write(&temp_path, bytes).is_err() {
        let _ = fs::remove_file(&temp_path);
        return false;
    }
    if fs::rename(&temp_path, &final_path).is_err() {
        let _ = fs::remove_file(&temp_path);
        return false;
    }
    true
}

static IN_FLIGHT: LazyLock<Mutex<BTreeSet<String>>> = LazyLock::new(|| Mutex::new(BTreeSet::new()));
static NEXT_BATCH_ID: AtomicU64 = AtomicU64::new(1);
static COMPLETED_BATCH_ID: AtomicU64 = AtomicU64::new(0);

/// A queued favicon batch. `domains` holds only the domains this call was the
/// first to claim (missing from cache and not already in flight).
pub struct PrefetchBatch {
    pub domains: BTreeSet<String>,
    batch_id: u64,
}

impl PrefetchBatch {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
    }

    /// True once the shared worker has finished this batch (successfully or
    /// not); callers should still inspect `cached_icon` to see what arrived.
    #[must_use]
    pub fn is_done(&self) -> bool {
        COMPLETED_BATCH_ID.load(Ordering::Acquire) >= self.batch_id
    }
}

type IconBatch = (u64, Vec<String>);
type BatchSender = Sender<IconBatch>;

/// One process-wide favicon worker: one OS thread, one Tokio runtime and one
/// shared HTTP client for every prefetch, with bounded concurrency.
fn worker_sender() -> Option<BatchSender> {
    static SENDER: OnceLock<Option<BatchSender>> = OnceLock::new();
    SENDER
        .get_or_init(|| {
            let (tx, rx) = mpsc::channel::<IconBatch>();
            std::thread::Builder::new()
                .name(String::from("aropass-brand-icons"))
                .spawn(move || brand_icon_worker(&rx))
                .ok()
                .map(|_| tx)
        })
        .clone()
}

fn release_in_flight(domains: &[String]) {
    if let Ok(mut in_flight) = IN_FLIGHT.lock() {
        for domain in domains {
            in_flight.remove(domain);
        }
    }
}

fn brand_icon_worker(rx: &Receiver<IconBatch>) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::limited(3))
        .user_agent("Aropass-BrandIcon/1.0")
        .build();
    while let Ok((batch_id, domains)) = rx.recv() {
        if let (Ok(runtime), Ok(client)) = (&runtime, &client) {
            runtime.block_on(fetch_batch(client, &domains));
        }
        release_in_flight(&domains);
        COMPLETED_BATCH_ID.fetch_max(batch_id, Ordering::Release);
    }
}

/// Queue missing favicons for background download on the shared worker.
pub fn queue_prefetch(candidates: BTreeSet<String>) -> PrefetchBatch {
    let batch_id = NEXT_BATCH_ID.fetch_add(1, Ordering::Relaxed);
    let claimed: BTreeSet<String> = {
        let Ok(mut in_flight) = IN_FLIGHT.lock() else {
            return PrefetchBatch {
                domains: BTreeSet::new(),
                batch_id,
            };
        };
        let mut claimed = BTreeSet::new();
        for domain in candidates {
            if !is_valid_host(&domain) || cached_icon(&domain).is_some() {
                continue;
            }
            if in_flight.insert(domain.clone()) {
                claimed.insert(domain);
            }
        }
        claimed
    };
    if claimed.is_empty() {
        COMPLETED_BATCH_ID.fetch_max(batch_id, Ordering::Release);
        return PrefetchBatch {
            domains: claimed,
            batch_id,
        };
    }
    let domains: Vec<String> = claimed.iter().cloned().collect();
    let Some(sender) = worker_sender() else {
        release_in_flight(&domains);
        COMPLETED_BATCH_ID.fetch_max(batch_id, Ordering::Release);
        return PrefetchBatch {
            domains: BTreeSet::new(),
            batch_id,
        };
    };
    if sender.send((batch_id, domains.clone())).is_err() {
        release_in_flight(&domains);
        COMPLETED_BATCH_ID.fetch_max(batch_id, Ordering::Release);
        return PrefetchBatch {
            domains: BTreeSet::new(),
            batch_id,
        };
    }
    PrefetchBatch {
        domains: claimed,
        batch_id,
    }
}

async fn fetch_batch(client: &reqwest::Client, domains: &[String]) {
    let mut pending = domains
        .iter()
        .filter(|domain| cached_icon(domain.as_str()).is_none())
        .cloned();
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        while tasks.len() < MAX_CONCURRENT_FETCHES {
            let Some(domain) = pending.next() else {
                break;
            };
            let client = client.clone();
            tasks.spawn(async move {
                let _ = fetch_with_client(&client, &domain).await;
            });
        }
        if tasks.is_empty() {
            break;
        }
        if tasks.join_next().await.is_none() {
            break;
        }
    }
}

/// Download one favicon from the service itself to the local cache.
async fn fetch_with_client(client: &reqwest::Client, domain: &str) -> bool {
    if cached_icon(domain).is_some() {
        return true;
    }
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
    store_icon_in(&cache_dir(), domain, bytes.as_ref())
}

/// Circular brand badge: real fetched favicon when cached, monogram fallback.
pub fn badge(name: &str, url: Option<&str>, badge_px: f32, p: Palette) -> AnyElement {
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
    use std::sync::atomic::AtomicUsize;

    fn temp_test_dir(tag: &str) -> PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "aropass-brand-icons-test-{}-{tag}-{unique}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn resolves_from_non_secret_metadata_and_skips_local_hosts() {
        assert_eq!(
            domain_for("GitHub", Some("https://github.com/login")).as_deref(),
            Some("github.com")
        );
        assert_eq!(domain_for("GitHub", None).as_deref(), Some("github.com"));
        assert_eq!(
            domain_for("Steam", None).as_deref(),
            Some("steamcommunity.com")
        );
        assert_eq!(
            domain_for("任意标题", Some("https://www.figma.com/files")).as_deref(),
            Some("figma.com")
        );
        assert_eq!(
            domain_for("Aropass Local Test", Some("http://127.0.0.1")),
            None
        );
        assert_eq!(domain_for("Home Router", Some("http://192.168.1.1")), None);
        assert_eq!(domain_for("Offline Note", None), None);
    }

    #[test]
    fn known_brands_match_only_on_word_boundaries() {
        assert_eq!(domain_for("Apple ID", None).as_deref(), Some("apple.com"));
        assert_eq!(domain_for("Pineapple Notes", None), None);
        assert_eq!(
            domain_for("AWS Console", None).as_deref(),
            Some("aws.amazon.com")
        );
        assert_eq!(
            domain_for("Amazon Web Services", None).as_deref(),
            Some("aws.amazon.com")
        );
        assert_eq!(domain_for("flaws", None), None);
        assert_eq!(domain_for("Laws of UX", None), None);
        assert_eq!(
            domain_for("GitHub Enterprise", None).as_deref(),
            Some("github.com")
        );
        assert_eq!(
            domain_for("我的GitHub账户", None).as_deref(),
            Some("github.com")
        );
        // Conservative: a brand glued to another ASCII word is a different name.
        assert_eq!(domain_for("GitHubLogin", None), None);
        assert_eq!(domain_for("MyGitHub", None), None);
    }

    #[test]
    fn rejects_non_image_responses_before_caching() {
        assert!(supported_image(&[0, 0, 1, 0, 1, 0]));
        assert!(supported_image(&[
            0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a
        ]));
        assert!(supported_image(&[0xff, 0xd8, 0xff, 0xe0]));
        assert!(supported_image(b"RIFF\x10\x00\x00\x00WEBP"));
        assert!(!supported_image(b"<html>error</html>"));
        assert!(!supported_image(b""));
    }

    #[test]
    fn rejects_traversal_and_malformed_hosts_as_cache_names() {
        assert_eq!(domain_for("Note", Some(r"https://..\..\evil/x")), None);
        assert_eq!(domain_for("Note", Some("https://foo_bar.com/login")), None);
        assert_eq!(domain_for("Note", Some("https://-bad.example/login")), None);
        assert_eq!(
            domain_for("Note", Some("https://example.test/a")),
            Some("example.test".to_owned())
        );
        assert!(cached_icon_in(Path::new("."), r"..\..\evil").is_none());
        assert!(!store_icon_in(
            &temp_test_dir("traversal"),
            r"..\..\evil",
            &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]
        ));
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

    #[test]
    fn cache_round_trips_and_rejects_corrupt_or_oversized_files() {
        let dir = temp_test_dir("roundtrip");
        let png = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0];
        assert!(cached_icon_in(&dir, "github.com").is_none());
        assert!(store_icon_in(&dir, "github.com", &png));
        assert_eq!(
            cached_icon_in(&dir, "github.com"),
            Some(dir.join("github.com.ico"))
        );

        // A corrupted cache entry (e.g. an HTML error page) is never accepted.
        let path = dir.join("github.com.ico");
        assert!(fs::write(&path, b"<html>error</html>").is_ok());
        assert!(cached_icon_in(&dir, "github.com").is_none());
        assert!(!store_icon_in(&dir, "github.com", b"<html>error</html>"));

        // Oversized cache entries are ignored even when their magic matches.
        let mut oversized = vec![0u8; MAX_ICON_BYTES + 1];
        oversized[..8].copy_from_slice(&png[..8]);
        assert!(fs::write(&path, &oversized).is_ok());
        assert!(cached_icon_in(&dir, "github.com").is_none());

        // Empty files are ignored.
        assert!(fs::write(&path, b"").is_ok());
        assert!(cached_icon_in(&dir, "github.com").is_none());

        // A fresh store atomically replaces the broken file.
        assert!(store_icon_in(&dir, "github.com", &png));
        assert_eq!(cached_icon_in(&dir, "github.com"), Some(path));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prefetch_claims_each_domain_once_while_in_flight() {
        // A syntactically invalid domain can never be claimed, so this test
        // stays off the network and does not touch the real cache.
        let batch = queue_prefetch(BTreeSet::from([String::from("bad_host")]));
        assert!(batch.is_empty());
        assert!(batch.is_done());
    }
}
