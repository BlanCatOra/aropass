//! Realistic sample vault used by the "Open Demo Vault" preview.
//!
//! The data is fictional but shaped like a real person's vault: password logins
//! with weak and reused secrets, TOTP authenticators, and a Steam Guard entry so
//! every screen (including Watchtower) has something meaningful to show.

use aropass_core::{VaultEntry, VaultSnapshot};
use aropass_otp::{OtpAccount, OtpAlgorithm, OtpKind, decode_base32_secret};

const BASE_TS_MS: u64 = 1_780_000_000_000;

fn totp(issuer: &str, account: &str, secret_b32: &str, digits: u8, period: u64) -> Option<OtpAccount> {
    let secret = decode_base32_secret(secret_b32).ok()?;
    Some(OtpAccount {
        issuer: issuer.to_owned(),
        account_name: account.to_owned(),
        secret,
        algorithm: OtpAlgorithm::Sha1,
        digits,
        kind: OtpKind::Totp { period },
    })
}

fn steam(account: &str, secret_b32: &str) -> Option<OtpAccount> {
    let secret = decode_base32_secret(secret_b32).ok()?;
    Some(OtpAccount {
        issuer: "Steam".to_owned(),
        account_name: account.to_owned(),
        secret,
        algorithm: OtpAlgorithm::Sha1,
        digits: 5,
        kind: OtpKind::Steam { period: 30 },
    })
}

struct Spec {
    id: &'static str,
    title: &'static str,
    username: &'static str,
    password: &'static str,
    url: Option<&'static str>,
    folder: Option<&'static str>,
    notes: &'static str,
    favorite: bool,
    otp: Option<(&'static str, &'static str)>,
    steam: Option<(&'static str, &'static str)>,
}

const SPECS: &[Spec] = &[
    Spec {
        id: "demo-github",
        title: "GitHub",
        username: "chen@aropass.dev",
        password: "Tr0ub4dor&3-xtqL",
        url: Some("https://github.com"),
        folder: Some("Work"),
        notes: "Personal account. Recovery codes are in the offline safe.",
        favorite: true,
        otp: Some(("GitHub", "chen@aropass.dev")),
        steam: None,
    },
    Spec {
        id: "demo-steam",
        title: "Steam",
        username: "chen_plays",
        password: "V7!qLm2#Rs9@Bn",
        url: Some("https://store.steampowered.com"),
        folder: Some("Personal"),
        notes: "Steam Guard mobile authenticator replaced by Aropass.",
        favorite: true,
        otp: None,
        steam: Some(("chen_plays", "JBSWY3DPEHPK3PXP")),
    },
    Spec {
        id: "demo-proton",
        title: "Proton Mail",
        username: "chen@proton.me",
        password: "Correct-Horse-Battery-9",
        url: Some("https://mail.proton.me"),
        folder: Some("Personal"),
        notes: "Primary mailbox, alias routing configured.",
        favorite: true,
        otp: None,
        steam: None,
    },
    Spec {
        id: "demo-aws",
        title: "AWS Console",
        username: "chen-ops",
        password: "figma1234",
        url: Some("https://console.aws.amazon.com"),
        folder: Some("Work"),
        notes: "Shared billing account, MFA required by policy.",
        favorite: false,
        otp: None,
        steam: None,
    },
    Spec {
        id: "demo-figma",
        title: "Figma",
        username: "chen@aropass.dev",
        password: "figma1234",
        url: Some("https://figma.com"),
        folder: Some("Work"),
        notes: "Design team seat.",
        favorite: false,
        otp: None,
        steam: None,
    },
    Spec {
        id: "demo-notion",
        title: "Notion",
        username: "chen@aropass.dev",
        password: "notionnotion",
        url: Some("https://notion.so"),
        folder: Some("Work"),
        notes: "Team workspace, guest access is read-only.",
        favorite: false,
        otp: None,
        steam: None,
    },
    Spec {
        id: "demo-cloudflare",
        title: "Cloudflare",
        username: "ops@aropass.dev",
        password: "Anoth3r#Secret-Zq",
        url: Some("https://dash.cloudflare.com"),
        folder: Some("Work"),
        notes: "DNS for aropass.dev and the staging zone.",
        favorite: false,
        otp: Some(("Cloudflare", "ops@aropass.dev")),
        steam: None,
    },
    Spec {
        id: "demo-bank",
        title: "Cathay Bank",
        username: "chen-personal",
        password: "bank2024",
        url: Some("https://online.example-bank.com"),
        folder: Some("Finance"),
        notes: "Statement password changes every quarter.",
        favorite: false,
        otp: None,
        steam: None,
    },
    Spec {
        id: "demo-router",
        title: "Home Router",
        username: "admin",
        password: "admin",
        url: Some("http://192.168.1.1"),
        folder: Some("Home"),
        notes: "Firmware 3.2.11, WPA3 enabled.",
        favorite: false,
        otp: None,
        steam: None,
    },
    Spec {
        id: "demo-1password-migrate",
        title: "Old Bitwarden Export",
        username: "chen",
        password: "figma1234",
        url: None,
        folder: Some("Archive"),
        notes: "Imported from the 2023 migration, safe to delete.",
        favorite: false,
        otp: None,
        steam: None,
    },
];

/// Build the in-memory demo vault snapshot.
#[must_use]
pub fn demo_snapshot() -> VaultSnapshot {
    let mut snapshot = VaultSnapshot::default();
    for (index, spec) in SPECS.iter().enumerate() {
        let otp = match (spec.otp, spec.steam) {
            (Some((issuer, account)), _) => totp(issuer, account, "JBSWY3DPEHPK3PXP", 6, 30),
            (None, Some((account, secret))) => steam(account, secret),
            (None, None) => None,
        };
        let entry = VaultEntry {
            id: spec.id.to_owned(),
            title: spec.title.to_owned(),
            username: spec.username.to_owned(),
            password: spec.password.to_owned(),
            url: spec.url.map(str::to_owned),
            notes: spec.notes.to_owned(),
            otp,
            folder: spec.folder.map(str::to_owned),
            favorite: spec.favorite,
            updated_at_ms: BASE_TS_MS + (index as u64) * 90_000,
            deleted_at_ms: None,
            attachments: Vec::new(),
            passkeys: Vec::new(),
        };
        snapshot.entries.insert(entry.id.clone(), entry);
    }
    snapshot
}

/// Demo vault master password used when the sample vault is synced over WebDAV.
pub const DEMO_PASSWORD: &str = "demo-master-password";
