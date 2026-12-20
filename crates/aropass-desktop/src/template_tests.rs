//! Unit tests for non-destructive entry templates and locale-independent
//! template folder categories. Kept out of `app.rs` so the `#[test]` macro
//! expansion does not sit at the end of that very large module.

use crate::app::{
    EntryTemplate, display_folder_name, normalize_folder_storage, plan_template_apply,
    template_for_folder,
};
use crate::i18n::Locale;

#[test]
fn template_categories_store_locale_independent_tokens() {
    for template in EntryTemplate::ALL {
        assert_eq!(template.canonical_folder(), template.label(Locale::En));
        for locale in Locale::ALL {
            assert_eq!(
                normalize_folder_storage(template.label(locale)),
                template.canonical_folder(),
                "{template:?} / {locale:?}"
            );
            assert_eq!(
                display_folder_name(template.canonical_folder(), locale),
                template.label(locale)
            );
        }
    }
    assert_eq!(
        normalize_folder_storage("  My custom folder "),
        "My custom folder"
    );
    assert_eq!(
        display_folder_name("  My custom folder ", Locale::Ja),
        "My custom folder"
    );
    assert_eq!(template_for_folder("   "), None);
}

#[test]
fn legacy_localized_template_folders_collapse_into_canonical_categories() {
    assert_eq!(normalize_folder_storage("SSH 密钥"), "SSH key");
    assert_eq!(normalize_folder_storage("SSH 鍵"), "SSH key");
    assert_eq!(normalize_folder_storage("Clé SSH"), "SSH key");
    assert_eq!(normalize_folder_storage("SSH key"), "SSH key");
    assert_eq!(normalize_folder_storage("银行卡"), "Bank card");
    assert_eq!(normalize_folder_storage("Carte bancaire"), "Bank card");
    assert_eq!(normalize_folder_storage("证件"), "ID document");
    assert_eq!(normalize_folder_storage("個人情報"), "Personal info");
    assert_eq!(display_folder_name("SSH 密钥", Locale::En), "SSH key");
    assert_eq!(display_folder_name("SSH key", Locale::Fr), "Clé SSH");
}

#[test]
fn template_click_fills_empty_fields_and_switches_untouched_auto_fill() {
    let first = plan_template_apply(EntryTemplate::SshKey, Locale::En, "", "", None, None);
    assert_eq!(first.folder.as_deref(), Some("SSH key"));
    assert_eq!(
        first.notes.as_deref(),
        Some(EntryTemplate::SshKey.notes(Locale::En))
    );
    assert!(!first.kept_user_text);

    // A second template replaces values still exactly equal to the previous auto-fill.
    let second = plan_template_apply(
        EntryTemplate::BankCard,
        Locale::En,
        first.folder.as_deref().unwrap_or_default(),
        first.notes.as_deref().unwrap_or_default(),
        first.folder.as_deref(),
        first.notes.as_deref(),
    );
    assert_eq!(second.folder.as_deref(), Some("Bank card"));
    assert_eq!(
        second.notes.as_deref(),
        Some(EntryTemplate::BankCard.notes(Locale::En))
    );
    assert!(!second.kept_user_text);
}

#[test]
fn template_click_never_overwrites_user_text_and_reports_it() {
    let blocked = plan_template_apply(
        EntryTemplate::Identity,
        Locale::En,
        "My folder",
        "my notes",
        Some("SSH key"),
        Some(EntryTemplate::SshKey.notes(Locale::En)),
    );
    assert_eq!(blocked.folder, None);
    assert_eq!(blocked.notes, None);
    assert!(blocked.kept_user_text);

    // Only notes were edited: the untouched auto-filled folder still switches.
    let partial = plan_template_apply(
        EntryTemplate::BankCard,
        Locale::En,
        "SSH key",
        "my notes",
        Some("SSH key"),
        Some(EntryTemplate::SshKey.notes(Locale::En)),
    );
    assert_eq!(partial.folder.as_deref(), Some("Bank card"));
    assert_eq!(partial.notes, None);
    assert!(partial.kept_user_text);

    // A field the user cleared is writable again.
    let cleared = plan_template_apply(
        EntryTemplate::SecureNote,
        Locale::ZhCn,
        "",
        "  ",
        Some("SSH key"),
        Some(EntryTemplate::SshKey.notes(Locale::En)),
    );
    assert_eq!(
        cleared.folder.as_deref(),
        Some(EntryTemplate::SecureNote.label(Locale::ZhCn))
    );
    assert_eq!(
        cleared.notes.as_deref(),
        Some(EntryTemplate::SecureNote.notes(Locale::ZhCn))
    );
    assert!(!cleared.kept_user_text);
}

#[test]
fn template_notes_skeletons_are_localized_in_every_locale() {
    for template in EntryTemplate::ALL {
        let english = template.notes(Locale::En);
        assert!(!english.is_empty());
        for locale in [Locale::ZhCn, Locale::Ja, Locale::Ko, Locale::Es, Locale::Fr] {
            let localized = template.notes(locale);
            assert!(!localized.is_empty());
            assert_ne!(localized, english, "{template:?} / {locale:?}");
        }
    }
}

#[test]
fn template_status_feedback_is_localized() {
    assert!(
        Locale::En
            .template_applied_status("SSH key")
            .contains("SSH key")
    );
    assert!(!Locale::ZhCn.template_kept_status().is_empty());
    for locale in Locale::ALL {
        assert!(!locale.template_applied_status("X").is_empty());
        assert!(!locale.template_kept_status().is_empty());
    }
}
