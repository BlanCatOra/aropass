//! KeePass 2.x plain XML portability codec built on `quick-xml`.
//!
//! * [`import_keepass_xml`] walks `<KeePassFile><Root><Group>…` safely (no DTD
//!   expansion, no recursion, no panics) and maps groups to `/`-joined folder
//!   paths, skipping the database root group and anything under `Recycle Bin`.
//! * [`export_keepass_xml`] writes a well-formed document through
//!   `quick_xml::Writer`, so `<`, `>`, `&`, `"` and `'` are escaped correctly
//!   and survive a round-trip through [`import_keepass_xml`].

use std::collections::BTreeMap;
use std::io::Write;

use aropass_otp::to_otpauth_uri;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use quick_xml::Writer;
use quick_xml::XmlVersion;
use quick_xml::events::{BytesDecl, BytesEnd, BytesRef, BytesStart, BytesText, Event};
use quick_xml::name::QName;
use quick_xml::reader::Reader;

use super::{ImportExportError, decode_bw_totp};
use crate::{MAX_ATTACHMENT_BYTES, VaultAttachment, VaultEntry, VaultSnapshot};

/// Lowercased, namespace-stripped local tag name of an element.
pub(super) fn local_name(qname: QName<'_>) -> String {
    let raw: &[u8] = qname.as_ref();
    let local = match raw.iter().position(|b| *b == b':') {
        Some(idx) => raw.get(idx.saturating_add(1)..).unwrap_or(raw),
        None => raw,
    };
    String::from_utf8_lossy(local).to_ascii_lowercase()
}

/// Resolves an XML entity/character reference into its literal text.
///
/// Only the five predefined XML entities and numeric character references are
/// accepted; anything else is rejected so a crafted `<!DOCTYPE>` entity bomb
/// can never be expanded.
pub(super) fn entity_to_string(reference: &BytesRef<'_>) -> Result<String, ImportExportError> {
    if let Some(ch) = reference
        .resolve_char_ref()
        .map_err(|e| ImportExportError::InvalidXml(e.to_string()))?
    {
        return Ok(ch.to_string());
    }
    let name = reference
        .decode()
        .map_err(|e| ImportExportError::InvalidXml(e.to_string()))?;
    match name.as_ref() {
        "amp" => Ok("&".to_owned()),
        "lt" => Ok("<".to_owned()),
        "gt" => Ok(">".to_owned()),
        "quot" => Ok("\"".to_owned()),
        "apos" => Ok("'".to_owned()),
        other => Err(ImportExportError::InvalidXml(format!(
            "unsupported XML entity reference &{other};"
        ))),
    }
}

/// Reads a `Protected` attribute value from an element, if present.
pub(super) fn has_protected_attr(start: &BytesStart<'_>) -> bool {
    for attr in start.attributes().with_checks(false) {
        let Ok(attr) = attr else { continue };
        if !attr.key.as_ref().eq_ignore_ascii_case(b"protected") {
            continue;
        }
        if let Ok(value) = attr.normalized_value(XmlVersion::Implicit1_0) {
            let value = value.trim();
            return value.eq_ignore_ascii_case("true") || value.eq_ignore_ascii_case("yes");
        }
    }
    false
}

/// Reads a `Ref` attribute value from an element, if present.
fn attr_value(start: &BytesStart<'_>, key: &[u8]) -> Option<String> {
    for attr in start.attributes().with_checks(false) {
        let Ok(attr) = attr else { continue };
        if attr.key.as_ref().eq_ignore_ascii_case(key) {
            return attr
                .normalized_value(XmlVersion::Implicit1_0)
                .ok()
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty());
        }
    }
    None
}

/// One `<String><Key>…</Key><Value>…</Value></String>` field of a KeePass entry.
struct StringField {
    key: String,
    value: String,
    protected: bool,
}

/// One `<Binary><Key>…</Key><Value[ Ref="n"]>…</Value></Binary>` element.
struct BinaryField {
    key: String,
    value: String,
    reference: Option<String>,
}

/// Collects the `<Key>`/`<Value>` pair of a `<String>` element.
fn read_string_element(reader: &mut Reader<&[u8]>) -> Result<StringField, ImportExportError> {
    let mut key = String::new();
    let mut value = String::new();
    let mut protected = false;
    // 1 = inside <Key>, 2 = inside <Value>
    let mut capturing: u8 = 0;

    loop {
        match reader
            .read_event()
            .map_err(|e| ImportExportError::InvalidXml(e.to_string()))?
        {
            Event::Start(start) => match local_name(start.name()).as_str() {
                "key" => capturing = 1,
                "value" => {
                    capturing = 2;
                    protected = has_protected_attr(&start);
                }
                _ => {}
            },
            Event::Empty(start) => {
                if local_name(start.name()) == "value" {
                    protected = has_protected_attr(&start);
                }
            }
            Event::End(end) => match local_name(end.name()).as_str() {
                "key" | "value" => capturing = 0,
                "string" => return Ok(StringField { key, value, protected }),
                _ => {}
            },
            Event::Text(text) => {
                let decoded = text
                    .xml10_content()
                    .map_err(|e| ImportExportError::InvalidXml(e.to_string()))?;
                match capturing {
                    1 => key.push_str(&decoded),
                    2 => value.push_str(&decoded),
                    _ => {}
                }
            }
            Event::CData(cdata) => {
                let decoded = cdata
                    .decode()
                    .map_err(|e| ImportExportError::InvalidXml(e.to_string()))?;
                match capturing {
                    1 => key.push_str(&decoded),
                    2 => value.push_str(&decoded),
                    _ => {}
                }
            }
            Event::GeneralRef(reference) => {
                let decoded = entity_to_string(&reference)?;
                match capturing {
                    1 => key.push_str(&decoded),
                    2 => value.push_str(&decoded),
                    _ => {}
                }
            }
            Event::Eof => {
                return Err(ImportExportError::InvalidXml(
                    "unexpected end of document inside <String>".to_owned(),
                ));
            }
            _ => {}
        }
    }
}

/// Collects the `<Key>`/`<Value>` pair of an entry `<Binary>` element.
fn read_binary_element(reader: &mut Reader<&[u8]>) -> Result<BinaryField, ImportExportError> {
    let mut key = String::new();
    let mut value = String::new();
    let mut reference = None;
    let mut capturing: u8 = 0;

    loop {
        match reader
            .read_event()
            .map_err(|e| ImportExportError::InvalidXml(e.to_string()))?
        {
            Event::Start(start) => match local_name(start.name()).as_str() {
                "key" => capturing = 1,
                "value" => {
                    capturing = 2;
                    reference = attr_value(&start, b"Ref");
                }
                _ => {}
            },
            Event::Empty(start) => {
                if local_name(start.name()) == "value" {
                    reference = attr_value(&start, b"Ref");
                }
            }
            Event::End(end) => match local_name(end.name()).as_str() {
                "key" | "value" => capturing = 0,
                "binary" => {
                    return Ok(BinaryField {
                        key,
                        value,
                        reference,
                    });
                }
                _ => {}
            },
            Event::Text(text) => {
                let decoded = text
                    .xml10_content()
                    .map_err(|e| ImportExportError::InvalidXml(e.to_string()))?;
                match capturing {
                    1 => key.push_str(&decoded),
                    2 => value.push_str(&decoded),
                    _ => {}
                }
            }
            Event::CData(cdata) => {
                let decoded = cdata
                    .decode()
                    .map_err(|e| ImportExportError::InvalidXml(e.to_string()))?;
                match capturing {
                    1 => key.push_str(&decoded),
                    2 => value.push_str(&decoded),
                    _ => {}
                }
            }
            Event::GeneralRef(ref_entry) => {
                let decoded = entity_to_string(&ref_entry)?;
                match capturing {
                    1 => key.push_str(&decoded),
                    2 => value.push_str(&decoded),
                    _ => {}
                }
            }
            Event::Eof => {
                return Err(ImportExportError::InvalidXml(
                    "unexpected end of document inside <Binary>".to_owned(),
                ));
            }
            _ => {}
        }
    }
}

/// Accumulates a single `<Entry>` while the XML cursor is inside it.
struct EntryParts {
    folder: Option<String>,
    recycle_bin: bool,
    uuid: String,
    title: String,
    username: String,
    password: String,
    url: Option<String>,
    notes: String,
    otp_source: Option<String>,
    attachments: Vec<VaultAttachment>,
    attachment_seq: usize,
}

impl EntryParts {
    fn new(folder: Option<String>, recycle_bin: bool) -> Self {
        Self {
            folder,
            recycle_bin,
            uuid: String::new(),
            title: String::new(),
            username: String::new(),
            password: String::new(),
            url: None,
            notes: String::new(),
            otp_source: None,
            attachments: Vec::new(),
            attachment_seq: 0,
        }
    }

    fn apply_string(&mut self, field: &StringField) {
        let key = field.key.trim().to_ascii_lowercase();
        let value = if field.protected {
            // Protected (encrypted) values are only meaningful inside a KDBX
            // container, where they are already transparently decrypted before
            // reaching this codec. A raw XML file that still carries
            // `Protected="True"` is treated as ciphertext we cannot use.
            String::new()
        } else {
            field.value.clone()
        };
        match key.as_str() {
            "title" => self.title = value,
            "username" => self.username = value,
            "password" => self.password = value,
            "url" => {
                let trimmed = value.trim().to_owned();
                self.url = if trimmed.is_empty() { None } else { Some(trimmed) };
            }
            "notes" => self.notes = value,
            "otp" | "otpauth" | "totp" | "totp seed" | "timeotp-secret" | "timeotp-secret-base32"
            | "timeotp-secret-hex"
                if self.otp_source.is_none() && !value.trim().is_empty() =>
            {
                self.otp_source = Some(value);
            }
            _ => {}
        }
    }

    fn apply_binary(&mut self, field: &BinaryField, now_ms: u64) {
        if field.reference.is_some() {
            // Stored in a KDBX 4 inner-header binary pool; not resolvable from
            // a bare XML document.
            return;
        }
        let raw_value = field.value.trim();
        if raw_value.is_empty() {
            return;
        }
        let Ok(bytes) = BASE64_STANDARD.decode(raw_value) else {
            return;
        };
        if bytes.len() > MAX_ATTACHMENT_BYTES {
            return;
        }
        let filename = field.key.trim();
        if filename.is_empty() {
            return;
        }
        self.attachment_seq = self.attachment_seq.saturating_add(1);
        let id = format!("keepass-binary-{}-{}", self.attachment_seq, now_ms);
        if let Ok(attachment) = VaultAttachment::from_bytes(
            id,
            filename.to_owned(),
            "application/octet-stream".to_owned(),
            &bytes,
            now_ms,
        ) {
            self.attachments.push(attachment);
        }
    }

    fn finish(self, seq: usize, now_ms: u64) -> Result<Option<VaultEntry>, ImportExportError> {
        if self.recycle_bin {
            return Ok(None);
        }
        let uuid = self.uuid.trim();
        let id = if uuid.is_empty() {
            format!("keepass-import-{seq}-{now_ms}")
        } else {
            uuid.to_owned()
        };
        let otp = decode_bw_totp(self.otp_source.as_deref(), &self.title, &self.username)?;
        Ok(Some(VaultEntry {
            id,
            title: self.title,
            username: self.username,
            password: self.password,
            url: self.url,
            notes: self.notes,
            otp,
            folder: self.folder,
            favorite: false,
            updated_at_ms: now_ms,
            deleted_at_ms: None,
            attachments: self.attachments,
            passkeys: Vec::new(),
        }))
    }
}

/// Tracks the currently open `<Group>` element.
#[derive(Default)]
struct GroupCtx {
    name: String,
}

/// Skips the outermost database root group (`Database` / `Root` / `<DatabaseName>`).
fn folder_path(groups: &[GroupCtx]) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for group in groups.iter().skip(1) {
        let trimmed = group.name.trim();
        if !trimmed.is_empty() {
            parts.push(trimmed);
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn in_recycle_bin(groups: &[GroupCtx]) -> bool {
    groups.iter().any(|group| {
        let name = group.name.trim();
        name.eq_ignore_ascii_case("recycle bin") || name.eq_ignore_ascii_case("recyclebin")
    })
}

/// What the running capture is currently filling.
#[derive(Clone, Copy)]
enum Capture {
    GroupName,
    EntryUuid,
}

impl Capture {
    const fn element(self) -> &'static str {
        match self {
            Self::GroupName => "name",
            Self::EntryUuid => "uuid",
        }
    }
}

/// Imports entries from a KeePass 2.x plain XML export.
///
/// Group nesting is flattened into `/`-joined folder names (the database root
/// group is not part of the path), subtree `Recycle Bin` entries are skipped,
/// and `otp` / `TimeOtp-Secret-Base32` / `otpauth://` fields are decoded into
/// live TOTP accounts.
pub fn import_keepass_xml(
    xml_text: &str,
    now_ms: u64,
) -> Result<Vec<VaultEntry>, ImportExportError> {
    if xml_text.trim().is_empty() {
        return Err(ImportExportError::InvalidXml(
            "empty KeePass XML document".to_owned(),
        ));
    }

    let mut reader = Reader::from_str(xml_text);
    reader.config_mut().check_end_names = true;

    let mut stack: Vec<String> = Vec::new();
    let mut groups: Vec<GroupCtx> = Vec::new();
    let mut meta_depth: usize = 0;
    let mut entry: Option<EntryParts> = None;
    let mut capture: Option<Capture> = None;
    let mut buffer = String::new();
    let mut entries: Vec<VaultEntry> = Vec::new();
    let mut seq: usize = 0;
    let mut saw_element = false;

    loop {
        let event = reader
            .read_event()
            .map_err(|e| ImportExportError::InvalidXml(e.to_string()))?;

        match event {
            Event::Eof => {
                if let Some(unclosed) = stack.last() {
                    return Err(ImportExportError::InvalidXml(format!(
                        "unclosed <{unclosed}> element at end of document"
                    )));
                }
                if !saw_element {
                    return Err(ImportExportError::InvalidXml(
                        "document contains no XML elements".to_owned(),
                    ));
                }
                break;
            }
            Event::Start(ref start) => {
                saw_element = true;
                let name = local_name(start.name());
                let parent = stack.last().cloned().unwrap_or_default();
                match name.as_str() {
                    "meta" => meta_depth = meta_depth.saturating_add(1),
                    "group" if meta_depth == 0 => groups.push(GroupCtx::default()),
                    "entry" if meta_depth == 0 => {
                        entry = Some(EntryParts::new(
                            folder_path(&groups),
                            in_recycle_bin(&groups),
                        ));
                    }
                    "name" if parent == "group" => {
                        buffer.clear();
                        capture = Some(Capture::GroupName);
                    }
                    "uuid" if parent == "entry" => {
                        buffer.clear();
                        capture = Some(Capture::EntryUuid);
                    }
                    "string" if parent == "entry" => {
                        let field = read_string_element(&mut reader)?;
                        if let Some(parts) = entry.as_mut() {
                            parts.apply_string(&field);
                        }
                        continue;
                    }
                    "binary" if parent == "entry" => {
                        let field = read_binary_element(&mut reader)?;
                        if let Some(parts) = entry.as_mut() {
                            parts.apply_binary(&field, now_ms);
                        }
                        continue;
                    }
                    _ => {}
                }
                stack.push(name);
            }
            Event::End(ref end) => {
                saw_element = true;
                let name = local_name(end.name());

                if let Some(active) = capture
                    && active.element() == name
                {
                    match active {
                        Capture::GroupName => {
                            if let Some(group) = groups.last_mut()
                                && group.name.is_empty()
                            {
                                group.name = core::mem::take(&mut buffer);
                            }
                        }
                        Capture::EntryUuid => {
                            if let Some(parts) = entry.as_mut()
                                && parts.uuid.is_empty()
                            {
                                parts.uuid = core::mem::take(&mut buffer);
                            }
                        }
                    }
                    buffer.clear();
                    capture = None;
                }

                if name == "meta" && meta_depth > 0 {
                    meta_depth -= 1;
                }
                if stack.last().is_some_and(|open| *open == name) {
                    stack.pop();
                }
                if name == "group" && meta_depth == 0 {
                    groups.pop();
                }
                if name == "entry" && meta_depth == 0
                    && let Some(parts) = entry.take()
                    && let Some(built) = parts.finish(seq, now_ms)?
                {
                    entries.push(built);
                    seq = seq.saturating_add(1);
                }
            }
            Event::Text(ref text) => {
                if capture.is_some() {
                    let decoded = text
                        .xml10_content()
                        .map_err(|e| ImportExportError::InvalidXml(e.to_string()))?;
                    buffer.push_str(&decoded);
                }
            }
            Event::CData(ref cdata) => {
                if capture.is_some() {
                    let decoded = cdata
                        .decode()
                        .map_err(|e| ImportExportError::InvalidXml(e.to_string()))?;
                    buffer.push_str(&decoded);
                }
            }
            Event::GeneralRef(ref reference) => {
                // Every entity reference is validated (never expanded), so a
                // crafted `<!DOCTYPE>` entity bomb can never be triggered.
                let decoded = entity_to_string(reference)?;
                if capture.is_some() {
                    buffer.push_str(&decoded);
                }
            }
            _ => {}
        }
    }

    Ok(entries)
}

/// Tree node used to emit nested KeePass groups from flat `/`-joined folders.
#[derive(Default)]
struct GroupNode<'a> {
    children: BTreeMap<String, GroupNode<'a>>,
    entries: Vec<&'a VaultEntry>,
}

fn write_element<W: Write>(
    writer: &mut Writer<W>,
    name: &str,
    text: &str,
) -> Result<(), ImportExportError> {
    writer
        .write_event(Event::Start(BytesStart::new(name)))
        .and_then(|()| writer.write_event(Event::Text(BytesText::new(text))))
        .and_then(|()| writer.write_event(Event::End(BytesEnd::new(name))))
        .map_err(|e| ImportExportError::InvalidXml(format!("failed to encode KeePass XML: {e}")))
}

fn write_entry<W: Write>(
    writer: &mut Writer<W>,
    entry: &VaultEntry,
) -> Result<(), ImportExportError> {
    writer
        .write_event(Event::Start(BytesStart::new("Entry")))
        .map_err(|e| ImportExportError::InvalidXml(format!("failed to encode KeePass XML: {e}")))?;
    write_element(writer, "UUID", &entry.id)?;

    let mut fields: Vec<(&str, String)> = vec![
        ("Title", entry.title.clone()),
        ("UserName", entry.username.clone()),
        ("Password", entry.password.clone()),
    ];
    if let Some(url) = entry.url.as_deref().filter(|u| !u.trim().is_empty()) {
        fields.push(("URL", url.to_owned()));
    }
    if !entry.notes.is_empty() {
        fields.push(("Notes", entry.notes.clone()));
    }
    if let Some(otp) = entry.otp.as_ref() {
        let uri = to_otpauth_uri(otp).map_err(|e| ImportExportError::InvalidOtp(e.to_string()))?;
        fields.push(("otp", uri));
    }

    for (key, value) in fields {
        writer
            .write_event(Event::Start(BytesStart::new("String")))
            .map_err(|e| {
                ImportExportError::InvalidXml(format!("failed to encode KeePass XML: {e}"))
            })?;
        write_element(writer, "Key", key)?;
        write_element(writer, "Value", &value)?;
        writer.write_event(Event::End(BytesEnd::new("String"))).map_err(|e| {
            ImportExportError::InvalidXml(format!("failed to encode KeePass XML: {e}"))
        })?;
    }

    for attachment in &entry.attachments {
        let Ok(bytes) = attachment.decode_bytes() else {
            continue;
        };
        writer
            .write_event(Event::Start(BytesStart::new("Binary")))
            .map_err(|e| {
                ImportExportError::InvalidXml(format!("failed to encode KeePass XML: {e}"))
            })?;
        write_element(writer, "Key", &attachment.filename)?;
        write_element(writer, "Value", &BASE64_STANDARD.encode(bytes))?;
        writer.write_event(Event::End(BytesEnd::new("Binary"))).map_err(|e| {
            ImportExportError::InvalidXml(format!("failed to encode KeePass XML: {e}"))
        })?;
    }

    writer
        .write_event(Event::End(BytesEnd::new("Entry")))
        .map_err(|e| ImportExportError::InvalidXml(format!("failed to encode KeePass XML: {e}")))?;
    Ok(())
}

fn write_group<W: Write>(
    writer: &mut Writer<W>,
    node: &GroupNode<'_>,
    name: &str,
) -> Result<(), ImportExportError> {
    writer
        .write_event(Event::Start(BytesStart::new("Group")))
        .map_err(|e| ImportExportError::InvalidXml(format!("failed to encode KeePass XML: {e}")))?;
    write_element(writer, "Name", name)?;
    for entry in &node.entries {
        write_entry(writer, entry)?;
    }
    for (child_name, child) in &node.children {
        write_group(writer, child, child_name)?;
    }
    writer
        .write_event(Event::End(BytesEnd::new("Group")))
        .map_err(|e| ImportExportError::InvalidXml(format!("failed to encode KeePass XML: {e}")))?;
    Ok(())
}

/// Exports active (non-deleted) entries into a KeePass 2.x plain XML document.
///
/// Folders become nested `<Group>` elements and unfiled entries live directly
/// in the top-level `Aropass` group, so a round-trip through
/// [`import_keepass_xml`] preserves folder, title, username, password, URL,
/// notes and the `otpauth://` 2FA URI. XML special characters are escaped by
/// the writer.
pub fn export_keepass_xml(snapshot: &VaultSnapshot) -> Result<String, ImportExportError> {
    let mut root = GroupNode::default();

    for entry in snapshot.entries.values().filter(|e| !e.is_deleted()) {
        let Some(folder) = entry
            .folder
            .as_deref()
            .map(str::trim)
            .filter(|f| !f.is_empty())
        else {
            root.entries.push(entry);
            continue;
        };
        let mut cursor = &mut root;
        for segment in folder.split('/').map(str::trim).filter(|s| !s.is_empty()) {
            cursor = cursor.children.entry(segment.to_owned()).or_default();
        }
        cursor.entries.push(entry);
    }

    let mut writer = Writer::new_with_indent(Vec::new(), b' ', 2);
    writer
        .write_event(Event::Decl(BytesDecl::new("1.0", Some("utf-8"), None)))
        .map_err(|e| ImportExportError::InvalidXml(format!("failed to encode KeePass XML: {e}")))?;
    writer
        .write_event(Event::Start(BytesStart::new("KeePassFile")))
        .map_err(|e| ImportExportError::InvalidXml(format!("failed to encode KeePass XML: {e}")))?;
    writer
        .write_event(Event::Start(BytesStart::new("Meta")))
        .map_err(|e| ImportExportError::InvalidXml(format!("failed to encode KeePass XML: {e}")))?;
    write_element(&mut writer, "Generator", "Aropass")?;
    write_element(&mut writer, "DatabaseName", "Aropass")?;
    writer
        .write_event(Event::End(BytesEnd::new("Meta")))
        .map_err(|e| ImportExportError::InvalidXml(format!("failed to encode KeePass XML: {e}")))?;
    writer
        .write_event(Event::Start(BytesStart::new("Root")))
        .map_err(|e| ImportExportError::InvalidXml(format!("failed to encode KeePass XML: {e}")))?;
    write_group(&mut writer, &root, "Aropass")?;
    writer
        .write_event(Event::End(BytesEnd::new("Root")))
        .map_err(|e| ImportExportError::InvalidXml(format!("failed to encode KeePass XML: {e}")))?;
    writer
        .write_event(Event::End(BytesEnd::new("KeePassFile")))
        .map_err(|e| ImportExportError::InvalidXml(format!("failed to encode KeePass XML: {e}")))?;

    String::from_utf8(writer.into_inner()).map_err(|e| {
        ImportExportError::InvalidXml(format!("KeePass XML writer produced invalid UTF-8: {e}"))
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use aropass_otp::{OtpAlgorithm, OtpKind};

    use super::*;
    use crate::OtpAccount;

    fn sample_snapshot() -> VaultSnapshot {
        let mut snap = VaultSnapshot::default();
        snap.entries.insert(
            "gh-1".to_owned(),
            VaultEntry {
                id: "gh-1".to_owned(),
                title: "GitHub \"main\" <work> & play".to_owned(),
                username: "octo'cat".to_owned(),
                password: "p@ss<>&\"'word".to_owned(),
                url: Some("https://github.com/login?x=1&y=2".to_owned()),
                notes: "line1\nline2 & <tag>".to_owned(),
                otp: Some(OtpAccount {
                    issuer: "GitHub".to_owned(),
                    account_name: "octocat".to_owned(),
                    secret: b"12345678901234567890".to_vec(),
                    algorithm: OtpAlgorithm::Sha1,
                    digits: 6,
                    kind: OtpKind::Totp { period: 30 },
                }),
                folder: Some("Work/Team".to_owned()),
                favorite: true,
                updated_at_ms: 1_000,
                deleted_at_ms: None,
                attachments: Vec::new(),
                passkeys: Vec::new(),
            },
        );
        snap.entries.insert(
            "unfiled-1".to_owned(),
            VaultEntry {
                id: "unfiled-1".to_owned(),
                title: "Unfiled".to_owned(),
                username: "u".to_owned(),
                password: "p".to_owned(),
                url: None,
                notes: String::new(),
                otp: None,
                folder: None,
                favorite: false,
                updated_at_ms: 1_000,
                deleted_at_ms: None,
                attachments: Vec::new(),
                passkeys: Vec::new(),
            },
        );
        snap.entries.insert(
            "dead-1".to_owned(),
            VaultEntry {
                id: "dead-1".to_owned(),
                title: "ShouldNotExport".to_owned(),
                username: String::new(),
                password: String::new(),
                url: None,
                notes: String::new(),
                otp: None,
                folder: Some("Work/Team".to_owned()),
                favorite: false,
                updated_at_ms: 1_000,
                deleted_at_ms: Some(2_000),
                attachments: Vec::new(),
                passkeys: Vec::new(),
            },
        );
        snap
    }

    #[test]
    fn round_trips_folder_title_username_password_url_notes_and_otp() {
        let snap = sample_snapshot();
        let xml = export_keepass_xml(&snap).unwrap();
        assert!(!xml.contains("ShouldNotExport"));
        assert!(xml.contains("&amp;"));
        assert!(xml.contains("&lt;work&gt;") || xml.contains("&lt;work>"));

        let imported = import_keepass_xml(&xml, 42).unwrap();
        assert_eq!(imported.len(), 2);
        let gh = imported.iter().find(|e| e.id == "gh-1").unwrap();
        assert_eq!(gh.title, "GitHub \"main\" <work> & play");
        assert_eq!(gh.username, "octo'cat");
        assert_eq!(gh.password, "p@ss<>&\"'word");
        assert_eq!(gh.url.as_deref(), Some("https://github.com/login?x=1&y=2"));
        assert_eq!(gh.notes, "line1\nline2 & <tag>");
        assert_eq!(gh.folder.as_deref(), Some("Work/Team"));
        let otp = gh.otp.as_ref().unwrap();
        assert_eq!(otp.digits, 6);
        assert_eq!(otp.kind, OtpKind::Totp { period: 30 });
        assert_eq!(
            otp.generate_at(59).unwrap(),
            "287082",
            "round-tripped TOTP secret must still generate valid codes"
        );

        let unfiled = imported.iter().find(|e| e.id == "unfiled-1").unwrap();
        assert!(unfiled.folder.is_none());
        assert!(unfiled.url.is_none());
        assert!(unfiled.notes.is_empty());
    }

    #[test]
    fn parses_sub_groups_recycle_bin_and_bare_base32_otp() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<KeePassFile>
  <Meta><Generator>KeePass</Generator><DatabaseName>Database</DatabaseName></Meta>
  <Root>
    <Group>
      <UUID>rootuuid</UUID>
      <Name>Database</Name>
      <Group>
        <Name>Email</Name>
        <Entry>
          <UUID>entry-a</UUID>
          <String><Key>Title</Key><Value>Proton</Value></String>
          <String><Key>UserName</Key><Value>alice@pm.me</Value></String>
          <String><Key>Password</Key><Value>PW-A</Value></String>
          <String><Key>URL</Key><Value>https://account.proton.me</Value></String>
          <String><Key>Notes</Key><Value>note A</Value></String>
          <String><Key>TimeOtp-Secret-Base32</Key><Value>JBSWY3DPEHPK3PXP</Value></String>
        </Entry>
        <Group>
          <Name>Sub</Name>
          <Entry>
            <UUID>entry-b</UUID>
            <String><Key>Title</Key><Value>Nested</Value></String>
            <String><Key>otp</Key><Value>otpauth://totp/Nested:bob?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&amp;issuer=Nested</Value></String>
          </Entry>
        </Group>
      </Group>
      <Group>
        <Name>Recycle Bin</Name>
        <Entry>
          <UUID>entry-dead</UUID>
          <String><Key>Title</Key><Value>DeletedThing</Value></String>
        </Entry>
      </Group>
    </Group>
  </Root>
</KeePassFile>"#;

        let entries = import_keepass_xml(xml, 7).unwrap();
        assert_eq!(entries.len(), 2, "recycle bin entries must be skipped");
        let proton = entries.iter().find(|e| e.id == "entry-a").unwrap();
        assert_eq!(proton.folder.as_deref(), Some("Email"));
        assert_eq!(proton.username, "alice@pm.me");
        assert_eq!(proton.password, "PW-A");
        assert_eq!(proton.notes, "note A");
        assert_eq!(proton.otp.as_ref().unwrap().secret.len(), 10);

        let nested = entries.iter().find(|e| e.id == "entry-b").unwrap();
        assert_eq!(nested.folder.as_deref(), Some("Email/Sub"));
        assert_eq!(nested.otp.as_ref().unwrap().digits, 6);
    }

    #[test]
    fn rejects_malformed_documents_without_panicking() {
        assert!(import_keepass_xml("", 0).is_err());
        assert!(import_keepass_xml("   ", 0).is_err());
        assert!(import_keepass_xml("<KeePassFile><Root>", 0).is_err());
        assert!(import_keepass_xml("<KeePassFile><Root></KeePassFile></Root>", 0).is_err());
        assert!(import_keepass_xml("<Entry><String>", 0).is_err());
        assert!(import_keepass_xml("<Entry><Binary><Key>x</Key>", 0).is_err());
        // Unknown entity references must be rejected, never expanded.
        assert!(import_keepass_xml("<a>&bomb;</a>", 0).is_err());
    }
}
