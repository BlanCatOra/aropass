//! Minimal, allocation-bounded ZIP archive reader used by the `.1pux` codec.
//!
//! Deliberately dependency-free (no `zip` crate): it parses the End Of Central
//! Directory record, walks the Central Directory (which is the only place where
//! data-descriptor entries carry real sizes) and falls back to a sequential
//! local-header scan when no EOCD is present. Only `Stored` (0) and `Deflate`
//! (8) methods are accepted, archive size and entry count are capped, and every
//! decompression is capped at [`MAX_ARCHIVE_UNCOMPRESSED_BYTES`] so a zip bomb
//! can never exhaust memory.

use std::io::Read;

use flate2::read::DeflateDecoder;

use super::ImportExportError;

/// Maximum decompressed payload size accepted for a single archive entry (64 MiB).
pub const MAX_ARCHIVE_UNCOMPRESSED_BYTES: usize = 64 * 1024 * 1024;

/// Maximum number of Central Directory records inspected (DoS guard).
const MAX_ARCHIVE_ENTRIES: usize = 4_096;

const SIG_LOCAL_FILE_HEADER: u32 = 0x0403_4B50;
const SIG_CENTRAL_DIRECTORY: u32 = 0x0201_4B50;
const SIG_EOCD: u32 = 0x0605_4B50;

/// A single decoded archive member.
#[derive(Debug, Clone)]
pub struct ZipEntry {
    /// Member path as stored in the archive (e.g. `export.data`).
    pub name: String,
    /// Fully decompressed member contents.
    pub data: Vec<u8>,
}

fn le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    let arr: [u8; 2] = slice.try_into().ok()?;
    Some(u16::from_le_bytes(arr))
}

fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

fn inflate_bounded<R: Read>(reader: R, limit: usize) -> Result<Vec<u8>, ImportExportError> {
    let mut decoder = DeflateDecoder::new(reader);
    let mut out = Vec::new();
    let cap = u64::try_from(limit.saturating_add(1)).unwrap_or(u64::MAX);
    decoder
        .by_ref()
        .take(cap)
        .read_to_end(&mut out)
        .map_err(|e| ImportExportError::InvalidArchive(format!("deflate stream error: {e}")))?;
    if out.len() > limit {
        return Err(ImportExportError::InvalidArchive(format!(
            "archive member expands beyond the {limit}-byte limit (possible zip bomb)"
        )));
    }
    Ok(out)
}

fn decompress(
    method: u16,
    raw: &[u8],
    declared_uncompressed: usize,
) -> Result<Vec<u8>, ImportExportError> {
    if declared_uncompressed > MAX_ARCHIVE_UNCOMPRESSED_BYTES {
        return Err(ImportExportError::InvalidArchive(format!(
            "archive member declares {declared_uncompressed} bytes, above the {MAX_ARCHIVE_UNCOMPRESSED_BYTES}-byte limit"
        )));
    }
    match method {
        0 => {
            if raw.len() > MAX_ARCHIVE_UNCOMPRESSED_BYTES {
                return Err(ImportExportError::InvalidArchive(
                    "stored archive member exceeds the uncompressed size limit".to_owned(),
                ));
            }
            Ok(raw.to_vec())
        }
        8 => inflate_bounded(raw, MAX_ARCHIVE_UNCOMPRESSED_BYTES),
        other => Err(ImportExportError::InvalidArchive(format!(
            "unsupported ZIP compression method {other} (only stored/deflate are supported)"
        ))),
    }
}

/// Locates the End Of Central Directory record by scanning backwards.
fn find_eocd(bytes: &[u8]) -> Option<usize> {
    const MAX_COMMENT: usize = 65_535;
    let earliest = bytes.len().saturating_sub(MAX_COMMENT.saturating_add(22));
    let mut offset = bytes.len().checked_sub(22)?;
    loop {
        if le_u32(bytes, offset) == Some(SIG_EOCD) {
            return Some(offset);
        }
        if offset == earliest {
            return None;
        }
        offset = offset.checked_sub(1)?;
    }
}

fn member_from_local_header(
    bytes: &[u8],
    local_offset: usize,
    fallback_name: &str,
    declared_uncompressed: usize,
    method: u16,
    flags: u16,
    compressed_size: usize,
) -> Result<ZipEntry, ImportExportError> {
    if le_u32(bytes, local_offset) != Some(SIG_LOCAL_FILE_HEADER) {
        return Err(ImportExportError::InvalidArchive(
            "central directory points at a missing local file header".to_owned(),
        ));
    }
    let name_len = usize::from(le_u16(bytes, local_offset.saturating_add(26)).ok_or_else(|| {
        ImportExportError::InvalidArchive("truncated local file header".to_owned())
    })?);
    let extra_len = usize::from(le_u16(bytes, local_offset.saturating_add(28)).ok_or_else(|| {
        ImportExportError::InvalidArchive("truncated local file header".to_owned())
    })?);
    let data_start = local_offset
        .checked_add(30)
        .and_then(|v| v.checked_add(name_len))
        .and_then(|v| v.checked_add(extra_len))
        .ok_or_else(|| ImportExportError::InvalidArchive("offset overflow".to_owned()))?;

    // Prefer the name stored in the local header when it is readable.
    let name = bytes
        .get(local_offset.saturating_add(30)..data_start.saturating_sub(extra_len))
        .map(|raw| String::from_utf8_lossy(raw).into_owned())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| fallback_name.to_owned());

    if flags & 0x0001 != 0 {
        return Err(ImportExportError::InvalidArchive(format!(
            "encrypted archive member is not supported: {name}"
        )));
    }

    if flags & 0x0008 != 0 {
        // Streamed with a trailing data descriptor: the local header carries no
        // sizes, so decompress the remainder and let the decoder stop at the end
        // of the deflate stream.
        let remaining = bytes.get(data_start..).unwrap_or_default();
        let data = decompress(method, remaining, declared_uncompressed)?;
        return Ok(ZipEntry { name, data });
    }

    let end = data_start
        .checked_add(compressed_size)
        .ok_or_else(|| ImportExportError::InvalidArchive("offset overflow".to_owned()))?;
    let raw = bytes.get(data_start..end).ok_or_else(|| {
        ImportExportError::InvalidArchive(format!("truncated archive member payload: {name}"))
    })?;
    Ok(ZipEntry {
        name,
        data: decompress(method, raw, declared_uncompressed)?,
    })
}

/// Reads every `Stored`/`Deflate` member out of an in-memory ZIP archive.
pub fn read_zip_entries(bytes: &[u8]) -> Result<Vec<ZipEntry>, ImportExportError> {
    if bytes.len() < 4 {
        return Err(ImportExportError::InvalidArchive(
            "archive is too small to contain a ZIP structure".to_owned(),
        ));
    }

    let mut entries = Vec::new();

    if let Some(eocd) = find_eocd(bytes) {
        let cd_size =
            usize::try_from(le_u32(bytes, eocd.saturating_add(12)).unwrap_or(0)).unwrap_or(0);
        let cd_offset =
            usize::try_from(le_u32(bytes, eocd.saturating_add(16)).unwrap_or(0)).unwrap_or(0);

        let cd_end = cd_offset
            .checked_add(cd_size)
            .map(|end| end.min(bytes.len()))
            .ok_or_else(|| ImportExportError::InvalidArchive("central directory overflow".to_owned()))?;

        let mut pos = cd_offset;
        let mut seen = 0_usize;
        while pos < cd_end && seen < MAX_ARCHIVE_ENTRIES {
            if le_u32(bytes, pos) != Some(SIG_CENTRAL_DIRECTORY) {
                break;
            }
            let flags = le_u16(bytes, pos.saturating_add(8)).ok_or_else(|| {
                ImportExportError::InvalidArchive("truncated central directory".to_owned())
            })?;
            let method = le_u16(bytes, pos.saturating_add(10)).ok_or_else(|| {
                ImportExportError::InvalidArchive("truncated central directory".to_owned())
            })?;
            let raw_compressed = le_u32(bytes, pos.saturating_add(20)).unwrap_or(0);
            let raw_uncompressed = le_u32(bytes, pos.saturating_add(24)).unwrap_or(0);
            let name_len = usize::from(le_u16(bytes, pos.saturating_add(28)).unwrap_or(0));
            let extra_len = usize::from(le_u16(bytes, pos.saturating_add(30)).unwrap_or(0));
            let comment_len = usize::from(le_u16(bytes, pos.saturating_add(32)).unwrap_or(0));
            let raw_local_offset = le_u32(bytes, pos.saturating_add(42)).unwrap_or(0);

            if raw_compressed == u32::MAX
                || raw_uncompressed == u32::MAX
                || raw_local_offset == u32::MAX
            {
                return Err(ImportExportError::InvalidArchive(
                    "ZIP64 archives are not supported".to_owned(),
                ));
            }

            let compressed_size = usize::try_from(raw_compressed).unwrap_or(0);
            let uncompressed_size = usize::try_from(raw_uncompressed).unwrap_or(0);
            let local_offset = usize::try_from(raw_local_offset).unwrap_or(0);
            let name = bytes
                .get(pos.saturating_add(46)..pos.saturating_add(46).saturating_add(name_len))
                .map(|raw| String::from_utf8_lossy(raw).into_owned())
                .ok_or_else(|| {
                    ImportExportError::InvalidArchive("truncated member name".to_owned())
                })?;

            pos = pos
                .saturating_add(46)
                .saturating_add(name_len)
                .saturating_add(extra_len)
                .saturating_add(comment_len);
            seen = seen.saturating_add(1);

            if name.ends_with('/') {
                continue;
            }
            entries.push(member_from_local_header(
                bytes,
                local_offset,
                &name,
                uncompressed_size,
                method,
                flags,
                compressed_size,
            )?);
        }

        if !entries.is_empty() {
            return Ok(entries);
        }
    }

    // Fallback: sequential local-header scan (also covers archives whose EOCD
    // was stripped).
    let mut pos = 0_usize;
    while pos.saturating_add(30) <= bytes.len() && entries.len() < MAX_ARCHIVE_ENTRIES {
        if le_u32(bytes, pos) != Some(SIG_LOCAL_FILE_HEADER) {
            break;
        }
        let flags = le_u16(bytes, pos.saturating_add(6)).unwrap_or(0);
        let method = le_u16(bytes, pos.saturating_add(8)).unwrap_or(0);
        let compressed_size =
            usize::try_from(le_u32(bytes, pos.saturating_add(18)).unwrap_or(0)).unwrap_or(0);
        let uncompressed_size =
            usize::try_from(le_u32(bytes, pos.saturating_add(22)).unwrap_or(0)).unwrap_or(0);
        let name_len = usize::from(le_u16(bytes, pos.saturating_add(26)).unwrap_or(0));
        let extra_len = usize::from(le_u16(bytes, pos.saturating_add(28)).unwrap_or(0));
        let entry = member_from_local_header(
            bytes,
            pos,
            "",
            uncompressed_size,
            method,
            flags,
            compressed_size,
        )?;
        let data_start = pos
            .saturating_add(30)
            .saturating_add(name_len)
            .saturating_add(extra_len);
        entries.push(entry);

        if flags & 0x0008 != 0 {
            // Sizes are unknown without a central directory; stop scanning.
            break;
        }
        let next = data_start.saturating_add(compressed_size);
        if next <= pos {
            break;
        }
        pos = next;
    }

    if entries.is_empty() {
        return Err(ImportExportError::InvalidArchive(
            "no readable ZIP members found".to_owned(),
        ));
    }
    Ok(entries)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// Builds a minimal single-member archive (stored or deflate).
    fn build_archive(name: &str, payload: &[u8], deflate: bool) -> Vec<u8> {
        use flate2::Compression;
        use flate2::write::DeflateEncoder;

        let (method, body) = if deflate {
            let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(payload).unwrap();
            (8_u16, encoder.finish().unwrap())
        } else {
            (0_u16, payload.to_vec())
        };

        let mut out = Vec::new();
        // Local file header.
        out.extend_from_slice(&SIG_LOCAL_FILE_HEADER.to_le_bytes());
        out.extend_from_slice(&20_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&body);

        let cd_offset = out.len() as u32;
        // Central directory.
        out.extend_from_slice(&SIG_CENTRAL_DIRECTORY.to_le_bytes());
        out.extend_from_slice(&20_u16.to_le_bytes());
        out.extend_from_slice(&20_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        let cd_size = out.len() as u32 - cd_offset;

        // EOCD.
        out.extend_from_slice(&SIG_EOCD.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&1_u16.to_le_bytes());
        out.extend_from_slice(&1_u16.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out
    }

    use std::io::Write;

    #[test]
    fn reads_stored_and_deflated_members() {
        let stored = build_archive("export.attributes", b"{\"a\":1}", false);
        let entries = read_zip_entries(&stored).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "export.attributes");
        assert_eq!(entries[0].data, b"{\"a\":1}");

        let payload = vec![b'x'; 40_000];
        let deflated = build_archive("export.data", &payload, true);
        assert!(deflated.len() < payload.len());
        let entries = read_zip_entries(&deflated).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].data, payload);
    }

    #[test]
    fn rejects_corrupt_and_hostile_archives_without_panicking() {
        assert!(read_zip_entries(b"").is_err());
        assert!(read_zip_entries(b"not a zip at all").is_err());
        assert!(read_zip_entries(&[0x50, 0x4B, 0x03, 0x04]).is_err());

        let mut truncated = build_archive("export.data", b"hello world hello world", true);
        truncated.truncate(truncated.len() - 6);
        let _ = read_zip_entries(&truncated);
    }
}
