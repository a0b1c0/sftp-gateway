use bytes::Bytes;
use flate2::read::MultiGzDecoder;
use std::io::{Cursor, Read};

pub const MAX_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024; // 16 MiB bomb ceiling
pub const MAX_ZIP_ENTRIES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecompressError {
    BombExceeded,
    InvalidArchive(String),
}

impl std::fmt::Display for DecompressError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecompressError::BombExceeded => {
                write!(f, "decompressed payload exceeds 16 MiB cap")
            }
            DecompressError::InvalidArchive(msg) => write!(f, "invalid compressed archive: {msg}"),
        }
    }
}

impl std::error::Error for DecompressError {}

pub fn decompress_gzip_bounded(
    input: &[u8],
    max_bytes: usize,
) -> std::result::Result<Vec<u8>, DecompressError> {
    let cap = max_bytes.min(MAX_DECOMPRESSED_BYTES);
    let decoder = MultiGzDecoder::new(input);
    let mut limited = decoder.take((cap as u64).saturating_add(1));
    let mut out = Vec::new();
    limited
        .read_to_end(&mut out)
        .map_err(|e| DecompressError::InvalidArchive(e.to_string()))?;
    if out.len() > cap {
        return Err(DecompressError::BombExceeded);
    }
    Ok(out)
}

/// Extract the first regular non-hidden file from a `.zip` archive with a strict
/// decompressed byte ceiling (default <= 16 MiB) to stop zip bombs.
pub fn decompress_zip_first_file_bounded(
    input: &[u8],
    max_bytes: usize,
) -> std::result::Result<(String, Vec<u8>), DecompressError> {
    let cap = max_bytes.min(MAX_DECOMPRESSED_BYTES);
    let reader = Cursor::new(input);
    let mut archive =
        zip::ZipArchive::new(reader).map_err(|e| DecompressError::InvalidArchive(e.to_string()))?;

    if archive.len() > MAX_ZIP_ENTRIES {
        return Err(DecompressError::InvalidArchive(format!(
            "zip archive contains too many entries ({} > {MAX_ZIP_ENTRIES})",
            archive.len()
        )));
    }

    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|e| DecompressError::InvalidArchive(e.to_string()))?;
        let name = entry.name().to_string();
        if name.contains('\\')
            || name.chars().any(|c| c.is_control())
            || name.split('/').any(|seg| seg == "..")
        {
            return Err(DecompressError::InvalidArchive(
                "zip entry name contains forbidden path traversal, backslash, or control characters"
                    .to_string(),
            ));
        }
        if entry.is_dir() {
            continue;
        }
        let base = name.rsplit('/').next().unwrap_or(&name);
        if base.is_empty() || base.starts_with('.') || name.starts_with("__MACOSX/") {
            continue;
        }
        if base == "."
            || base == ".."
            || base.contains('\\')
            || base.chars().any(|c| c.is_control())
        {
            return Err(DecompressError::InvalidArchive(
                "zip entry basename is unsafe".to_string(),
            ));
        }
        if entry.size() > cap as u64 {
            return Err(DecompressError::BombExceeded);
        }
        let mut limited = entry.take((cap as u64).saturating_add(1));
        let mut out = Vec::new();
        limited
            .read_to_end(&mut out)
            .map_err(|e| DecompressError::InvalidArchive(e.to_string()))?;
        if out.len() > cap {
            return Err(DecompressError::BombExceeded);
        }
        return Ok((base.to_string(), out));
    }

    Err(DecompressError::InvalidArchive(
        "zip archive contains no regular file entry".to_string(),
    ))
}

/// Optionally decompress `.gz` or `.zip` bytes based on filename extension with a caller-provided
/// plaintext ceiling (clamped to `MAX_DECOMPRESSED_BYTES` = 16 MiB).
pub fn maybe_decompress_by_filename_bounded(
    filename: &str,
    raw: &[u8],
    decompress: bool,
    max_bytes: usize,
) -> std::result::Result<(String, Vec<u8>), DecompressError> {
    if !decompress {
        return Ok((filename.to_string(), raw.to_vec()));
    }
    let cap = max_bytes.clamp(1, MAX_DECOMPRESSED_BYTES);
    let lower = filename.to_ascii_lowercase();
    if lower.ends_with(".gz") {
        let plain = decompress_gzip_bounded(raw, cap)?;
        let inner_name = filename
            .get(..filename.len().saturating_sub(3))
            .filter(|s| !s.is_empty())
            .unwrap_or(filename)
            .to_string();
        Ok((inner_name, plain))
    } else if lower.ends_with(".zip") {
        let (inner_name, plain) = decompress_zip_first_file_bounded(raw, cap)?;
        Ok((inner_name, plain))
    } else {
        Ok((filename.to_string(), raw.to_vec()))
    }
}

/// Async wrapper that offloads CPU-bound gzip/zip decompression to Tokio's blocking pool
/// so slow or malicious archives never starve async worker threads.
/// Accepts `impl Into<Bytes>` so uncompressed payloads pass through with zero copy,
/// and enforces `max_bytes` directly inside the bounded decompressor.
#[cfg(test)]
pub async fn maybe_decompress_by_filename_async(
    filename: String,
    raw: impl Into<Bytes>,
    decompress: bool,
    max_bytes: usize,
) -> std::result::Result<(String, Bytes), DecompressError> {
    maybe_decompress_by_filename_with_permit(filename, raw, decompress, max_bytes, None).await
}

/// Async decompression that moves an optional `OwnedSemaphorePermit` into `spawn_blocking`,
/// guaranteeing the CPU slot stays held until the blocking worker actually finishes even if
/// the caller Future is cancelled on client disconnect or timeout.
pub async fn maybe_decompress_by_filename_with_permit(
    filename: String,
    raw: impl Into<Bytes>,
    decompress: bool,
    max_bytes: usize,
    cpu_permit: Option<tokio::sync::OwnedSemaphorePermit>,
) -> std::result::Result<(String, Bytes), DecompressError> {
    let raw: Bytes = raw.into();
    if !decompress {
        drop(cpu_permit);
        return Ok((filename, raw));
    }
    let lower = filename.to_ascii_lowercase();
    if !lower.ends_with(".gz") && !lower.ends_with(".zip") {
        drop(cpu_permit);
        return Ok((filename, raw));
    }
    let cap = max_bytes.clamp(1, MAX_DECOMPRESSED_BYTES);
    let (inner_name, plain) = tokio::task::spawn_blocking(move || {
        let _permit = cpu_permit;
        maybe_decompress_by_filename_bounded(&filename, &raw, true, cap)
    })
    .await
    .map_err(|e| DecompressError::InvalidArchive(format!("decompression task failed: {e}")))??;
    Ok((inner_name, Bytes::from(plain)))
}

/// Async gzip decompression with an optional `OwnedSemaphorePermit` moved into `spawn_blocking`.
pub async fn decompress_gzip_bounded_with_permit(
    raw: impl Into<Bytes>,
    max_bytes: usize,
    cpu_permit: Option<tokio::sync::OwnedSemaphorePermit>,
) -> std::result::Result<Vec<u8>, DecompressError> {
    let raw: Bytes = raw.into();
    tokio::task::spawn_blocking(move || {
        let _permit = cpu_permit;
        decompress_gzip_bounded(&raw, max_bytes)
    })
    .await
    .map_err(|e| DecompressError::InvalidArchive(format!("gzip task failed: {e}")))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    #[test]
    fn test_gzip_decompress_normal_and_bomb_cap() {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"hello ack world").unwrap();
        let gz = enc.finish().unwrap();
        let plain = decompress_gzip_bounded(&gz, MAX_DECOMPRESSED_BYTES).unwrap();
        assert_eq!(plain, b"hello ack world");

        // Highly compressible bomb (> 16 MiB zeros compresses to ~16 KiB)
        let mut bomb_enc = GzEncoder::new(Vec::new(), Compression::fast());
        let zeros = vec![0u8; 1024 * 1024];
        for _ in 0..17 {
            bomb_enc.write_all(&zeros).unwrap();
        }
        let bomb = bomb_enc.finish().unwrap();
        assert!(bomb.len() < 100 * 1024);
        assert_eq!(
            decompress_gzip_bounded(&bomb, MAX_DECOMPRESSED_BYTES),
            Err(DecompressError::BombExceeded)
        );
    }

    #[test]
    fn test_gzip_decompress_multi_member_cap_and_corrupt() {
        let mut enc1 = GzEncoder::new(Vec::new(), Compression::default());
        enc1.write_all(b"part-one-").unwrap();
        let mut combined = enc1.finish().unwrap();

        let mut enc2 = GzEncoder::new(Vec::new(), Compression::default());
        enc2.write_all(b"part-two").unwrap();
        combined.extend_from_slice(&enc2.finish().unwrap());

        let plain = decompress_gzip_bounded(&combined, MAX_DECOMPRESSED_BYTES).unwrap();
        assert_eq!(plain, b"part-one-part-two");

        // Multi-member exceeding cap must still fail closed with BombExceeded
        assert_eq!(
            decompress_gzip_bounded(&combined, 12),
            Err(DecompressError::BombExceeded)
        );

        // Corrupted trailing bytes after a valid first member must return InvalidArchive
        let mut enc_ok = GzEncoder::new(Vec::new(), Compression::default());
        enc_ok.write_all(b"valid-first").unwrap();
        let mut corrupted = enc_ok.finish().unwrap();
        corrupted.extend_from_slice(&[0x1f, 0x8b, 0x08, 0xff, 0x00]);
        assert!(matches!(
            decompress_gzip_bounded(&corrupted, MAX_DECOMPRESSED_BYTES),
            Err(DecompressError::InvalidArchive(_))
        ));
    }

    #[test]
    fn test_zip_decompress_normal_and_bomb_cap() {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut buf);
            zw.start_file("ack_001.xml", SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"<ack>OK</ack>").unwrap();
            zw.finish().unwrap();
        }
        let (name, plain) =
            decompress_zip_first_file_bounded(buf.get_ref(), MAX_DECOMPRESSED_BYTES).unwrap();
        assert_eq!(name, "ack_001.xml");
        assert_eq!(plain, b"<ack>OK</ack>");

        // Exceed custom cap (zip bomb)
        assert_eq!(
            decompress_zip_first_file_bounded(buf.get_ref(), 4),
            Err(DecompressError::BombExceeded)
        );
    }

    #[tokio::test]
    async fn test_zip_rejects_excessive_entries_and_unsafe_names_and_async_wrapper() {
        // 1. > MAX_ZIP_ENTRIES rejected fail-closed
        let mut many_buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut many_buf);
            for i in 0..=MAX_ZIP_ENTRIES {
                zw.start_file(format!("f_{i}.txt"), SimpleFileOptions::default())
                    .unwrap();
                zw.write_all(b"x").unwrap();
            }
            zw.finish().unwrap();
        }
        assert!(matches!(
            decompress_zip_first_file_bounded(many_buf.get_ref(), MAX_DECOMPRESSED_BYTES),
            Err(DecompressError::InvalidArchive(_))
        ));

        // 2. Unsafe entry names (.., backslash, control chars) rejected fail-closed
        for bad_name in ["../evil.xml", "sub\\evil.xml", "bad\x01.xml"] {
            let mut bad_buf = Cursor::new(Vec::new());
            {
                let mut zw = zip::ZipWriter::new(&mut bad_buf);
                zw.start_file(bad_name, SimpleFileOptions::default())
                    .unwrap();
                zw.write_all(b"bad").unwrap();
                zw.finish().unwrap();
            }
            assert!(
                matches!(
                    decompress_zip_first_file_bounded(bad_buf.get_ref(), MAX_DECOMPRESSED_BYTES),
                    Err(DecompressError::InvalidArchive(_))
                ),
                "expected zip entry {:?} to be rejected",
                bad_name
            );
        }

        // 3. Async spawn_blocking wrapper works cleanly
        let mut ok_buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut ok_buf);
            zw.start_file("sub/ack_002.xml", SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"<ack>ASYNC</ack>").unwrap();
            zw.finish().unwrap();
        }
        let (name, plain) = maybe_decompress_by_filename_async(
            "bundle.zip".into(),
            ok_buf.into_inner(),
            true,
            MAX_DECOMPRESSED_BYTES,
        )
        .await
        .unwrap();
        assert_eq!(name, "ack_002.xml");
        assert_eq!(plain.as_ref(), b"<ack>ASYNC</ack>");
    }
}
