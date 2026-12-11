use flate2::read::GzDecoder;
use std::io::{Cursor, Read};

pub const MAX_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024; // 16 MiB bomb ceiling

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

pub fn decompress_gzip_bounded(input: &[u8], max_bytes: usize) -> std::result::Result<Vec<u8>, DecompressError> {
    let cap = max_bytes.min(MAX_DECOMPRESSED_BYTES);
    let decoder = GzDecoder::new(input);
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

    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|e| DecompressError::InvalidArchive(e.to_string()))?;
        if entry.is_dir() {
            continue;
        }
        let name = entry.name().to_string();
        let base = name.rsplit('/').next().unwrap_or(&name);
        if base.is_empty() || base.starts_with('.') || name.starts_with("__MACOSX/") {
            continue;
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

/// Optionally decompress `.gz` or `.zip` bytes based on filename extension.
/// Returns `(effective_filename, plain_bytes)` with typed `DecompressError` so callers
/// can distinguish 16 MiB bombs (`413`) from corrupt archives (`422`).
pub fn maybe_decompress_by_filename(
    filename: &str,
    raw: &[u8],
    decompress: bool,
) -> std::result::Result<(String, Vec<u8>), DecompressError> {
    if !decompress {
        return Ok((filename.to_string(), raw.to_vec()));
    }
    let lower = filename.to_ascii_lowercase();
    if lower.ends_with(".gz") {
        let plain = decompress_gzip_bounded(raw, MAX_DECOMPRESSED_BYTES)?;
        let inner_name = filename
            .get(..filename.len().saturating_sub(3))
            .filter(|s| !s.is_empty())
            .unwrap_or(filename)
            .to_string();
        Ok((inner_name, plain))
    } else if lower.ends_with(".zip") {
        let (inner_name, plain) =
            decompress_zip_first_file_bounded(raw, MAX_DECOMPRESSED_BYTES)?;
        Ok((inner_name, plain))
    } else {
        Ok((filename.to_string(), raw.to_vec()))
    }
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
}
