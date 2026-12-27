//! Minimal ZIP writer (stored entries, no compression) for `onl diagnose` bundles.

use std::io::{self, Write};

const LOCAL_HEADER_SIG: u32 = 0x0403_4b50;
const CENTRAL_HEADER_SIG: u32 = 0x0201_4b50;
const EOCD_SIG: u32 = 0x0605_4b50;
const VERSION_NEEDED: u16 = 20;
const FLAG_UTF8: u16 = 0x0800;
const METHOD_STORED: u16 = 0;
const MAX32: u64 = u32::MAX as u64;

pub fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// DOS time/date pair for a local timestamp (1980 epoch).
fn dos_datetime(now: chrono::DateTime<chrono::Local>) -> (u16, u16) {
    use chrono::{Datelike, Timelike};
    let year = now.year();
    if year < 1980 {
        return (0, (1 << 5) | 1);
    }
    let time = ((now.hour() as u16) << 11) | ((now.minute() as u16) << 5) | ((now.second() as u16) / 2);
    let date = (((year - 1980).min(127) as u16) << 9) | ((now.month() as u16) << 5) | (now.day() as u16);
    (time, date)
}

/// Writes a ZIP archive containing `entries` in order as stored (uncompressed) entries.
pub fn write_zip<W: Write>(writer: &mut W, entries: &[(String, Vec<u8>)]) -> io::Result<()> {
    let (dos_time, dos_date) = dos_datetime(chrono::Local::now());
    let mut offset: u64 = 0;
    let mut central: Vec<u8> = Vec::new();

    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        let crc = crc32(data);
        let size = data.len() as u64;
        let name_len = u16::try_from(name_bytes.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "zip entry name too long"))?;
        if size > MAX32 || offset > MAX32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "diagnostics bundle too large for a plain zip",
            ));
        }

        // Local file header.
        let mut local = Vec::with_capacity(30 + name_bytes.len() + data.len());
        put_u32(&mut local, LOCAL_HEADER_SIG);
        put_u16(&mut local, VERSION_NEEDED);
        put_u16(&mut local, FLAG_UTF8);
        put_u16(&mut local, METHOD_STORED);
        put_u16(&mut local, dos_time);
        put_u16(&mut local, dos_date);
        put_u32(&mut local, crc);
        put_u32(&mut local, size as u32);
        put_u32(&mut local, size as u32);
        put_u16(&mut local, name_len);
        put_u16(&mut local, 0);
        local.extend_from_slice(name_bytes);
        writer.write_all(&local)?;
        writer.write_all(data)?;

        // Central directory record.
        put_u32(&mut central, CENTRAL_HEADER_SIG);
        put_u16(&mut central, VERSION_NEEDED); // version made by
        put_u16(&mut central, VERSION_NEEDED); // version needed
        put_u16(&mut central, FLAG_UTF8);
        put_u16(&mut central, METHOD_STORED);
        put_u16(&mut central, dos_time);
        put_u16(&mut central, dos_date);
        put_u32(&mut central, crc);
        put_u32(&mut central, size as u32);
        put_u32(&mut central, size as u32);
        put_u16(&mut central, name_len);
        put_u16(&mut central, 0); // extra length
        put_u16(&mut central, 0); // comment length
        put_u16(&mut central, 0); // disk number start
        put_u16(&mut central, 0); // internal attributes
        put_u32(&mut central, 0); // external attributes
        put_u32(&mut central, offset as u32);
        central.extend_from_slice(name_bytes);

        offset += local.len() as u64 + data.len() as u64;
    }

    if entries.len() > u16::MAX as usize || central.len() as u64 > MAX32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "too many entries for a plain zip",
        ));
    }
    let central_offset = offset;
    writer.write_all(&central)?;

    let mut eocd = Vec::with_capacity(22);
    put_u32(&mut eocd, EOCD_SIG);
    put_u16(&mut eocd, 0); // this disk
    put_u16(&mut eocd, 0); // disk with central directory
    put_u16(&mut eocd, entries.len() as u16);
    put_u16(&mut eocd, entries.len() as u16);
    put_u32(&mut eocd, central.len() as u32);
    put_u32(&mut eocd, central_offset as u32);
    put_u16(&mut eocd, 0); // comment length
    writer.write_all(&eocd)?;
    writer.flush()
}

fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// Lists the entry names and contents of a stored (method 0) zip archive. Used by tests and handy
/// for validating our own output without extra dependencies.
pub fn read_stored_zip(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut entries = Vec::new();
    let mut pos = 0usize;
    loop {
        if pos + 4 > bytes.len() {
            return Err("truncated zip".into());
        }
        let sig = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap());
        if sig == CENTRAL_HEADER_SIG || sig == EOCD_SIG {
            break;
        }
        if sig != LOCAL_HEADER_SIG {
            return Err(format!("unexpected signature {sig:#x} at {pos}"));
        }
        if pos + 30 > bytes.len() {
            return Err("truncated local header".into());
        }
        let flags = u16::from_le_bytes(bytes[pos + 6..pos + 8].try_into().unwrap());
        let method = u16::from_le_bytes(bytes[pos + 8..pos + 10].try_into().unwrap());
        let crc = u32::from_le_bytes(bytes[pos + 14..pos + 18].try_into().unwrap());
        let comp_size = u32::from_le_bytes(bytes[pos + 18..pos + 22].try_into().unwrap()) as usize;
        let uncomp_size = u32::from_le_bytes(bytes[pos + 22..pos + 26].try_into().unwrap()) as usize;
        let name_len = u16::from_le_bytes(bytes[pos + 26..pos + 28].try_into().unwrap()) as usize;
        let extra_len = u16::from_le_bytes(bytes[pos + 28..pos + 30].try_into().unwrap()) as usize;
        let name_start = pos + 30;
        let data_start = name_start + name_len + extra_len;
        if data_start + comp_size > bytes.len() {
            return Err("truncated entry data".into());
        }
        if method != 0 || flags & 0x0008 != 0 || comp_size != uncomp_size {
            return Err("unsupported zip entry".into());
        }
        let name = String::from_utf8(bytes[name_start..name_start + name_len].to_vec())
            .map_err(|_| "invalid name".to_string())?;
        let data = bytes[data_start..data_start + comp_size].to_vec();
        if crc32(&data) != crc {
            return Err(format!("crc mismatch for {name}"));
        }
        entries.push((name, data));
        pos = data_start + comp_size;
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_known_values() {
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b"hello"), 0x3610_A686);
    }

    #[test]
    fn write_and_read_back_entries_in_order() {
        let entries = vec![
            ("a.txt".to_string(), b"hello".to_vec()),
            ("dir/b.json".to_string(), b"{\"x\":1}".to_vec()),
            ("empty".to_string(), Vec::new()),
        ];
        let mut out = Vec::new();
        write_zip(&mut out, &entries).unwrap();
        // Starts with a local file header and ends with EOCD.
        assert_eq!(&out[..4], &LOCAL_HEADER_SIG.to_le_bytes());
        assert_eq!(&out[out.len() - 22..out.len() - 18], &EOCD_SIG.to_le_bytes());
        let back = read_stored_zip(&out).unwrap();
        assert_eq!(back, entries);
    }
}
