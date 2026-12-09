use crate::crc::zlib;
use std::collections::BTreeMap;

pub struct EnvSet {
    pub variables: BTreeMap<String, String>,
}

impl EnvSet {
    pub fn get(&self, key: &str) -> Option<&str> {
        self.variables.get(key).map(|v| v.as_str())
    }
}

/// Compare U-Boot redundant environment 8-bit serial flags with wraparound
/// handling (`255 -> 0` wraps around to newer).
fn flags_newer(candidate: u8, current: u8) -> bool {
    (candidate.wrapping_sub(current) as i8) > 0
}

pub fn load(partitions: &[&[u8]]) -> Result<EnvSet, String> {
    let mut best: Option<(u8, usize, BTreeMap<String, String>)> = None;
    for (index, partition) in partitions.iter().enumerate() {
        if let Some((flags, variables)) = parse(partition) {
            if best.as_ref().map_or(true, |(f, ..)| flags_newer(flags, *f)) {
                best = Some((flags, index, variables));
            }
        }
    }
    match best {
        Some((_, _, variables)) => Ok(EnvSet { variables }),
        None => Err("no valid U-Boot environment partition".into()),
    }
}

fn parse(data: &[u8]) -> Option<(u8, BTreeMap<String, String>)> {
    if data.len() < 8 || data[0..4] == [0xff; 4] {
        return None;
    }
    let stored = u32::from_le_bytes(data[0..4].try_into().ok()?);
    let body = &data[5..];
    if zlib(body) != stored {
        return None;
    }
    let mut map = BTreeMap::new();
    for entry in body.split(|&b| b == 0) {
        if entry.is_empty() {
            // Double-NUL (`\0\0`) terminates a U-Boot environment block; ignore
            // any stale bytes remaining in the padded tail of the partition.
            break;
        }
        let text = std::str::from_utf8(entry).ok()?;
        let (key, value) = text.split_once('=')?;
        map.insert(key.to_string(), value.to_string());
    }
    if map.is_empty() {
        return None;
    }
    Some((data[4], map))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_env(flags: u8, vars: &[(&str, &str)]) -> Vec<u8> {
        let mut body = Vec::new();
        for (k, v) in vars {
            body.extend_from_slice(k.as_bytes());
            body.push(b'=');
            body.extend_from_slice(v.as_bytes());
            body.push(0);
        }
        body.resize(64, 0);
        let mut out = zlib(&body).to_le_bytes().to_vec();
        out.push(flags);
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn selects_highest_valid_flags() {
        let low = encode_env(1, &[("k", "old")]);
        let high = encode_env(5, &[("k", "new")]);
        let mut corrupt = encode_env(99, &[("k", "bad")]);
        corrupt[0] ^= 0xff;
        let set = load(&[&low, &high, &corrupt]).unwrap();
        assert_eq!(set.get("k"), Some("new"));
    }

    #[test]
    fn rejects_invalid_partitions() {
        assert!(load(&[&[0xff; 64]]).is_err());
    }

    #[test]
    fn stops_parsing_at_double_nul_terminator() {
        let mut body = Vec::new();
        body.extend_from_slice(b"ethaddr=00:11:22:33:44:55\0\0stale=junk\0ethaddr=ff:ff:ff:ff:ff:ff\0");
        body.resize(96, 0);
        let mut raw = zlib(&body).to_le_bytes().to_vec();
        raw.push(1);
        raw.extend_from_slice(&body);
        let set = load(&[&raw]).unwrap();
        assert_eq!(set.get("ethaddr"), Some("00:11:22:33:44:55"));
        assert_eq!(set.get("stale"), None);
    }

    #[test]
    fn ignores_erased_0xff_tail_after_double_nul() {
        let mut body = Vec::new();
        body.extend_from_slice(b"ethaddr=00:11:22:33:44:55\0\0");
        body.resize(96, 0xff);
        let mut raw = zlib(&body).to_le_bytes().to_vec();
        raw.push(1);
        raw.extend_from_slice(&body);
        let set = load(&[&raw]).unwrap();
        assert_eq!(set.get("ethaddr"), Some("00:11:22:33:44:55"));
    }

    #[test]
    fn handles_8bit_flags_wraparound_255_to_0() {
        let old = encode_env(255, &[("k", "old_255")]);
        let wrapped = encode_env(0, &[("k", "new_0")]);
        assert_eq!(load(&[&old, &wrapped]).unwrap().get("k"), Some("new_0"));
        assert_eq!(load(&[&wrapped, &old]).unwrap().get("k"), Some("new_0"));
    }
}
