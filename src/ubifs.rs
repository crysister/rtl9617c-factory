use crate::crc::register;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

pub type Files = BTreeMap<String, Vec<u8>>;

const MAX_FILE: usize = 16 * 1024 * 1024;
const UBIFS_MAGIC: u32 = 0x0610_1831;
const SEED: u32 = 0xFFFF_FFFF;
const NODE_HEADER: usize = 24;
const PAGE_SIZE: usize = 4096;

fn le16(d: &[u8], offset: usize) -> Result<u16, String> {
    let end = offset.checked_add(2).ok_or("UBIFS node offset overflow")?;
    let raw = d
        .get(offset..end)
        .ok_or("image truncated in UBIFS node")?;
    Ok(u16::from_le_bytes(raw.try_into().unwrap()))
}

fn le32(d: &[u8], offset: usize) -> Result<u32, String> {
    let end = offset.checked_add(4).ok_or("UBIFS node offset overflow")?;
    let raw = d
        .get(offset..end)
        .ok_or("image truncated in UBIFS node")?;
    Ok(u32::from_le_bytes(raw.try_into().unwrap()))
}

fn le64(d: &[u8], offset: usize) -> Result<u64, String> {
    let end = offset.checked_add(8).ok_or("UBIFS node offset overflow")?;
    let raw = d
        .get(offset..end)
        .ok_or("image truncated in UBIFS node")?;
    Ok(u64::from_le_bytes(raw.try_into().unwrap()))
}

fn node(d: &[u8], offset: usize) -> Result<&[u8], String> {
    let header_end = offset
        .checked_add(NODE_HEADER)
        .ok_or("UBIFS node header offset overflow")?;
    let header = d
        .get(offset..header_end)
        .ok_or("UBIFS node truncated")?;
    if le32(header, 0)? != UBIFS_MAGIC {
        return Err("invalid UBIFS node magic".into());
    }
    let len = le32(header, 16)? as usize;
    let full_end = offset
        .checked_add(len)
        .ok_or("UBIFS node length overflow")?;
    let full = d.get(offset..full_end).ok_or("UBIFS node truncated")?;
    if full.len() < NODE_HEADER {
        return Err("invalid UBIFS node length".into());
    }
    let expected = le32(full, 4)?;
    let actual = register(&full[8..], SEED);
    if actual != expected {
        return Err(format!(
            "UBIFS node CRC mismatch: stored 0x{expected:08x}, calculated 0x{actual:08x}"
        ));
    }
    Ok(full)
}

const M2_MAX_OFFSET: usize = 0x0800;
const MIN_ZERO_RUN_LENGTH: usize = 4;

fn lzo_read_u8(src: &[u8], ip: &mut usize) -> Result<usize, String> {
    let b = *src.get(*ip).ok_or("UBIFS LZO input overrun")?;
    *ip += 1;
    Ok(b as usize)
}

fn lzo_read_le16(src: &[u8], ip: &mut usize) -> Result<usize, String> {
    let v = le16(src, *ip).map_err(|_| "UBIFS LZO input overrun")? as usize;
    *ip += 2;
    Ok(v)
}

fn lzo_read_ext_len(src: &[u8], ip: &mut usize, max_out: usize) -> Result<usize, String> {
    let mut extra = 0usize;
    loop {
        let b = lzo_read_u8(src, ip)?;
        if b == 0 {
            extra = extra
                .checked_add(255)
                .ok_or("UBIFS LZO length overflow")?;
            if extra > max_out {
                return Err("UBIFS LZO output overrun".into());
            }
        } else {
            return extra
                .checked_add(b)
                .ok_or_else(|| "UBIFS LZO length overflow".to_string());
        }
    }
}

fn lzo_copy_literals(
    src: &[u8],
    ip: &mut usize,
    out: &mut Vec<u8>,
    count: usize,
    max_out: usize,
) -> Result<(), String> {
    if count == 0 {
        return Ok(());
    }
    let end_out = out
        .len()
        .checked_add(count)
        .ok_or("UBIFS LZO output overflow")?;
    if end_out > max_out {
        return Err("UBIFS LZO output overrun".into());
    }
    let end_ip = ip.checked_add(count).ok_or("UBIFS LZO input overflow")?;
    let chunk = src.get(*ip..end_ip).ok_or("UBIFS LZO input overrun")?;
    out.extend_from_slice(chunk);
    *ip = end_ip;
    Ok(())
}

fn lzo_copy_match(
    out: &mut Vec<u8>,
    dist: usize,
    count: usize,
    max_out: usize,
) -> Result<(), String> {
    if dist == 0 || dist > out.len() {
        return Err("UBIFS LZO lookbehind overrun".into());
    }
    let end_out = out
        .len()
        .checked_add(count)
        .ok_or("UBIFS LZO output overflow")?;
    if end_out > max_out {
        return Err("UBIFS LZO output overrun".into());
    }
    let mut m_pos = out.len() - dist;
    for _ in 0..count {
        let b = out[m_pos];
        out.push(b);
        m_pos += 1;
    }
    Ok(())
}

/// Strictly bounded, panic-free LZO1X / Linux LZO-RLE decompressor mirroring
/// Linux `lib/lzo/lzo1x_decompress_safe.c`. Never allocates or writes beyond `max_out`.
fn lzo1x_decompress_safe(input: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    if input.len() < 3 {
        return Err("UBIFS LZO input overrun".into());
    }
    let mut out = Vec::with_capacity(max_out.min(PAGE_SIZE));
    let mut ip = 0usize;
    let mut state = 0usize;

    let bitstream_version = if input.len() >= 5 && input[0] == 17 {
        let v = input[1];
        ip = 2;
        v
    } else {
        0
    };

    let first = *input.get(ip).ok_or("UBIFS LZO input overrun")?;
    if first > 17 {
        ip += 1;
        let t = (first as usize) - 17;
        lzo_copy_literals(input, &mut ip, &mut out, t, max_out)?;
        state = if t < 4 { t } else { 4 };
    }

    loop {
        let t = lzo_read_u8(input, &mut ip)?;
        if t < 16 {
            if state == 0 {
                let mut lit = t;
                if lit == 0 {
                    lit = 15usize
                        .checked_add(lzo_read_ext_len(input, &mut ip, max_out)?)
                        .ok_or("UBIFS LZO length overflow")?;
                }
                lit = lit.checked_add(3).ok_or("UBIFS LZO length overflow")?;
                lzo_copy_literals(input, &mut ip, &mut out, lit, max_out)?;
                state = 4;
                continue;
            } else if state != 4 {
                let next = t & 3;
                let b = lzo_read_u8(input, &mut ip)?;
                let dist = 1 + (t >> 2) + (b << 2);
                lzo_copy_match(&mut out, dist, 2, max_out)?;
                lzo_copy_literals(input, &mut ip, &mut out, next, max_out)?;
                state = next;
                continue;
            } else {
                let next = t & 3;
                let b = lzo_read_u8(input, &mut ip)?;
                let dist = 1 + M2_MAX_OFFSET + (t >> 2) + (b << 2);
                lzo_copy_match(&mut out, dist, 3, max_out)?;
                lzo_copy_literals(input, &mut ip, &mut out, next, max_out)?;
                state = next;
                continue;
            }
        } else if t >= 64 {
            let next = t & 3;
            let b = lzo_read_u8(input, &mut ip)?;
            let dist = 1 + ((t >> 2) & 7) + (b << 3);
            let m_len = (t >> 5) + 1;
            lzo_copy_match(&mut out, dist, m_len, max_out)?;
            lzo_copy_literals(input, &mut ip, &mut out, next, max_out)?;
            state = next;
        } else if t >= 32 {
            let mut m_len = (t & 31) + 2;
            if m_len == 2 {
                m_len = 33usize
                    .checked_add(lzo_read_ext_len(input, &mut ip, max_out)?)
                    .ok_or("UBIFS LZO length overflow")?;
            }
            let w = lzo_read_le16(input, &mut ip)?;
            let dist = 1 + (w >> 2);
            let next = w & 3;
            lzo_copy_match(&mut out, dist, m_len, max_out)?;
            lzo_copy_literals(input, &mut ip, &mut out, next, max_out)?;
            state = next;
        } else {
            let peek_w = le16(input, ip).map_err(|_| "UBIFS LZO input overrun")? as usize;
            if (peek_w & 0xfffc) == 0xfffc && (t & 0xf8) == 0x18 && bitstream_version != 0 {
                let b2 = *input.get(ip + 2).ok_or("UBIFS LZO input overrun")? as usize;
                ip += 3;
                let zlen = ((t & 7) | (b2 << 3)) + MIN_ZERO_RUN_LENGTH;
                let end_out = out
                    .len()
                    .checked_add(zlen)
                    .ok_or("UBIFS LZO output overflow")?;
                if end_out > max_out {
                    return Err("UBIFS LZO output overrun".into());
                }
                out.resize(end_out, 0);
                let next = peek_w & 3;
                lzo_copy_literals(input, &mut ip, &mut out, next, max_out)?;
                state = next;
            } else {
                let high_dist = (t & 8) << 11;
                let mut m_len = (t & 7) + 2;
                if m_len == 2 {
                    m_len = 9usize
                        .checked_add(lzo_read_ext_len(input, &mut ip, max_out)?)
                        .ok_or("UBIFS LZO length overflow")?;
                }
                let w = lzo_read_le16(input, &mut ip)?;
                let raw_dist = high_dist + (w >> 2);
                if raw_dist == 0 {
                    if m_len != 3 {
                        return Err("UBIFS LZO malformed EOF marker".into());
                    }
                    if ip != input.len() {
                        return Err("UBIFS LZO trailing input after EOF".into());
                    }
                    return Ok(out);
                }
                let dist = raw_dist + 0x4000;
                let next = w & 3;
                lzo_copy_match(&mut out, dist, m_len, max_out)?;
                lzo_copy_literals(input, &mut ip, &mut out, next, max_out)?;
                state = next;
            }
        }
    }
}

fn decompress(d: &[u8], size: usize, kind: u16) -> Result<Vec<u8>, String> {
    if size > MAX_FILE {
        return Err("UBIFS data block too large".into());
    }
    let out = match kind {
        0 => d.to_vec(),
        1 => lzo1x_decompress_safe(d, size)?,
        2 => {
            let mut out = Vec::new();
            flate2::read::DeflateDecoder::new(d)
                .take(size as u64)
                .read_to_end(&mut out)
                .map_err(|e| e.to_string())?;
            out
        }
        3 => return Err("UBIFS zstd compression is not supported".into()),
        other => return Err(format!("unsupported UBIFS compression type {other}")),
    };
    if out.len() != size {
        return Err("UBIFS decompressed length mismatch".into());
    }
    Ok(out)
}

fn valid_name(d: &[u8]) -> Result<String, String> {
    let s = std::str::from_utf8(d).map_err(|e| e.to_string())?;
    if s.is_empty() || s.contains(['/', '\0']) || s == "." || s == ".." {
        return Err("invalid UBIFS directory entry name".into());
    }
    Ok(s.to_string())
}

pub fn extract(lebs: &[Vec<u8>]) -> Result<Files, String> {
    extract_files(lebs, None)
}

pub fn extract_root_file(lebs: &[Vec<u8>], name: &str) -> Result<Option<Vec<u8>>, String> {
    Ok(extract_files(lebs, Some(name))?.remove(name))
}

fn extract_files(lebs: &[Vec<u8>], root_file: Option<&str>) -> Result<Files, String> {
    let superblock = node(lebs.first().ok_or("UBIFS superblock is missing")?, 0)?;
    let key_format = superblock
        .get(NODE_HEADER + 3)
        .ok_or("UBIFS superblock is truncated")?;
    if *key_format != 0 {
        return Err("unsupported UBIFS key format".into());
    }
    let mut master: Option<&[u8]> = None;
    for index in [1, 2] {
        let leb = match lebs.get(index) {
            Some(l) => l,
            None => continue,
        };
        for offset in (0..leb.len().saturating_sub(NODE_HEADER)).step_by(8) {
            if leb.get(offset..offset + 4) != Some(&UBIFS_MAGIC.to_le_bytes()) {
                continue;
            }
            if let Ok(candidate) = node(leb, offset) {
                if candidate[NODE_HEADER - 4] == 7 {
                    let newer = match master {
                        Some(old) => le64(candidate, 8).unwrap_or(0) > le64(old, 8).unwrap_or(0),
                        None => true,
                    };
                    if newer {
                        master = Some(candidate);
                    }
                }
            }
        }
    }
    let master = master.ok_or("UBIFS master node is missing")?;
    let mut todo = vec![(
        le32(master, 48)?,
        le32(master, 52)? as usize,
        le32(master, 56)? as usize,
    )];
    let mut seen: BTreeSet<(u32, usize)> = BTreeSet::new();
    let mut dents: BTreeMap<(u64, String), u64> = BTreeMap::new();
    let mut sizes: BTreeMap<u64, usize> = BTreeMap::new();
    let mut chunks: BTreeMap<(u64, u32), &[u8]> = BTreeMap::new();
    while let Some((lnum, offset, len)) = todo.pop() {
        if !seen.insert((lnum, offset)) {
            return Err("UBIFS index contains duplicate references".into());
        }
        let leb = lebs
            .get(lnum as usize)
            .ok_or_else(|| {
                format!(
                    "UBIFS index references missing LEB {lnum}; volume has {} LEBs",
                    lebs.len()
                )
            })?;
        let n = node(leb, offset)?;
        if n.len() != len {
            return Err("UBIFS index node length mismatch".into());
        }
        match n[NODE_HEADER - 4] {
            9 => {
                let count = le16(n, 24)? as usize;
                let expected = count
                    .checked_mul(20)
                    .and_then(|bytes| 28usize.checked_add(bytes))
                    .ok_or("UBIFS index branch layout overflow")?;
                if n.len() != expected {
                    return Err("unsupported UBIFS index branch layout".into());
                }
                for branch in n[28..].chunks_exact(20) {
                    todo.push((
                        le32(branch, 0)?,
                        le32(branch, 4)? as usize,
                        le32(branch, 8)? as usize,
                    ));
                }
            }
            0 => {
                if le32(n, 104)? & 0xf000 == 0x8000 {
                    let file_size = usize::try_from(le64(n, 48)?)
                        .map_err(|_| "UBIFS inode size exceeds addressable range")?;
                    sizes.insert(le32(n, 24)? as u64, file_size);
                }
            }
            2 => {
                let parent = le32(n, 24)? as u64;
                let nlen = le16(n, 50)? as usize;
                let name_end = 56usize
                    .checked_add(nlen)
                    .ok_or("UBIFS dent name length overflow")?;
                let name = valid_name(n.get(56..name_end).ok_or("UBIFS dent name truncated")?)?;
                let ino = le64(n, 40)?;
                dents.insert((parent, name), ino);
            }
            1 => {
                if le32(n, 40)? > PAGE_SIZE as u32 {
                    return Err("UBIFS data block exceeds page size".into());
                }
                let ino = le32(n, 24)? as u64;
                let block = le32(n, 28)? & 0x1fff_ffff;
                chunks.insert((ino, block), n);
            }
            3 => {}
            other => return Err(format!("unexpected UBIFS node type {other} in index")),
        }
    }
    build_files(&dents, &sizes, &chunks, root_file)
}

const MAX_TOTAL_EXTRACTED: usize = 64 * 1024 * 1024;

fn build_files(
    dents: &BTreeMap<(u64, String), u64>,
    sizes: &BTreeMap<u64, usize>,
    chunks: &BTreeMap<(u64, u32), &[u8]>,
    root_file: Option<&str>,
) -> Result<Files, String> {
    let mut chunks_by_ino: BTreeMap<u64, Vec<(u32, &[u8])>> = BTreeMap::new();
    for (&(ino, block), &node) in chunks {
        chunks_by_ino.entry(ino).or_default().push((block, node));
    }

    let mut files = Files::new();
    let mut todo = vec![(1u64, String::new())];
    let mut visited: BTreeSet<u64> = BTreeSet::new();
    let mut total_extracted = 0usize;
    while let Some((parent, prefix)) = todo.pop() {
        if !visited.insert(parent) {
            return Err("UBIFS directory tree contains a cycle".into());
        }
        for ((_, name), ino) in dents
            .range((parent, String::new())..)
            .take_while(|((p, _), _)| *p == parent)
        {
            if *ino == 0 || root_file.is_some_and(|wanted| wanted != name.as_str()) {
                continue;
            }
            let path = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            match sizes.get(ino) {
                Some(&size) => {
                    if size > MAX_FILE {
                        return Err(format!("{path} exceeds the size limit"));
                    }
                    total_extracted = total_extracted
                        .checked_add(size)
                        .ok_or("UBIFS extracted archive size overflow")?;
                    if total_extracted > MAX_TOTAL_EXTRACTED {
                        return Err("UBIFS extracted archive exceeds cumulative size limit".into());
                    }
                    let ino_chunks = chunks_by_ino.get(ino).map(Vec::as_slice).unwrap_or(&[]);
                    if size > 1024 * 1024 && ino_chunks.is_empty() {
                        return Err(format!("{path} is an unbacked sparse UBIFS file"));
                    }
                    let mut out = vec![0u8; size];
                    for &(block, n) in ino_chunks {
                        let start = (block as usize)
                            .checked_mul(PAGE_SIZE)
                            .ok_or("UBIFS block offset overflow")?;
                        if start >= size {
                            return Err(format!("{path} block exceeds file size"));
                        }
                        let decoded = decompress(
                            n.get(48..).ok_or("UBIFS data node is truncated")?,
                            le32(n, 40)? as usize,
                            le16(n, 44)?,
                        )?;
                        let count = decoded.len().min(size - start);
                        let end = start
                            .checked_add(count)
                            .ok_or("UBIFS block end offset overflow")?;
                        out[start..end].copy_from_slice(&decoded[..count]);
                    }
                    files.insert(path, out);
                }
                None if root_file.is_none() => todo.push((*ino, path)),
                None => return Err(format!("{path} is not a regular UBIFS file")),
            }
        }
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_file_extraction_skips_unrelated_large_files() {
        let name = "config_hs_bak.xml";
        let data = b"backup configuration";
        let dents = BTreeMap::from([((1, "unrelated.bin".to_string()), 10), ((1, name.into()), 11)]);
        let sizes = BTreeMap::from([(10, MAX_FILE + 1), (11, data.len())]);
        let mut node = vec![0; 48];
        node[40..44].copy_from_slice(&(data.len() as u32).to_le_bytes());
        node.extend_from_slice(data);
        let chunks = BTreeMap::from([((11, 0), node.as_slice())]);

        let selected = build_files(&dents, &sizes, &chunks, Some(name)).unwrap();
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[name].as_slice(), data);
        assert!(build_files(&dents, &sizes, &chunks, Some("absent.xml"))
            .unwrap()
            .is_empty());
        assert_eq!(
            build_files(&dents, &sizes, &chunks, None).unwrap_err(),
            "unrelated.bin exceeds the size limit"
        );
    }

    #[test]
    fn rejects_sparse_and_cumulative_memory_amplification() {
        let mut dents = BTreeMap::new();
        let mut sizes = BTreeMap::new();
        let chunks = BTreeMap::new();
        sizes.insert(10, 2 * 1024 * 1024);
        dents.insert((1, "sparse.bin".to_string()), 10);
        assert!(build_files(&dents, &sizes, &chunks, None)
            .unwrap_err()
            .contains("unbacked sparse"));

        let mut dents2 = BTreeMap::new();
        let mut sizes2 = BTreeMap::new();
        let mut node = vec![0u8; 48];
        node[40..44].copy_from_slice(&4u32.to_le_bytes());
        node.extend_from_slice(b"data");
        let chunks2 = BTreeMap::from([((20, 0), node.as_slice())]);
        sizes2.insert(20, MAX_FILE);
        for i in 0..5 {
            dents2.insert((1, format!("dup{i}.bin")), 20);
        }
        assert!(build_files(&dents2, &sizes2, &chunks2, None)
            .unwrap_err()
            .contains("cumulative size limit"));
    }

    #[test]
    fn node_rejects_overflowing_offsets_and_lengths() {
        let mut buf = vec![0u8; 64];
        buf[8..12].copy_from_slice(&UBIFS_MAGIC.to_le_bytes());
        buf[24..28].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(node(&buf, 8).is_err());
        assert!(node(&buf, usize::MAX - 4).is_err());
        assert!(le32(&buf, usize::MAX - 2).is_err());
    }

    #[test]
    fn lzo1x_decodes_valid_literals_rle_and_zero_runs() {
        // Initial literal run: 17 + 4 = 21 => 4 literals "ABCD", then M2 match len=5, dist=2
        // (copies "CDCDC"), next=0, then EOF (0x11 0x00 0x00).
        // M2 header: len=5 => (m_len-1)<<5 = 4<<5 = 0x80; dist=2 => (dist-1)=1 => ((1&7)<<2)=0x04; next=0 => 0x84, b=0x00.
        let stream = [21u8, b'A', b'B', b'C', b'D', 0x84, 0x00, 0x11, 0x00, 0x00];
        let out = decompress(&stream, 9, 1).unwrap();
        assert_eq!(out, b"ABCDCDCDC");

        // Linux LZO-RLE bitstream_version=1 zero-run: header [17, 1], then 1 literal 'X' (17+1=18),
        // then zero-run of 4 + 12 = 16 zeros (t=0x18|(12&7)=0x1c, w=0xfffc, b2=12>>3=1), then EOF.
        let rle = [17u8, 1, 18, b'X', 0x1c, 0xfc, 0xff, 0x01, 0x11, 0x00, 0x00];
        let out_rle = decompress(&rle, 17, 1).unwrap();
        assert_eq!(out_rle[0], b'X');
        assert!(out_rle[1..].iter().all(|&b| b == 0));
    }

    #[test]
    fn lzo1x_rejects_decompression_bomb_and_invalid_lookbehind() {
        // Bomb: 1 literal 'A', then M3 extended match (t=0x20, many 0x00 bytes -> huge repeat at dist=1)
        // Must fail cleanly with output overrun without allocating or panicking.
        let mut bomb = vec![18u8, b'A', 0x20];
        bomb.extend(std::iter::repeat(0u8).take(1024));
        bomb.extend_from_slice(&[0x01, 0x00, 0x00, 0x11, 0x00, 0x00]);
        let err = decompress(&bomb, 64, 1).unwrap_err();
        assert!(err.contains("output overrun"), "unexpected err: {err}");

        // Lookbehind overrun: 1 literal 'A', then M2 match at dist=10 > out.len()=1
        let bad_lb = [18u8, b'A', 0x64, 0x01, 0x11, 0x00, 0x00];
        let err_lb = decompress(&bad_lb, 16, 1).unwrap_err();
        assert!(err_lb.contains("lookbehind overrun"), "unexpected err: {err_lb}");

        // Trailing bytes after EOF rejected cleanly
        let trailing = [21u8, b'A', b'B', b'C', b'D', 0x11, 0x00, 0x00, 0xff];
        assert!(decompress(&trailing, 4, 1).is_err());
    }
}
