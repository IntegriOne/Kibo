//! HPACK (RFC 7541) header codec for HTTP/2 race requests (from `race.h2.Hpack`).

use std::sync::OnceLock;

/// Static table entries (RFC 7541 Appendix A), 1-indexed via `index - 1`.
const STATIC_TABLE: &[(&str, &str)] = &[
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

/// Error returned on invalid HPACK input or header fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HpackError(pub String);

impl std::fmt::Display for HpackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Literal-without-indexing HPACK encoder.
#[derive(Debug, Clone)]
pub struct Encoder {
    pub max_table_size: usize,
}

impl Encoder {
    pub fn new(max_table_size: usize) -> Self {
        Self { max_table_size }
    }

    /// Encodes `(name, value)` pairs as an HPACK block using literal header fields without indexing.
    pub fn encode(&self, headers: &[(&str, &str)]) -> Result<Vec<u8>, HpackError> {
        let mut out = Vec::new();
        for &(name, value) in headers {
            check_name(name)?;
            check_value(name, value)?;
            out.push(0x00);
            write_string(&mut out, name);
            write_string(&mut out, value);
        }
        Ok(out)
    }
}

/// Stateful HPACK decoder maintaining the dynamic table across header blocks on one connection.
#[derive(Debug, Clone)]
pub struct Decoder {
    max_table_size: usize,
    table_max_size: usize,
    table_size: usize,
    dynamic: Vec<(String, String)>,
}

impl Decoder {
    const ENTRY_OVERHEAD: usize = 32;

    pub fn new(max_table_size: usize) -> Self {
        Self {
            max_table_size,
            table_max_size: max_table_size,
            table_size: 0,
            dynamic: Vec::new(),
        }
    }

    pub fn decode(&mut self, block: &[u8]) -> Result<Vec<(String, String)>, HpackError> {
        let mut out = Vec::new();
        let mut at = 0usize;
        let mut field_seen = false;

        while at < block.len() {
            let first = block[at];
            if (first & 0x80) != 0 {
                let idx = read_integer(block, &mut at, 7)?;
                let (name, val) = self.field(idx)?;
                out.push((name.to_string(), val.to_string()));
                field_seen = true;
            } else if (first & 0x40) != 0 {
                let name_idx = read_integer(block, &mut at, 6)?;
                let name = if name_idx == 0 {
                    read_string(block, &mut at)?
                } else {
                    self.field(name_idx)?.0.to_string()
                };
                let value = read_string(block, &mut at)?;
                out.push((name.clone(), value.clone()));
                self.add(name, value);
                field_seen = true;
            } else if (first & 0x20) != 0 {
                if field_seen {
                    return Err(HpackError(
                        "table size update after the first header field".to_string(),
                    ));
                }
                let size = read_integer(block, &mut at, 5)?;
                if size > self.max_table_size {
                    return Err(HpackError(format!(
                        "table size {size} is above the allowed {}",
                        self.max_table_size
                    )));
                }
                self.table_max_size = size;
                self.evict_to(size);
            } else {
                let name_idx = read_integer(block, &mut at, 4)?;
                let name = if name_idx == 0 {
                    read_string(block, &mut at)?
                } else {
                    self.field(name_idx)?.0.to_string()
                };
                let value = read_string(block, &mut at)?;
                out.push((name, value));
                field_seen = true;
            }
        }
        Ok(out)
    }

    fn field(&self, index: usize) -> Result<(&str, &str), HpackError> {
        if index == 0 {
            return Err(HpackError("header index 0".to_string()));
        }
        if index <= STATIC_TABLE.len() {
            return Ok(STATIC_TABLE[index - 1]);
        }
        let dyn_idx = index - STATIC_TABLE.len() - 1;
        self.dynamic
            .get(dyn_idx)
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .ok_or_else(|| HpackError(format!("header index {index} is past the table")))
    }

    fn add(&mut self, name: String, value: String) {
        let size = name.len() + value.len() + Self::ENTRY_OVERHEAD;
        if size > self.table_max_size {
            self.dynamic.clear();
            self.table_size = 0;
            return;
        }
        self.evict_to(self.table_max_size - size);
        self.dynamic.insert(0, (name, value));
        self.table_size += size;
    }

    fn evict_to(&mut self, limit: usize) {
        while self.table_size > limit {
            let Some((name, value)) = self.dynamic.pop() else {
                break;
            };
            self.table_size = self
                .table_size
                .saturating_sub(name.len() + value.len() + Self::ENTRY_OVERHEAD);
        }
    }
}

fn write_integer(out: &mut Vec<u8>, mask: u8, prefix_bits: u8, mut value: usize) {
    let max = (1usize << prefix_bits) - 1;
    if value < max {
        out.push(mask | (value as u8));
        return;
    }
    out.push(mask | (max as u8));
    value -= max;
    while value >= 128 {
        out.push(((value & 0x7f) as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn write_string(out: &mut Vec<u8>, text: &str) {
    let octets: Vec<u8> = text.chars().map(|c| c as u8).collect();
    write_integer(out, 0x00, 7, octets.len());
    out.extend_from_slice(&octets);
}

fn check_name(name: &str) -> Result<(), HpackError> {
    if name.is_empty() {
        return Err(HpackError("empty header name".to_string()));
    }
    for ch in name.chars() {
        if (ch as u32) > 0xff {
            return Err(HpackError(format!(
                "header name is not a byte string: {name}"
            )));
        }
        if ch.is_ascii_uppercase() {
            return Err(HpackError(format!("header name is not lowercase: {name}")));
        }
        if ch == '\0' || ch == '\r' || ch == '\n' {
            return Err(HpackError(format!(
                "header name has a control character: {name}"
            )));
        }
    }
    Ok(())
}

fn check_value(name: &str, value: &str) -> Result<(), HpackError> {
    for ch in value.chars() {
        if (ch as u32) > 0xff {
            return Err(HpackError(format!("value of {name} is not a byte string")));
        }
        if ch == '\0' || ch == '\r' || ch == '\n' {
            return Err(HpackError(format!(
                "value of {name} has a control character"
            )));
        }
    }
    Ok(())
}

fn read_integer(block: &[u8], at: &mut usize, prefix_bits: u8) -> Result<usize, HpackError> {
    if *at >= block.len() {
        return Err(HpackError("truncated integer".to_string()));
    }
    let max = (1usize << prefix_bits) - 1;
    let mut value = (block[*at] as usize) & max;
    *at += 1;
    if value < max {
        return Ok(value);
    }
    let mut shift = 0u32;
    loop {
        if *at >= block.len() {
            return Err(HpackError("truncated integer".to_string()));
        }
        let next = block[*at] as usize;
        *at += 1;
        value = value
            .checked_add((next & 0x7f) << shift)
            .ok_or_else(|| HpackError("integer too large".to_string()))?;
        if value > i32::MAX as usize {
            return Err(HpackError("integer too large".to_string()));
        }
        if (next & 0x80) == 0 {
            return Ok(value);
        }
        shift += 7;
        if shift > 28 {
            return Err(HpackError("integer too large".to_string()));
        }
    }
}

fn read_string(block: &[u8], at: &mut usize) -> Result<String, HpackError> {
    if *at >= block.len() {
        return Err(HpackError("truncated string".to_string()));
    }
    let huffman = (block[*at] & 0x80) != 0;
    let length = read_integer(block, at, 7)?;
    let left = block.len().saturating_sub(*at);
    if length > left {
        return Err(HpackError(format!(
            "truncated string: {length} octets asked for, {left} left"
        )));
    }
    let slice = &block[*at..*at + length];
    *at += length;
    if huffman {
        huffman_decode(slice)
    } else {
        Ok(slice.iter().map(|&b| b as char).collect())
    }
}

const EOS: usize = 256;

const HUFFMAN_CODES: [u32; 257] = [
    8184, 8388568, 268435426, 268435427, 268435428, 268435429, 268435430, 268435431, 268435432,
    16777194, 1073741820, 268435433, 268435434, 1073741821, 268435435, 268435436, 268435437,
    268435438, 268435439, 268435440, 268435441, 268435442, 1073741822, 268435443, 268435444,
    268435445, 268435446, 268435447, 268435448, 268435449, 268435450, 268435451, 20, 1016, 1017,
    4090, 8185, 21, 248, 2042, 1018, 1019, 249, 2043, 250, 22, 23, 24, 0, 1, 2, 25, 26, 27, 28, 29,
    30, 31, 92, 251, 32764, 32, 4091, 1020, 8186, 33, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102,
    103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 252, 115, 253, 8187, 524272, 8188,
    16380, 34, 32765, 3, 35, 4, 36, 5, 37, 38, 39, 6, 116, 117, 40, 41, 42, 7, 43, 118, 44, 8, 9,
    45, 119, 120, 121, 122, 123, 32766, 2044, 16381, 8189, 268435452, 1048550, 4194258, 1048551,
    1048552, 4194259, 4194260, 4194261, 8388569, 4194262, 8388570, 8388571, 8388572, 8388573,
    8388574, 16777195, 8388575, 16777196, 16777197, 4194263, 8388576, 16777198, 8388577, 8388578,
    8388579, 8388580, 2097116, 4194264, 8388581, 4194265, 8388582, 8388583, 16777199, 4194266,
    2097117, 1048553, 4194267, 4194268, 8388584, 8388585, 2097118, 8388586, 4194269, 4194270,
    16777200, 2097119, 4194271, 8388587, 8388588, 2097120, 2097121, 4194272, 2097122, 8388589,
    4194273, 8388590, 8388591, 1048554, 4194274, 4194275, 4194276, 8388592, 4194277, 4194278,
    8388593, 67108832, 67108833, 1048555, 524273, 4194279, 8388594, 4194280, 33554412, 67108834,
    67108835, 67108836, 134217694, 134217695, 67108837, 16777201, 33554413, 524274, 2097123,
    67108838, 134217696, 134217697, 67108839, 134217698, 16777202, 2097124, 2097125, 67108840,
    67108841, 268435453, 134217699, 134217700, 134217701, 1048556, 16777203, 1048557, 2097126,
    4194281, 2097127, 2097128, 8388595, 4194282, 4194283, 33554414, 33554415, 16777204, 16777205,
    67108842, 8388596, 67108843, 134217702, 67108844, 67108845, 134217703, 134217704, 134217705,
    134217706, 134217707, 268435454, 134217708, 134217709, 134217710, 134217711, 134217712,
    67108846, 1073741823,
];

const HUFFMAN_LENGTHS: [u8; 257] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26, 30,
];

struct HuffmanTree {
    zero: Vec<i32>,
    one: Vec<i32>,
    symbol: Vec<i32>,
}

fn huffman_tree() -> &'static HuffmanTree {
    static TREE: OnceLock<HuffmanTree> = OnceLock::new();
    TREE.get_or_init(|| {
        let total_bits: usize = HUFFMAN_LENGTHS.iter().map(|&l| l as usize).sum();
        let cap = 1 + total_bits;
        let mut zero = vec![-1i32; cap];
        let mut one = vec![-1i32; cap];
        let mut symbol = vec![-1i32; cap];
        let mut nodes = 1i32;

        for sym in 0..=EOS {
            let mut node = 0usize;
            let len = HUFFMAN_LENGTHS[sym] as i32;
            for bit in (0..len).rev() {
                let b = (HUFFMAN_CODES[sym] >> bit) & 1;
                let child = if b == 0 {
                    &mut zero[node]
                } else {
                    &mut one[node]
                };
                if *child < 0 {
                    *child = nodes;
                    nodes += 1;
                }
                node = *child as usize;
            }
            symbol[node] = sym as i32;
        }
        HuffmanTree { zero, one, symbol }
    })
}

fn huffman_decode(data: &[u8]) -> Result<String, HpackError> {
    let tree = huffman_tree();
    let mut text = String::with_capacity(data.len());
    let mut node = 0usize;
    let mut bits = 0u32;
    let mut ones = true;

    for &octet in data {
        for shift in (0..8).rev() {
            let bit = (octet >> shift) & 1;
            let next = if bit == 0 {
                tree.zero[node]
            } else {
                tree.one[node]
            };
            if next < 0 {
                return Err(HpackError("invalid Huffman code".to_string()));
            }
            node = next as usize;
            bits += 1;
            ones &= bit == 1;
            let sym = tree.symbol[node];
            if sym >= 0 {
                if sym as usize == EOS {
                    return Err(HpackError("Huffman code for EOS in a string".to_string()));
                }
                text.push((sym as u8) as char);
                node = 0;
                bits = 0;
                ones = true;
            }
        }
    }

    if node != 0 && (bits > 7 || !ones) {
        return Err(HpackError(
            "Huffman padding is not a prefix of EOS".to_string(),
        ));
    }
    Ok(text)
}
