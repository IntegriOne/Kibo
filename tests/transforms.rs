use kibo::codec::{Codec, smart_decode, transform};
use std::io::Read;

#[test]
fn chained_transforms_preserve_binary_and_utf8() {
    for &kind in Codec::ALL {
        let input: &[u8] = if kind == Codec::Html {
            "<α> & \"".as_bytes()
        } else {
            b"\x00foo\xff +%"
        };
        let bytes = transform(kind, true, input).unwrap();
        assert_eq!(transform(kind, false, &bytes).unwrap(), input, "{kind:?}");
    }
    assert_eq!(transform(Codec::Base64, false, b"-_8").unwrap(), [251, 255]);
    assert_eq!(
        transform(Codec::Url, false, b"hello+world%21").unwrap(),
        b"hello world!"
    );
    assert!(transform(Codec::Url, false, b"%0x").is_err());
    assert!(transform(Codec::Hex, false, b"0").is_err());
    assert!(transform(Codec::Base64, false, b"????").is_err());
}

#[test]
fn smart_decode_removes_one_layer_and_preserves_binary() {
    let raw = [0u8, 251, 255];
    let gzip = transform(Codec::Gzip, true, &raw).unwrap();
    assert_eq!(
        smart_decode(&gzip).unwrap(),
        Some((Codec::Gzip, raw.to_vec()))
    );
    for (input, kind, decoded) in [
        (b"SGVsbG8%3D".as_slice(), Codec::Url, b"SGVsbG8=".as_slice()),
        (b"SGVsbG8=", Codec::Base64, b"Hello"),
        (b" -_8=\r\n", Codec::Base64, &[251, 255]),
        (b"a&amp;b", Codec::Html, b"a&b"),
        (b"0061ff", Codec::Hex, &[0, 97, 255]),
    ] {
        assert_eq!(smart_decode(input).unwrap(), Some((kind, decoded.to_vec())));
    }
}

#[test]
fn smart_decode_leaves_ambiguous_plain_text_untouched() {
    for input in [
        b"".as_slice(),
        b"password",
        b"test-msg",
        b"one+two",
        b"&notanentity;",
    ] {
        assert_eq!(smart_decode(input).unwrap(), None);
    }
    assert!(smart_decode(b"\x1f\x8b\0").is_err());
    assert!(smart_decode(b"%41%QQ").is_err());
}

#[test]
fn smart_decode_bounds_gzip_output() {
    let mut gzip = flate2::read::GzEncoder::new(
        std::io::repeat(0).take(4 * 1024 * 1024 + 1),
        flate2::Compression::fast(),
    );
    let mut compressed = Vec::new();
    gzip.read_to_end(&mut compressed).unwrap();
    assert_eq!(
        smart_decode(&compressed).unwrap_err().to_string(),
        "Decompressed data exceeds 4 MiB"
    );
}

#[test]
fn decoder_keeps_views_and_edits_until_an_upstream_change() {
    use kibo::decoder::{
        decoder_tool::{DecoderTool, Operation},
        transforms::Kind,
    };

    let mut recipe = DecoderTool::default();
    let encode = |name| Operation {
        kind: Kind::Encode,
        name,
    };
    recipe.apply(0, encode("base64")).unwrap();
    recipe.apply(1, encode("url")).unwrap();
    let first = recipe.evaluate(0, b"A".to_vec(), false);
    assert_eq!(first[1].bytes, b"QQ==");
    assert_eq!(first[2].bytes, b"QQ%3D%3D");
    recipe.change_view(1, true);
    recipe.edit(1, &[0, 255, 128]);
    let saved = serde_json::to_string(&recipe).unwrap();
    let mut restored: DecoderTool = serde_json::from_str(&saved).unwrap();
    let edited = restored.evaluate(0, b"A".to_vec(), false);
    assert_eq!(edited[1].bytes, [0, 255, 128]);
    assert_eq!(edited[2].bytes, b"%00%FF%80");
    restored.edit(0, b"B");
    let changed = restored.evaluate(0, b"B".to_vec(), false);
    assert!(changed[1].hex && !changed[2].hex);
    assert_eq!(changed[1].bytes, b"Qg==");
    assert_eq!(changed[2].bytes, b"Qg%3D%3D");
    assert_eq!(changed.len(), 3);

    restored.insert(1, encode("ascii hex")).unwrap();
    assert_eq!(
        restored.evaluate(0, b"B".to_vec(), false)[3].bytes,
        b"51673d3d"
    );
    restored.apply(1, encode("plain")).unwrap();
    assert_eq!(
        restored.evaluate(0, b"B".to_vec(), false)[3].bytes,
        b"Qg%3D%3D"
    );
    assert!(restored.remove(1));
    assert_eq!(restored.evaluate(0, b"B".to_vec(), false), changed);
}

#[test]
fn decoder_rejects_bad_recipes_and_recovers_after_invalid_input() {
    use kibo::decoder::{
        decoder_tool::{DecoderTool, MAX_OPERATIONS, Operation},
        transforms::Kind,
    };
    let mut chain = DecoderTool::default();
    chain.smart_decode(0, b"QQ==").unwrap();
    assert!(chain.smart_decode(0, b"!").is_err());
    let bad = chain.evaluate(0, b"!!!".to_vec(), false);
    assert!(!bad[0].error.is_empty());
    assert_eq!(bad[1].bytes, b"!!!");
    let fixed = chain.evaluate(0, b"Qg==".to_vec(), false);
    assert!(fixed[0].error.is_empty());
    assert_eq!(fixed[1].bytes, b"B");
    let encoded = serde_json::to_string(&chain).unwrap();
    assert!(serde_json::from_str::<DecoderTool>(&encoded.replace("base64", "missing")).is_err());
    let op = Operation {
        kind: Kind::Encode,
        name: "plain",
    };
    assert!(chain.insert(2, op).is_err());
    for i in 1..MAX_OPERATIONS {
        chain.insert(i, op).unwrap();
    }
    assert!(chain.insert(0, op).is_err());
    let mut oversized = serde_json::to_value(&chain).unwrap();
    let rows = oversized.as_array_mut().unwrap();
    rows.push(rows[0].clone());
    assert!(serde_json::from_value::<DecoderTool>(oversized).is_err());
}

// Random's 48-bit LCG reproduces the original legacy fixtures exactly.
struct RustRandom(u64);

impl RustRandom {
    fn new(seed: u64) -> Self {
        Self(seed ^ 0x5deece66d)
    }
    fn bits(&mut self, bits: u32) -> u32 {
        self.0 = self.0.wrapping_mul(0x5deece66d).wrapping_add(11) & ((1 << 48) - 1);
        (self.0 >> (48 - bits)) as u32
    }
    fn bytes(&mut self, size: usize) -> Vec<u8> {
        let mut data = vec![0; size];
        for chunk in data.chunks_mut(4) {
            chunk.copy_from_slice(&self.bits(32).to_le_bytes()[..chunk.len()]);
        }
        data
    }
    fn double(&mut self) -> f64 {
        ((u64::from(self.bits(26)) << 27) + u64::from(self.bits(27))) as f64 / (1u64 << 53) as f64
    }
}

#[test]
fn rust_decoder_base64_alphabets_padding_whitespace_and_bad_groups() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use kibo::decoder::transforms::{Failure, Transforms};
    let decoder = Transforms::default();
    let decode = |text: &str| decoder.decode("base64", text.as_bytes());
    for input in ["+/+/", "-_-_"] {
        assert_eq!(decode(input).unwrap(), [251, 255, 191]);
    }
    assert_eq!(decode("eyJxIjoiPz8_Pj4-In0").unwrap(), br#"{"q":"???>>>"}"#);
    let mut random = RustRandom::new(19);
    for size in 0..=70 {
        let bytes = random.bytes(size);
        let encoded = URL_SAFE_NO_PAD.encode(&bytes);
        assert_eq!(decode(&encoded).unwrap(), bytes);
    }
    for input in ["aGVsbG8", "aGVs\r\nbG8", " aGVsbG8= "] {
        assert_eq!(decode(input).unwrap(), b"hello");
    }
    assert!(decode("").unwrap().is_empty());
    for bad in [
        "!!!!",
        "aGVsbG8=!!!",
        "aGVs bG8=*",
        "a",
        "aGVsbG8=x",
        "aGVsbG8=-",
        "QQ==QQ==",
        "=",
        "@@@",
    ] {
        assert!(matches!(decode(bad), Err(Failure::Invalid(_))), "{bad}");
    }
    assert_eq!(decoder.guess(b"+_-_"), Some("base64"));
    assert_eq!(
        smart_decode(b"TWFu").unwrap(),
        Some((Codec::Base64, b"Man".to_vec()))
    );
    assert_eq!(
        smart_decode(b"+_-_").unwrap(),
        Some((Codec::Base64, vec![251, 255, 191]))
    );
}

#[test]
fn rust_decoder_html_scan_bounds_lookahead_and_preserves_unknown_names() {
    let html = |data: &[u8]| transform(Codec::Html, false, data).unwrap();
    let input = b"a&".repeat(200_000);
    let start = std::time::Instant::now();
    let out = html(&input);
    let elapsed = start.elapsed();
    assert_eq!(out, input);
    assert!(
        elapsed < std::time::Duration::from_millis(300),
        "400 KB took {elapsed:?}"
    );
    assert_eq!(html(b"&#0000000065;&#00000000065;"), b"A&#00000000065;");
    assert_eq!(html(b"&copy;&laquo;x&raquo;"), [169, 171, b'x', 187]);
    assert_eq!(
        html(b"&euro;&Dagger;"),
        [0xe2, 0x82, 0xac, 0xe2, 0x80, 0xa1]
    );
    assert_eq!(html(b"&Eacute;&eacute;&Uuml;"), [0xc9, 0xe9, 0xdc]);
    assert_eq!(html(b"&AMP;&LT;&Amp;"), b"&<&Amp;");
    assert_eq!(
        html(b"&#255;&#Xff;&#x1f600;"),
        [0xff, 0xff, 0xf0, 0x9f, 0x98, 0x80]
    );
}

#[test]
fn rust_decoder_brotli_every_small_size_and_alphabet() {
    for size in 0..=300 {
        for symbols in [1, 2, 3, 4, 5, 17, 256] {
            let data: Vec<_> = (0..size).map(|i| (i * 7 % symbols) as u8).collect();
            let packed = transform(Codec::Brotli, true, &data).unwrap();
            assert_eq!(
                transform(Codec::Brotli, false, &packed).unwrap(),
                data,
                "{size} bytes of {symbols}"
            );
        }
    }
}

#[test]
fn rust_decoder_brotli_block_boundaries_and_far_repeats() {
    use sha2::{Digest, Sha256};
    let pack = |data: &[u8]| {
        let packed = transform(Codec::Brotli, true, data).unwrap();
        assert_eq!(transform(Codec::Brotli, false, &packed).unwrap(), data);
        packed
    };
    let mut random = RustRandom::new(7);
    for size in [1000, 65535, 65536, 65537, 262143, 262144, 262145, 700000] {
        let noise = random.bytes(size);
        let skewed: Vec<_> = (0..size)
            .map(|_| (-random.double().ln() * 9.) as u8)
            .collect();
        let repeated: Vec<_> = b"a repeated line of text, "
            .iter()
            .copied()
            .cycle()
            .take(size)
            .collect();
        assert!(
            pack(&noise).len() < size + size / 50 + 400,
            "noise at {size}"
        );
        pack(&skewed);
        assert!(pack(&repeated).len() < 400, "repeat at {size}");
    }
    let mut far = RustRandom::new(11).bytes(900000);
    far.copy_within(0..250000, 600000);
    let packed = pack(&far);
    assert!(packed.len() < 680000);
    // SHA-256 of the stream emitted by the repository's BrotliEncoder.
    assert_eq!(
        hex::encode(Sha256::digest(&packed)),
        "cff236bfe01e69adeae09c783a6bc6fd67123511f700dd1dd3fc1ec4a22d33e2"
    );
}

#[test]
fn rust_decoder_gzip_detection_and_unpack_budgets() {
    use kibo::decoder::transforms::{Failure, Transforms, encode};
    let decoder = Transforms { limit: 1 << 20 };
    let small = b"hello hello hello world world";
    let big = vec![0; 4 << 20];
    for name in ["gzip", "deflate", "brotli"] {
        let packed = encode(name, small).unwrap();
        assert_eq!(decoder.decode(name, &packed).unwrap(), small);
        if name == "gzip" {
            assert_eq!(decoder.guess(&packed), Some("gzip"));
        }
        let packed = encode(name, &big).unwrap();
        assert!(
            matches!(decoder.decode(name,&packed),Err(Failure::Limit(n)) if n == 1 << 20),
            "{name}"
        );
        if name == "gzip" {
            assert_eq!(decoder.guess(&packed), None);
        }
    }
    assert_eq!(
        smart_decode(b"a%2520b").unwrap(),
        Some((Codec::Url, b"a%20b".to_vec()))
    );
    assert_eq!(
        smart_decode(b"\xff%20").unwrap(),
        Some((Codec::Url, vec![255, 32]))
    );
}

#[test]
fn smart_decode_detects_new_pentest_encodings() {
    let deflated = transform(Codec::Deflate, true, b"hello world").unwrap();
    assert_eq!(
        smart_decode(&deflated).unwrap(),
        Some((Codec::Deflate, b"hello world".to_vec()))
    );
    assert_eq!(
        smart_decode(br"\u0048\u0069").unwrap(),
        Some((Codec::UnicodeEscape, b"Hi".to_vec()))
    );
    assert_eq!(
        smart_decode(br"\x41\x42").unwrap(),
        Some((Codec::HexEscape, b"AB".to_vec()))
    );
    assert_eq!(
        smart_decode(b"01000001 01000010").unwrap(),
        Some((Codec::Binary, b"AB".to_vec()))
    );
    assert_eq!(
        smart_decode(b"MZXW6===").unwrap(),
        Some((Codec::Base32, b"foo".to_vec()))
    );
    assert_eq!(
        smart_decode(b"hello=20world").unwrap(),
        Some((Codec::QuotedPrintable, b"hello world".to_vec()))
    );
    assert_eq!(smart_decode(b"PASSWORD").unwrap(), None);
}
