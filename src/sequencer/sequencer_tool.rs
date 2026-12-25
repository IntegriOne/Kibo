//! Live sample capture, token location scanning, manual sample loading,
//! and statistical randomness analysis from SequencerTool.
use crate::{
    core::{
        bytes,
        http_message::HttpMessage,
        http_mode::HttpMode,
        http_service::HttpService,
        read_local,
        resource_pool::{max_worker_threads, min_worker_threads},
        session_hook::SessionHook,
        traffic_log::TrafficLog,
        upstream_proxy::UpstreamProxy,
    },
    intruder::cached_regex,
    proxy::memory_guard::{
        COMPRESS_MIN_BYTES, compress_bytes, decompress_bytes, ram_budget_bytes,
    },
    repeater::{
        http_engine::{
            CancelToken, H1ConnectionPool, H2ConnectionPool, prepare_request,
            send_request_with_pools,
        },
        settings::{FollowRedirects, RepeaterSettings},
    },
};
use base64::{
    Engine, alphabet,
    engine::{
        DecodePaddingMode,
        general_purpose::{GeneralPurpose, GeneralPurposeConfig},
    },
};
use flate2::{Compression, write::GzEncoder};
use regex::Regex;
use serde::Serialize;
use serde_json::Value as JsonValue;
use std::{
    collections::{HashMap, HashSet},
    fmt::Write as _,
    io::{self, Write as _},
    path::Path,
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

const BIT_CAP: usize = 20_000;
const FIPS_MIN_BITS: usize = 18_000;
const FIPS_MAX_BITS: usize = 22_000;
const MAX_SAMPLE_BYTES: usize = 64 * 1024 * 1024;
const AUTOCORR_LAGS: [usize; 5] = [1, 2, 4, 8, 16];
pub const MIN_SAMPLE: usize = 100;
pub const ANALYSES: [&str; 10] = [
    "Count",
    "Transitions",
    "FIPS monobit",
    "FIPS poker",
    "FIPS runs",
    "FIPS long run",
    "Spectral",
    "Correlation",
    "Compression",
    "Chi-square",
];

/// Named indices into [`Options::enabled`] to avoid raw magic numbers.
#[repr(usize)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnalysisTest {
    Count = 0,
    Transitions = 1,
    FipsMonobit = 2,
    FipsPoker = 3,
    FipsRuns = 4,
    FipsLongRun = 5,
    Spectral = 6,
    Correlation = 7,
    Compression = 8,
    ChiSquare = 9,
}

static BASE64_DECODER: LazyLock<GeneralPurpose> = LazyLock::new(|| {
    GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    )
});

#[derive(Clone)]
pub struct Options {
    pub decode: bool,
    pub ignore_outliers: bool,
    pub deviation: i32,
    pub pad_start: bool,
    pub pad: String,
    pub enabled: [bool; 10],
}
impl Options {
    #[inline]
    pub fn is_enabled(&self, test: AnalysisTest) -> bool {
        self.enabled[test as usize]
    }
}
impl Default for Options {
    fn default() -> Self {
        Self {
            decode: false,
            ignore_outliers: true,
            deviation: 5,
            pad_start: true,
            pad: "0".into(),
            enabled: [true; 10],
        }
    }
}
pub fn pad_char(input: &str) -> u16 {
    if input.len() == 2 && input.bytes().all(|b| b.is_ascii_hexdigit()) {
        if let Ok(value) = u8::from_str_radix(input, 16) {
            return u16::from(value);
        }
    }
    input.encode_utf16().next().unwrap_or(u16::from(b'0'))
}

fn decode_bytes(value: &str) -> Option<Vec<u8>> {
    let trimmed = value.trim();
    let mut encoded = Vec::with_capacity(trimmed.len());
    for b in trimmed.bytes() {
        match b {
            b'-' => encoded.push(b'+'),
            b'_' => encoded.push(b'/'),
            b'+' | b'/' | b'=' => encoded.push(b),
            b if b.is_ascii_alphanumeric() => encoded.push(b),
            _ => {}
        }
    }
    BASE64_DECODER.decode(encoded).ok()
}

/// Prepared token preserving raw byte fidelity for bit-level tests alongside
/// UTF-16 code units for character-position analysis.
struct PreparedToken {
    units: Vec<u16>,
    raw: Vec<u8>,
}

fn units_to_lossless_bytes(units: &[u16]) -> Vec<u8> {
    if units.iter().all(|&u| u <= 0xFF) {
        units.iter().map(|&u| u as u8).collect()
    } else {
        String::from_utf16_lossy(units).into_bytes()
    }
}

type Work<T> = Result<T, String>;
fn check_stop(stop: &AtomicBool) -> Work<()> {
    if stop.load(Ordering::Relaxed) {
        Err("Analysis cancelled".into())
    } else {
        Ok(())
    }
}

/// Normalized token sample produced by [`prepare_sample`] without mutating the raw input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedSample {
    pub tokens: Vec<String>,
    pub accepted: usize,
    pub rejected: usize,
}

/// Normalize, filter, decode, and pad a copy of `raw` according to `options`.
pub fn prepare_sample(
    raw: &[Arc<str>],
    options: &Options,
    stop: &AtomicBool,
) -> Work<PreparedSample> {
    let prepared = prepare_tokens(raw, options, stop)?;
    let accepted = prepared.len();
    let rejected = raw.len().saturating_sub(accepted);
    let tokens = prepared
        .into_iter()
        .map(|tok| String::from_utf16_lossy(&tok.units))
        .collect();
    Ok(PreparedSample {
        tokens,
        accepted,
        rejected,
    })
}

/// Run the discrete Fourier spectral test over a bit slice and return its formatted verdict.
pub fn spectral_report(bits: &[bool]) -> String {
    let mut out = String::new();
    spectral(bits, &mut out);
    out
}

/// Use UTF-16 units for character positions so supplementary characters occupy
/// two positions. Decode failures retain their original text. Raw bytes are
/// preserved losslessly (base64 decoded bytes, Latin-1 bytes, or UTF-8 bytes
/// when non-Latin-1 code units are present).
fn prepare_tokens(
    raw: &[Arc<str>],
    options: &Options,
    stop: &AtomicBool,
) -> Work<Vec<PreparedToken>> {
    let mut sample: Vec<(Vec<u16>, bool, Option<Vec<u8>>)> = Vec::with_capacity(raw.len());
    let mut lengths = HashMap::<usize, usize>::new();
    for line in raw {
        check_stop(stop)?;
        if options.decode
            && let Some(decoded) = decode_bytes(line)
        {
            let units: Vec<u16> = decoded.iter().copied().map(u16::from).collect();
            *lengths.entry(units.len()).or_default() += 1;
            sample.push((units, true, Some(decoded)));
        } else {
            let units: Vec<u16> = line.encode_utf16().collect();
            *lengths.entry(units.len()).or_default() += 1;
            sample.push((units, false, None));
        }
    }
    if options.ignore_outliers && options.deviation >= 0 {
        let centre = lengths
            .into_iter()
            .max_by_key(|&(length, n)| (n, length))
            .map_or(0, |(length, _)| length);
        sample.retain(|(v, _, _)| v.len().abs_diff(centre) <= options.deviation as usize);
    }
    let width = sample.iter().map(|(v, _, _)| v.len()).max().unwrap_or(0);
    if width.saturating_mul(sample.len()) > MAX_SAMPLE_BYTES {
        return Err("Padding would exceed 64 million character positions. Reduce the sample or enable the length filter.".into());
    }
    let pad = pad_char(&options.pad);
    let mut out = Vec::with_capacity(sample.len());
    for (mut units, was_decoded, decoded_raw) in sample {
        let extra = width - units.len();
        units.resize(width, pad);
        if extra > 0 && options.pad_start {
            units.rotate_right(extra);
        }
        let raw_bytes = if was_decoded && extra == 0 {
            decoded_raw.unwrap_or_else(|| units_to_lossless_bytes(&units))
        } else if was_decoded {
            let mut bytes = decoded_raw.unwrap_or_default();
            let pad_byte = u8::try_from(pad).unwrap_or(b'0');
            bytes.resize(width, pad_byte);
            if options.pad_start {
                bytes.rotate_right(extra);
            }
            bytes
        } else {
            units_to_lossless_bytes(&units)
        };
        out.push(PreparedToken {
            units,
            raw: raw_bytes,
        });
    }
    Ok(out)
}

fn entropy<'a>(counts: impl Iterator<Item = &'a usize>, total: usize) -> f64 {
    if total == 0 {
        return 0.;
    }
    let mut h = 0.0;
    for &count in counts.filter(|&&v| v > 0) {
        let p = count as f64 / total as f64;
        h -= p * p.log2();
    }
    h
}

fn grade(bits: f64) -> &'static str {
    if bits < 1. {
        "extremely poor"
    } else if bits < 8. {
        "very poor"
    } else if bits < 20. {
        "poor"
    } else if bits < 40. {
        "reasonable"
    } else if bits < 64. {
        "good"
    } else if bits < 96. {
        "very good"
    } else {
        "excellent"
    }
}
fn reliability(n: usize) -> &'static str {
    match n {
        0..100 => "very poor",
        100..300 => "poor",
        300..1000 => "reasonable",
        1000..5000 => "good",
        5000..20000 => "very good",
        _ => "FIPS-compliant",
    }
}
fn min_entropy<'a>(counts: impl Iterator<Item = &'a usize>, total: usize) -> f64 {
    if total == 0 {
        return 0.;
    }
    let max_count = counts.copied().max().unwrap_or(0);
    if max_count == 0 {
        return 0.;
    }
    let p_max = max_count as f64 / total as f64;
    (-p_max.log2()).max(0.)
}

fn characters(
    sample: &[PreparedToken],
    opt: &Options,
    stop: &AtomicBool,
) -> Work<(f64, f64, Vec<usize>, String)> {
    let width = sample.first().map_or(0, |t| t.units.len());
    let mut alphabet = HashSet::new();
    let mut count = HashMap::<u16, usize>::new();
    let mut pairs = HashMap::<(u16, u16), usize>::new();
    let (mut positions, mut transitions) = (String::new(), String::new());
    let mut total = 0.;
    let mut total_min_entropy = 0.;
    let mut constant_positions = Vec::new();
    for p in 0..width {
        check_stop(stop)?;
        count.clear();
        pairs.clear();
        let joint = opt.is_enabled(AnalysisTest::Transitions) && p + 1 < width;
        for token in sample {
            *count.entry(token.units[p]).or_default() += 1;
            if joint {
                *pairs
                    .entry((token.units[p], token.units[p + 1]))
                    .or_default() += 1;
            }
        }
        alphabet.extend(count.keys().copied());
        let h = entropy(count.values(), sample.len());
        let h_min = min_entropy(count.values(), sample.len());
        total += h;
        total_min_entropy += h_min;
        if count.len() <= 1 && !sample.is_empty() {
            constant_positions.push(p);
        }
        if opt.is_enabled(AnalysisTest::Count) {
            let _ = writeln!(positions, "    position {p:4} : {h:.4}");
        }
        if joint {
            let conditional = (entropy(pairs.values(), sample.len()) - h).max(0.);
            let _ = writeln!(
                transitions,
                "    pos {p:4} -> {:<4} : {conditional:.4} bits",
                p + 1
            );
        }
    }
    let mut report = format!(
        "CHARACTER-LEVEL ANALYSIS\n========================\n\nEffective entropy\n  summed effective entropy : {total:.4} bits\n  character positions       : {width}\n\n"
    );
    if opt.is_enabled(AnalysisTest::Count) {
        let _ = write!(
            report,
            "Character count analysis - significance levels\n  per-position Shannon entropy (bits):\n{positions}\n"
        );
    }
    if opt.is_enabled(AnalysisTest::Transitions) {
        let _ = write!(
            report,
            "Character transition analysis - significance levels\n{transitions}\n"
        );
    }
    let size = alphabet.len();
    let max_bits = (size.max(1) as f64).log2();
    let _ = writeln!(
        report,
        "Character set\n  distinct characters observed : {size}\n  maximum entropy per character : {max_bits:.4} bits"
    );
    Ok((total, total_min_entropy, constant_positions, report))
}

/// Conditional entropy `H(pos p+1 | pos p)` for each adjacent character position.
pub fn transition_entropies(tokens: &[Arc<str>]) -> Vec<f64> {
    let units: Vec<Vec<u16>> = tokens.iter().map(|t| t.encode_utf16().collect()).collect();
    let width = units.iter().map(Vec::len).max().unwrap_or(0);
    if width < 2 || units.is_empty() {
        return Vec::new();
    }
    let mut count = HashMap::<u16, usize>::new();
    let mut pairs = HashMap::<(u16, u16), usize>::new();
    let mut out = Vec::with_capacity(width - 1);
    for p in 0..width - 1 {
        count.clear();
        pairs.clear();
        let mut n = 0usize;
        for tok in &units {
            if p + 1 < tok.len() {
                *count.entry(tok[p]).or_default() += 1;
                *pairs.entry((tok[p], tok[p + 1])).or_default() += 1;
                n += 1;
            }
        }
        if n == 0 {
            out.push(0.);
        } else {
            let h = entropy(count.values(), n);
            let cond = (entropy(pairs.values(), n) - h).max(0.);
            out.push(cond);
        }
    }
    out
}

/// Complementary error function approximation used for p-values.
pub fn erfc_approx(x: f64) -> f64 {
    erfc(x)
}

/// Chi-square bit uniformity report over a bit slice.
pub fn chi_square_report(bits: &[bool]) -> String {
    if bits.is_empty() {
        return "Chi-square (bit uniformity)\n  (no bits to test)\n".into();
    }
    let n = bits.len();
    let ones = bits.iter().filter(|&&b| b).count();
    let nf = n as f64;
    let z = (2. * ones as f64 - nf) / nf.sqrt();
    let chi = z * z;
    let p = erfc((chi / 2.).sqrt());
    format!(
        "Chi-square (bit uniformity)\n  chi-square : {chi:.4}\n  p-value    : {p:.4}\n  result     : {}\n",
        verdict(p >= 0.01)
    )
}

/// Autocorrelation result for a specific bit lag.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct LagCorrelation {
    pub lag: usize,
    pub coefficient: f64,
    pub z_score: f64,
    pub p_value: f64,
    pub passed: bool,
}

/// Compute circular autocorrelation statistics at `lag` over a bit slice.
pub fn autocorrelation_at_lag(bits: &[bool], lag: usize) -> Option<LagCorrelation> {
    let n = bits.len();
    if lag == 0 || n <= lag {
        return None;
    }
    let ones = bits.iter().filter(|&&b| b).count();
    let nf = n as f64;
    let pairs = (0..n).filter(|&i| bits[i] && bits[(i + lag) % n]).count();
    let sum = ones as f64;
    let denom = nf * sum - sum * sum;
    let coefficient = if denom == 0. {
        0.
    } else {
        (nf * pairs as f64 - sum * sum) / denom
    };
    let z_score = coefficient.abs() * nf.sqrt();
    let p_value = erfc(z_score / std::f64::consts::SQRT_2);
    Some(LagCorrelation {
        lag,
        coefficient,
        z_score,
        p_value,
        passed: p_value >= 0.01,
    })
}

/// Multi-lag bit autocorrelation across lags `[1, 2, 4, 8, 16]`.
pub fn multi_lag_autocorrelation(bits: &[bool]) -> Vec<LagCorrelation> {
    AUTOCORR_LAGS
        .into_iter()
        .filter_map(|lag| autocorrelation_at_lag(bits, lag))
        .collect()
}

/// Lag-1 serial correlation report over a bit slice using sample-size-aware z-score and p-value.
pub fn serial_correlation_report(bits: &[bool]) -> String {
    let Some(lag1) = autocorrelation_at_lag(bits, 1) else {
        return "Serial correlation (lag-1)\n  (insufficient data)\n".into();
    };
    let mut out = format!(
        "Serial correlation (lag-1)\n  coefficient : {:.4}\n  z-score     : {:.4}\n  p-value     : {:.4}\n  result      : {} (p >= 0.01; near 0 is ideal)\n",
        lag1.coefficient,
        lag1.z_score,
        lag1.p_value,
        if lag1.passed { "PASS" } else { "review" }
    );
    let others: Vec<_> = AUTOCORR_LAGS[1..]
        .iter()
        .filter_map(|&lag| autocorrelation_at_lag(bits, lag))
        .collect();
    if !others.is_empty() {
        out.push_str("  multi-lag   :");
        for item in others {
            let status = if item.passed { "ok" } else { "bias" };
            let _ = write!(
                out,
                " lag{}={:.4}(p={:.3},{status})",
                item.lag, item.coefficient, item.p_value
            );
        }
        out.push('\n');
    }
    out
}

/// Streaming 12-bit LZW encoder (4096-entry dictionary with reset on overflow)
/// that counts compressed output bytes without allocating an output buffer.
struct LzwCounter {
    dict: HashMap<u32, u16>,
    next_code: u16,
    prefix: Option<u16>,
    codes: usize,
}

impl LzwCounter {
    const MAX_CODE: u16 = 4096;

    fn new() -> Self {
        Self {
            dict: HashMap::with_capacity(512),
            next_code: 256,
            prefix: None,
            codes: 0,
        }
    }

    fn feed(&mut self, data: &[u8]) {
        for &byte in data {
            match self.prefix {
                None => self.prefix = Some(u16::from(byte)),
                Some(p) => {
                    let key = (u32::from(p) << 8) | u32::from(byte);
                    if let Some(&code) = self.dict.get(&key) {
                        self.prefix = Some(code);
                    } else {
                        self.codes += 1;
                        if self.next_code < Self::MAX_CODE {
                            self.dict.insert(key, self.next_code);
                            self.next_code += 1;
                        } else {
                            self.dict.clear();
                            self.next_code = 256;
                        }
                        self.prefix = Some(u16::from(byte));
                    }
                }
            }
        }
    }

    fn finish(mut self) -> usize {
        if self.prefix.is_some() {
            self.codes += 1;
        }
        // Standard 12-bit packed output size rounded up to whole bytes.
        self.codes.saturating_mul(12).div_ceil(8)
    }
}

/// Returns the 12-bit LZW compressed size in bytes for `data`.
pub fn lzw_compressed_len(data: &[u8]) -> usize {
    let mut encoder = LzwCounter::new();
    encoder.feed(data);
    encoder.finish()
}

fn format_compression_metrics(
    total: usize,
    gzipped: usize,
    lzw_bytes: usize,
    alphabet_size: usize,
) -> String {
    if total == 0 {
        return "Compression (gzip + LZW)\n  (no data)\n".into();
    }
    let gz_ratio = gzipped as f64 / total as f64;
    let lzw_ratio = lzw_bytes as f64 / total as f64;
    let baseline = ((alphabet_size.max(1) as f64).log2() / 8.0).clamp(0.125, 1.0);
    let gz_adjusted = if alphabet_size > 1 {
        gz_ratio / baseline
    } else {
        0.0
    };
    let lzw_adjusted = if alphabet_size > 1 {
        lzw_ratio / baseline
    } else {
        0.0
    };
    let passed = alphabet_size > 1 && gz_adjusted >= 0.95 && lzw_adjusted >= 0.95;
    format!(
        "Compression (gzip + LZW)\n  original : {total} bytes\n  baseline : {baseline:.4} (alphabet {alphabet_size})\n  gzip     : {gzipped} bytes (ratio {gz_ratio:.4}, adjusted {gz_adjusted:.4})\n  lzw      : {lzw_bytes} bytes (ratio {lzw_ratio:.4}, adjusted {lzw_adjusted:.4})\n  result   : {} (adjusted ratio near/above 1.0 = high entropy)\n",
        if passed { "PASS" } else { "review" }
    )
}

/// Baseline-adjusted gzip + LZW compression ratio report over raw token strings.
///
/// Compares both compressed sizes against the theoretical entropy ceiling of the
/// observed byte alphabet so CSPRNG hex/base64 tokens do not trigger false-positive
/// `"review"` verdicts.
pub fn compression_report(tokens: &[Arc<str>]) -> Work<String> {
    let mut gz = GzEncoder::new(ByteCounter::default(), Compression::default());
    let mut lzw = LzwCounter::new();
    let mut total = 0usize;
    let mut seen = [false; 256];
    for tok in tokens {
        let raw = tok.as_bytes();
        total += raw.len();
        for &b in raw {
            seen[usize::from(b)] = true;
        }
        gz.write_all(raw).map_err(|e| e.to_string())?;
        lzw.feed(raw);
    }
    let gz_size = gz.finish().map_err(|e| e.to_string())?.0;
    let lzw_size = lzw.finish();
    let alphabet_size = seen.into_iter().filter(|&v| v).count();
    Ok(format_compression_metrics(
        total,
        gz_size,
        lzw_size,
        alphabet_size,
    ))
}

fn erfc(x: f64) -> f64 {
    let z = x.abs();
    let t = 1. / (1. + 0.5 * z);
    let p = [
        0.17087277,
        -0.82215223,
        1.48851587,
        -1.13520398,
        0.27886807,
        -0.18628806,
        0.09678418,
        0.37409196,
        1.00002368,
    ]
    .into_iter()
    .fold(0., |acc, c| acc * t + c);
    let r = t * (-z * z - 1.26551223 + t * p).exp();
    if x >= 0. { r } else { 2. - r }
}
fn verdict(passed: bool) -> &'static str {
    if passed { "PASS" } else { "FAIL" }
}
fn spectral(bits: &[bool], report: &mut String) {
    report.push_str("Spectral test\n");
    if bits.len() < 64 {
        report.push_str("  (insufficient data)\n");
        return;
    }
    let n = 1usize << bits.len().min(16384).ilog2();
    let mut data: Vec<(f64, f64)> = bits[..n]
        .iter()
        .map(|&b| (if b { 1. } else { -1. }, 0.))
        .collect();
    for i in 1..n {
        let j = i.reverse_bits() >> (usize::BITS - n.ilog2());
        if i < j {
            data.swap(i, j);
        }
    }
    let mut span = 2;
    while span <= n {
        let (sin, cos) = (-std::f64::consts::TAU / span as f64).sin_cos();
        for group in data.chunks_exact_mut(span) {
            let (left, right) = group.split_at_mut(span / 2);
            let (mut cr, mut ci) = (1., 0.);
            for (a, b) in left.iter_mut().zip(right.iter_mut()) {
                let (x, y) = (b.0 * cr - b.1 * ci, b.0 * ci + b.1 * cr);
                *b = (a.0 - x, a.1 - y);
                *a = (a.0 + x, a.1 + y);
                (cr, ci) = (cr * cos - ci * sin, cr * sin + ci * cos);
            }
        }
        span *= 2;
    }
    let threshold = (20_f64.ln() * n as f64).sqrt();
    let under = data[..n / 2]
        .iter()
        .filter(|(re, im)| re.hypot(*im) < threshold)
        .count();
    let expected = 0.95 * n as f64 / 2.;
    let z = (under as f64 - expected) / (n as f64 * 0.95 * 0.05 / 4.).sqrt();
    let p = erfc(z.abs() / std::f64::consts::SQRT_2);
    let _ = writeln!(
        report,
        "  bits tested          : {n}\n  peaks under threshold: {under} of {} (expected {expected:.4})\n  p-value              : {p:.4}\n  result               : {}",
        n / 2,
        verdict(p >= 0.01)
    );
}

fn runs(bits: &[bool], opt: &Options, report: &mut String) {
    let mut counts = [[0usize; 2]; 6];
    let mut longest = 0;
    let mut i = 0;
    while i < bits.len() {
        let start = i;
        let b = bits[i];
        while i < bits.len() && bits[i] == b {
            i += 1;
        }
        let len = i - start;
        longest = longest.max(len);
        counts[len.min(6) - 1][b as usize] += 1;
    }
    if opt.is_enabled(AnalysisTest::FipsRuns) {
        report.push_str("FIPS runs test - significance levels\n  Test description\n    counts runs of consecutive identical bits, by length\n  Anomalies\n    length     runs-0   runs-1\n");
        let bounds = [
            (2315, 2685),
            (1114, 1386),
            (527, 723),
            (240, 384),
            (103, 209),
            (103, 209),
        ];
        let applicable = (FIPS_MIN_BITS..=FIPS_MAX_BITS).contains(&bits.len());
        let mut passed = true;
        for (i, ([zero, one], (low, high))) in counts.into_iter().zip(bounds).enumerate() {
            let label = if i == 5 {
                "6+".into()
            } else {
                (i + 1).to_string()
            };
            let _ = write!(report, "    {label:<8} {zero:8} {one:8}");
            if applicable && (!(low..=high).contains(&zero) || !(low..=high).contains(&one)) {
                passed = false;
                let _ = write!(report, "  <-- outside {low}..{high}");
            }
            report.push('\n');
        }
        if !applicable {
            let _ = writeln!(
                report,
                "    (FIPS pass/fail intervals apply to a 20000-bit stream; sample size {})",
                bits.len()
            );
        }
        let _ = writeln!(
            report,
            "  FIPS result : {}",
            if applicable { verdict(passed) } else { "n/a" }
        );
        report.push('\n');
    }
    if opt.is_enabled(AnalysisTest::FipsLongRun) {
        let _ = writeln!(
            report,
            "FIPS long run test - significance levels\n  Test description\n    a long run is any run of length 26 or greater; none are permitted\n  Anomalies\n    longest run observed : {longest}\n  FIPS result : {}",
            verdict(longest < 26)
        );
    }
}

#[derive(Default)]
struct ByteCounter(usize);
impl io::Write for ByteCounter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0 += data.len();
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn bit_report(
    sample: &[PreparedToken],
    opt: &Options,
    stop: &AtomicBool,
) -> Work<(String, Vec<LagCorrelation>)> {
    let mut bits = Vec::with_capacity(BIT_CAP);
    let mut compressed = opt.is_enabled(AnalysisTest::Compression).then(|| {
        (
            GzEncoder::new(ByteCounter::default(), Compression::default()),
            LzwCounter::new(),
        )
    });
    let mut seen = [false; 256];
    let mut total = 0usize;
    for token in sample {
        check_stop(stop)?;
        if bits.len() == BIT_CAP && compressed.is_none() {
            break;
        }
        let raw = &token.raw;
        total += raw.len();
        for &b in raw {
            seen[usize::from(b)] = true;
        }
        if let Some((gz, lzw)) = &mut compressed {
            gz.write_all(raw).map_err(|e| e.to_string())?;
            lzw.feed(raw);
        }
        for &b in raw.iter().take((BIT_CAP - bits.len()) / 8) {
            bits.extend((0..8).rev().map(|i| b & (1 << i) != 0));
        }
    }
    let n = bits.len();
    let fips_applicable = (FIPS_MIN_BITS..=FIPS_MAX_BITS).contains(&n);
    let ones = bits.iter().filter(|&&b| b).count();
    let mut report = format!(
        "BIT-LEVEL ANALYSIS\n==================\n\nBit conversion\n  usable bits of entropy : {n}\n\n"
    );
    let nf = n as f64;
    let z = if n == 0 {
        0.
    } else {
        (2. * ones as f64 - nf) / nf.sqrt()
    };
    if opt.is_enabled(AnalysisTest::FipsMonobit) {
        let _ = write!(
            report,
            "FIPS monobit test - significance levels\n  Test description\n    counts the number of 1 bits in the stream (expected ~ n/2)\n  Anomalies\n    ones = {ones} of {n}   z = {z:.4}\n"
        );
        if !fips_applicable {
            let _ = writeln!(
                report,
                "    (FIPS pass/fail intervals apply to a 20000-bit stream; sample size {n})"
            );
        }
        let _ = writeln!(
            report,
            "  FIPS result : {}\n",
            if fips_applicable {
                verdict(z.abs() < 3.9)
            } else {
                "n/a"
            }
        );
    }
    if opt.is_enabled(AnalysisTest::FipsPoker) {
        let groups = n / 4;
        let mut freq = [0usize; 16];
        for group in bits.chunks_exact(4) {
            let v = group
                .iter()
                .fold(0usize, |x, &bit| 2 * x + usize::from(bit));
            freq[v] += 1;
        }
        let x = if groups == 0 {
            0.
        } else {
            16. / groups as f64 * freq.iter().map(|&f| (f * f) as f64).sum::<f64>() - groups as f64
        };
        let _ = write!(
            report,
            "FIPS poker test - significance levels\n  Test description\n    chi-square over the sixteen 4-bit patterns across {groups} groups\n  Anomalies\n    X = {x:.4}   (FIPS interval 2.16 .. 46.17)\n"
        );
        if !fips_applicable {
            let _ = writeln!(
                report,
                "    (FIPS pass/fail intervals apply to a 20000-bit stream; sample size {n})"
            );
        }
        let _ = writeln!(
            report,
            "  FIPS result : {}\n",
            if fips_applicable {
                verdict(groups > 0 && x > 2.16 && x < 46.17)
            } else {
                "n/a"
            }
        );
    }
    if opt.is_enabled(AnalysisTest::FipsRuns) || opt.is_enabled(AnalysisTest::FipsLongRun) {
        runs(&bits, opt, &mut report);
        if opt.is_enabled(AnalysisTest::FipsLongRun) {
            report.push('\n');
        }
    }
    if opt.is_enabled(AnalysisTest::Spectral) {
        spectral(&bits, &mut report);
        report.push('\n');
    }
    let multi_lag = multi_lag_autocorrelation(&bits);
    if opt.is_enabled(AnalysisTest::Correlation) {
        report.push_str(&serial_correlation_report(&bits));
        report.push('\n');
    }
    if let Some((gz, lzw)) = compressed {
        let gz_size = gz.finish().map_err(|e| e.to_string())?.0;
        let lzw_size = lzw.finish();
        let alphabet_size = seen.into_iter().filter(|&v| v).count();
        report.push_str(&format_compression_metrics(
            total,
            gz_size,
            lzw_size,
            alphabet_size,
        ));
        report.push('\n');
    }
    if opt.is_enabled(AnalysisTest::ChiSquare) {
        report.push_str(&chi_square_report(&bits));
        report.push('\n');
    }
    Ok((report, multi_lag))
}

/// Auto-detected encoding classification for a token sample.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub enum EncodingInfo {
    #[default]
    Empty,
    Numeric,
    Hex,
    Base64,
    Base64Url,
    Uuid {
        version: u8,
        note: String,
    },
    Jwt {
        header_len: usize,
        payload_len: usize,
        signature_len: usize,
    },
    Alphanumeric,
    Mixed,
}

impl EncodingInfo {
    pub fn label(&self) -> String {
        match self {
            Self::Empty => "empty".into(),
            Self::Numeric => "numeric".into(),
            Self::Hex => "hex".into(),
            Self::Base64 => "base64".into(),
            Self::Base64Url => "base64url".into(),
            Self::Uuid { version, note } => format!("UUIDv{version} ({note})"),
            Self::Jwt {
                header_len,
                payload_len,
                signature_len,
            } => format!("JWT (header={header_len}, payload={payload_len}, sig={signature_len})"),
            Self::Alphanumeric => "alphanumeric".into(),
            Self::Mixed => "mixed".into(),
        }
    }
}

/// Detected monotonic counter or timestamp sequence across consecutive tokens.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MonotonicInfo {
    pub direction: String,
    pub constant_delta: Option<i128>,
    pub sample_count: usize,
    pub radix: u32,
}

/// Extended cryptographic & structural diagnostics produced alongside every [`Report`].
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct TokenInsights {
    pub shannon_entropy_bits: f64,
    pub min_entropy_bits: f64,
    pub whole_token_min_entropy_bits: f64,
    pub total_tokens: usize,
    pub unique_tokens: usize,
    pub duplicate_count: usize,
    pub collision_rate: f64,
    pub effective_keyspace_log2: f64,
    pub brute_force_summary: String,
    pub encoding: EncodingInfo,
    pub constant_positions: Vec<usize>,
    pub monotonic_counter: Option<MonotonicInfo>,
    pub multi_lag_correlation: Vec<LagCorrelation>,
}

fn format_brute_force_time(log2_bits: f64) -> String {
    if log2_bits <= 0.0 {
        return "instant (0 bits)".into();
    }
    // Assume 1e9 guesses/sec (~2^29.897 guesses/sec)
    let log2_seconds = log2_bits - 1_000_000_000_f64.log2();
    let seconds = if log2_seconds > 100.0 {
        return "> 10^22 years (computationally infeasible at 1B/s)".into();
    } else {
        log2_seconds.exp2()
    };
    if seconds < 1.0 {
        "< 1 second at 1B guesses/s".into()
    } else if seconds < 60.0 {
        format!("{seconds:.1} seconds at 1B guesses/s")
    } else if seconds < 3_600.0 {
        format!("{:.1} minutes at 1B guesses/s", seconds / 60.0)
    } else if seconds < 86_400.0 {
        format!("{:.1} hours at 1B guesses/s", seconds / 3_600.0)
    } else if seconds < 31_557_600.0 {
        format!("{:.1} days at 1B guesses/s", seconds / 86_400.0)
    } else {
        format!("{:.2e} years at 1B guesses/s", seconds / 31_557_600.0)
    }
}

fn is_uuid_shape(s: &str) -> Option<u8> {
    let b = s.as_bytes();
    if b.len() != 36 || b[8] != b'-' || b[13] != b'-' || b[18] != b'-' || b[23] != b'-' {
        return None;
    }
    for (i, &byte) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            continue;
        }
        if !byte.is_ascii_hexdigit() {
            return None;
        }
    }
    u8::from_str_radix(&s[14..15], 16).ok()
}

fn is_jwt_shape(s: &str) -> Option<(usize, usize, usize)> {
    let mut parts = s.split('.');
    let h = parts.next()?;
    let p = parts.next()?;
    let sig = parts.next()?;
    if parts.next().is_some() || h.len() < 4 || p.len() < 2 {
        return None;
    }
    let valid_b64u = |part: &str| {
        part.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'=')
    };
    if !(valid_b64u(h) && valid_b64u(p) && valid_b64u(sig)) {
        return None;
    }
    let decoded = decode_bytes(h)?;
    if !decoded.starts_with(b"{") {
        return None;
    }
    Some((h.len(), p.len(), sig.len()))
}

fn detect_encoding(tokens: &[Arc<str>]) -> EncodingInfo {
    if tokens.is_empty() {
        return EncodingInfo::Empty;
    }
    let sample = &tokens[..tokens.len().min(64)];
    if sample.iter().all(|t| is_uuid_shape(t.trim()).is_some()) {
        let ver = is_uuid_shape(sample[0].trim()).unwrap_or(0);
        let note = match ver {
            1 => "contains timestamp + node ID bits (predictable)".into(),
            4 => "random layout (check variant/version fixed bits)".into(),
            6 | 7 => "contains leading Unix timestamp bits (partially predictable)".into(),
            _ => "fixed version/variant structure".into(),
        };
        return EncodingInfo::Uuid { version: ver, note };
    }
    if sample.iter().all(|t| is_jwt_shape(t.trim()).is_some())
        && let Some((h, p, s)) = is_jwt_shape(sample[0].trim())
    {
        return EncodingInfo::Jwt {
            header_len: h,
            payload_len: p,
            signature_len: s,
        };
    }
    if sample
        .iter()
        .all(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
    {
        return EncodingInfo::Numeric;
    }
    if sample
        .iter()
        .all(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return EncodingInfo::Hex;
    }
    if sample
        .iter()
        .all(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_alphanumeric()))
    {
        return EncodingInfo::Alphanumeric;
    }
    if sample.iter().all(|t| {
        !t.is_empty()
            && t.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    }) {
        return EncodingInfo::Base64Url;
    }
    if sample.iter().all(|t| {
        !t.is_empty()
            && t.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
    }) {
        return EncodingInfo::Base64;
    }
    EncodingInfo::Mixed
}

fn detect_monotonic(tokens: &[Arc<str>]) -> Option<MonotonicInfo> {
    if tokens.len() < 3 {
        return None;
    }
    let sample = &tokens[..tokens.len().min(256)];
    let (radix, parsed) = if sample
        .iter()
        .all(|t| !t.trim().is_empty() && t.trim().bytes().all(|b| b.is_ascii_digit()))
    {
        let vals: Option<Vec<i128>> = sample.iter().map(|t| t.trim().parse::<i128>().ok()).collect();
        (10u32, vals?)
    } else if sample
        .iter()
        .all(|t| !t.trim().is_empty() && t.trim().bytes().all(|b| b.is_ascii_hexdigit()))
    {
        let vals: Option<Vec<i128>> = sample
            .iter()
            .map(|t| i128::from_str_radix(t.trim(), 16).ok())
            .collect();
        (16u32, vals?)
    } else {
        return None;
    };
    let mut deltas = Vec::with_capacity(parsed.len() - 1);
    for pair in parsed.windows(2) {
        deltas.push(pair[1].checked_sub(pair[0])?);
    }
    let all_inc = deltas.iter().all(|&d| d > 0);
    let all_dec = deltas.iter().all(|&d| d < 0);
    if !all_inc && !all_dec {
        return None;
    }
    let first_delta = deltas[0];
    let constant_delta = deltas.iter().all(|&d| d == first_delta).then_some(first_delta);
    let direction = if all_inc {
        "strictly increasing"
    } else {
        "strictly decreasing"
    }
    .to_owned();
    Some(MonotonicInfo {
        direction,
        constant_delta,
        sample_count: parsed.len(),
        radix,
    })
}

fn compute_insights(
    raw: &[Arc<str>],
    shannon_entropy_bits: f64,
    min_entropy_bits: f64,
    constant_positions: Vec<usize>,
    multi_lag_correlation: Vec<LagCorrelation>,
) -> TokenInsights {
    let total_tokens = raw.len();
    let mut freq = HashMap::<&str, usize>::with_capacity(total_tokens);
    for tok in raw {
        *freq.entry(tok.as_ref()).or_default() += 1;
    }
    let unique_tokens = freq.len();
    let duplicate_count = total_tokens.saturating_sub(unique_tokens);
    let collision_rate = if total_tokens == 0 {
        0.0
    } else {
        duplicate_count as f64 / total_tokens as f64
    };
    let whole_token_min_entropy_bits = min_entropy(freq.values(), total_tokens);
    let effective_keyspace_log2 = min_entropy_bits;
    let brute_force_summary = format_brute_force_time(effective_keyspace_log2);
    let encoding = detect_encoding(raw);
    let monotonic_counter = detect_monotonic(raw);
    TokenInsights {
        shannon_entropy_bits,
        min_entropy_bits,
        whole_token_min_entropy_bits,
        total_tokens,
        unique_tokens,
        duplicate_count,
        collision_rate,
        effective_keyspace_log2,
        brute_force_summary,
        encoding,
        constant_positions,
        monotonic_counter,
        multi_lag_correlation,
    }
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub summary: String,
    pub characters: String,
    pub bits: String,
    pub insights: TokenInsights,
}

impl Report {
    /// Human-readable formatting of extended security diagnostics.
    pub fn format_insights(&self) -> String {
        let ins = &self.insights;
        let mut out = format!(
            "SECURITY INSIGHTS\n=================\n\nEntropy\n  Shannon entropy (summed) : {:.4} bits\n  Min-entropy (H_inf)      : {:.4} bits\n  Whole-token min-entropy  : {:.4} bits\n  Brute-force estimate     : {}\n\nUniqueness\n  total tokens             : {}\n  unique tokens            : {}\n  duplicates / collisions  : {} ({:.2}%)\n\nEncoding\n  detected                 : {}\n",
            ins.shannon_entropy_bits,
            ins.min_entropy_bits,
            ins.whole_token_min_entropy_bits,
            ins.brute_force_summary,
            ins.total_tokens,
            ins.unique_tokens,
            ins.duplicate_count,
            ins.collision_rate * 100.0,
            ins.encoding.label(),
        );
        if !ins.constant_positions.is_empty() {
            let _ = writeln!(
                out,
                "  constant positions (0b)  : {:?}",
                ins.constant_positions
            );
        }
        if let Some(mono) = &ins.monotonic_counter {
            let _ = writeln!(
                out,
                "  monotonic pattern        : {} (radix {}, delta={:?}, n={})",
                mono.direction, mono.radix, mono.constant_delta, mono.sample_count
            );
        }
        if !ins.multi_lag_correlation.is_empty() {
            out.push_str("\nMulti-lag autocorrelation\n");
            for item in &ins.multi_lag_correlation {
                let _ = writeln!(
                    out,
                    "  lag {:2} : r={:.4} z={:.4} p={:.4} ({})",
                    item.lag,
                    item.coefficient,
                    item.z_score,
                    item.p_value,
                    if item.passed { "PASS" } else { "review" }
                );
            }
        }
        out
    }

    /// Export the complete report as pretty-printed JSON.
    pub fn to_json(&self) -> Work<String> {
        serde_json::to_string_pretty(self).map_err(|e| e.to_string())
    }

    /// Export key metrics and multi-lag results as RFC 4180 CSV.
    pub fn to_csv(&self) -> String {
        fn csv_escape(value: &str) -> String {
            if value.contains([',', '"', '\n', '\r']) {
                format!("\"{}\"", value.replace('"', "\"\""))
            } else {
                value.to_owned()
            }
        }
        let ins = &self.insights;
        let mut out = String::from("section,metric,value\n");
        let rows = [
            ("entropy", "shannon_bits", format!("{:.4}", ins.shannon_entropy_bits)),
            ("entropy", "min_entropy_bits", format!("{:.4}", ins.min_entropy_bits)),
            (
                "entropy",
                "whole_token_min_entropy_bits",
                format!("{:.4}", ins.whole_token_min_entropy_bits),
            ),
            ("entropy", "brute_force_estimate", ins.brute_force_summary.clone()),
            ("uniqueness", "total_tokens", ins.total_tokens.to_string()),
            ("uniqueness", "unique_tokens", ins.unique_tokens.to_string()),
            ("uniqueness", "duplicate_count", ins.duplicate_count.to_string()),
            ("uniqueness", "collision_rate", format!("{:.6}", ins.collision_rate)),
            ("encoding", "detected", ins.encoding.label()),
            (
                "patterns",
                "constant_positions",
                format!("{:?}", ins.constant_positions),
            ),
        ];
        for (section, metric, value) in rows {
            let _ = writeln!(
                out,
                "{},{},{}",
                csv_escape(section),
                csv_escape(metric),
                csv_escape(&value)
            );
        }
        if let Some(mono) = &ins.monotonic_counter {
            let _ = writeln!(
                out,
                "patterns,monotonic_counter,{}",
                csv_escape(&format!(
                    "{} (radix {}, delta={:?})",
                    mono.direction, mono.radix, mono.constant_delta
                ))
            );
        }
        for item in &ins.multi_lag_correlation {
            let _ = writeln!(
                out,
                "autocorrelation,lag_{},{}",
                item.lag,
                csv_escape(&format!(
                    "r={:.4} z={:.4} p={:.4} {}",
                    item.coefficient,
                    item.z_score,
                    item.p_value,
                    if item.passed { "PASS" } else { "review" }
                ))
            );
        }
        out
    }

    /// Export a self-contained HTML pentest report with safe text escaping.
    pub fn to_html(&self) -> String {
        let esc = |s: &str| html_escape::encode_text(s).into_owned();
        let insights_text = self.format_insights();
        format!(
            "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>Kibo Sequencer Report</title>\
<style>body{{font-family:system-ui,sans-serif;margin:2rem;background:#111;color:#eee}}pre{{background:#1c1c1c;padding:1rem;border-radius:8px;overflow:auto}}</style>\
</head><body><h1>Kibo Sequencer Report</h1>\
<h2>Summary</h2><pre>{}</pre>\
<h2>Security Insights</h2><pre>{}</pre>\
<h2>Character-Level Analysis</h2><pre>{}</pre>\
<h2>Bit-Level Analysis</h2><pre>{}</pre></body></html>\n",
            esc(&self.summary),
            esc(&insights_text),
            esc(&self.characters),
            esc(&self.bits),
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnalysisKind {
    Manual,
    Live,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnalysisPhase {
    Preparing,
    Characters,
    Bits,
}

pub fn analyse(raw: &[Arc<str>], options: &Options, stop: &AtomicBool) -> Work<Report> {
    analyse_with_phase(raw, options, stop, |_| {})
}

/// Run the same analysis while reporting the start of each phase.
pub fn analyse_with_phase(
    raw: &[Arc<str>],
    options: &Options,
    stop: &AtomicBool,
    phase: impl FnMut(AnalysisPhase),
) -> Work<Report> {
    analyse_with_kind(raw, options, stop, AnalysisKind::Manual, phase)
}

pub fn analyse_with_kind(
    raw: &[Arc<str>],
    options: &Options,
    stop: &AtomicBool,
    kind: AnalysisKind,
    mut phase: impl FnMut(AnalysisPhase),
) -> Work<Report> {
    if kind == AnalysisKind::Manual && raw.len() < MIN_SAMPLE {
        return Err("At least 100 tokens must be loaded".into());
    }
    phase(AnalysisPhase::Preparing);
    let sample = prepare_tokens(raw, options, stop)?;
    let width = sample.first().map_or(0, |t| t.units.len());
    phase(AnalysisPhase::Characters);
    let (shannon_entropy, min_ent, constant_positions, characters) =
        characters(&sample, options, stop)?;
    phase(AnalysisPhase::Bits);
    let (bits, multi_lag) = bit_report(&sample, options, stop)?;
    let insights = compute_insights(raw, shannon_entropy, min_ent, constant_positions, multi_lag);
    let heading = if kind == AnalysisKind::Live {
        "live capture analysis"
    } else {
        "manual load analysis"
    };
    let summary = format!(
        "{heading}\n====================\n\nSample\n  tokens analysed : {}\n  shortest token  : {width}\n  longest token   : {width}\n\nEffective entropy\n  estimated bits of entropy : {shannon_entropy:.4}\n\nOverall result\n  quality grade : {}\n  reliability   : {}\n\nThis grade is derived from the summed per-character-position Shannon\nentropy of the sample. See the character-level and bit-level tabs for\nthe detailed statistics.\n",
        sample.len(),
        grade(shannon_entropy),
        reliability(sample.len())
    );
    Ok(Report {
        summary,
        characters,
        bits,
        insights,
    })
}

/// Local sample lines prepared independently of the editor or analysis settings.
#[derive(Clone, Debug, Default)]
pub struct SampleBatch {
    tokens: Vec<Arc<str>>,
    shortest: usize,
    longest: usize,
    bytes: usize,
}

impl SampleBatch {
    /// Parses nonempty file lines separated by LF, CRLF, or CR.
    ///
    /// # Errors
    /// Returns an error if the batch exceeds the local input budget.
    pub fn parse(text: &str) -> Work<Self> {
        Self::from_lines(text.split(['\r', '\n']))
    }

    /// Parses clipboard lines separated by LF or CRLF, preserving lone CRs.
    ///
    /// # Errors
    /// Returns an error if the batch exceeds the local input budget.
    pub fn parse_clipboard(text: &str) -> Work<Self> {
        Self::from_lines(text.lines())
    }

    fn from_lines<'a>(lines: impl Iterator<Item = &'a str>) -> Work<Self> {
        let mut batch = Self::default();
        for line in lines.filter(|line| !line.is_empty()) {
            let next_bytes = batch
                .bytes
                .saturating_add(line.len())
                .saturating_add(std::mem::size_of::<Arc<str>>());
            if next_bytes > MAX_SAMPLE_BYTES {
                return Err("The sample exceeds the 64 MiB local input limit.".into());
            }
            batch.bytes = next_bytes;
            let len = if line.is_ascii() {
                line.len()
            } else {
                line.encode_utf16().count()
            };
            if batch.tokens.is_empty() || len < batch.shortest {
                batch.shortest = len;
            }
            batch.longest = batch.longest.max(len);
            batch.tokens.push(Arc::from(line));
        }
        Ok(batch)
    }
}

#[derive(Default)]
pub struct SequencerTool {
    pub options: Options,
    tokens: Vec<Arc<str>>,
    shortest: usize,
    longest: usize,
    bytes: usize,
    error: Option<String>,
}
impl SequencerTool {
    pub fn tokens(&self) -> &[Arc<str>] {
        &self.tokens
    }
    pub fn lengths(&self) -> Option<(usize, usize)> {
        (!self.tokens.is_empty()).then_some((self.shortest, self.longest))
    }
    pub fn append(&mut self, text: &str) -> Work<usize> {
        self.append_batch(SampleBatch::parse(text)?)
    }

    /// Appends a prepared batch in order without re-parsing its text.
    ///
    /// # Errors
    /// The existing sample is unchanged if the combined input exceeds the budget.
    pub fn append_batch(&mut self, batch: SampleBatch) -> Work<usize> {
        let new_size = self.bytes.saturating_add(batch.bytes);
        if new_size > MAX_SAMPLE_BYTES {
            return Err("The sample exceeds the 64 MiB local input limit.".into());
        }
        let added = batch.tokens.len();
        if added != 0 {
            if self.tokens.is_empty() || batch.shortest < self.shortest {
                self.shortest = batch.shortest;
            }
            self.longest = self.longest.max(batch.longest);
            self.bytes = new_size;
            self.tokens.extend(batch.tokens);
        }
        Ok(added)
    }
    pub fn load(&mut self, path: &Path) -> Work<usize> {
        let data = read_local(path).map_err(|e| e.to_string())?;
        let text = std::str::from_utf8(&data).map_err(|e| e.to_string())?;
        self.append(text.strip_prefix('\u{feff}').unwrap_or(text))
    }
    pub fn clear(&mut self) {
        self.tokens = Vec::new();
        self.shortest = 0;
        self.longest = 0;
        self.bytes = 0;
        self.error = None;
    }
    pub fn analyze_now(&self) -> Work<Report> {
        let stop = AtomicBool::new(false);
        analyse(&self.tokens, &self.options, &stop)
    }
}

// ---------------------------------------------------------------------------
// Live capture: token location scanning & real HTTP sample collection
// ---------------------------------------------------------------------------

static NAME_ATTR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)(?:^|[^\w-])name\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))"#)
        .expect("valid name attr regex")
});
static VALUE_ATTR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)(?:^|[^\w-])value\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))"#)
        .expect("valid value attr regex")
});

fn extract_attr(re: &Regex, tag: &str) -> Option<String> {
    let caps = re.captures(tag)?;
    caps.get(1)
        .or_else(|| caps.get(2))
        .or_else(|| caps.get(3))
        .map(|m| m.as_str().to_owned())
}

/// Extract `name=value` pairs for `Set-Cookie` headers in an HTTP response.
pub fn set_cookies(response: &HttpMessage) -> Vec<String> {
    let mut out = Vec::new();
    for line in response.header_lines() {
        let Some((hdr, rest)) = line.split_once(':') else {
            continue;
        };
        if !hdr.trim().eq_ignore_ascii_case("Set-Cookie") {
            continue;
        }
        let nv = rest.split(';').next().unwrap_or("").trim();
        if !nv.is_empty() {
            out.push(nv.to_owned());
        }
    }
    out
}

/// Scan an HTML body linearly for `<input` tags and return `name=value` pairs.
///
/// Respects single- and double-quoted attribute values containing `>` while
/// staying strictly linear-time (`O(n)`) without backtracking or quadratic scans.
pub fn form_fields(body: &str) -> Vec<String> {
    let bytes = body.as_bytes();
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let Some(rel) = bytes[pos..].iter().position(|&b| b == b'<') else {
            break;
        };
        let at = pos + rel;
        let after_lt = at + 1;
        if after_lt + 5 <= bytes.len()
            && bytes[after_lt..after_lt + 5].eq_ignore_ascii_case(b"input")
        {
            let boundary = after_lt + 5;
            if boundary >= bytes.len() || !bytes[boundary].is_ascii_alphanumeric() {
                let mut cursor = boundary;
                let mut quote: Option<u8> = None;
                let mut end = None;
                while cursor < bytes.len() {
                    let b = bytes[cursor];
                    if let Some(q) = quote {
                        if b == q {
                            quote = None;
                        }
                    } else if b == b'"' || b == b'\'' {
                        quote = Some(b);
                    } else if b == b'>' {
                        end = Some(cursor);
                        break;
                    }
                    cursor += 1;
                }
                let Some(end) = end else {
                    break;
                };
                let tag = &body[at..end];
                pos = end + 1;
                if let Some(name) = extract_attr(&NAME_ATTR, tag)
                    && !name.is_empty()
                {
                    let value = extract_attr(&VALUE_ATTR, tag).unwrap_or_default();
                    out.push(format!("{name}={value}"));
                }
                continue;
            }
        }
        pos = after_lt;
    }
    out
}

/// Where inside an HTTP response Sequencer extracts each live token sample.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenLocation {
    Cookie(String),
    FormField(String),
    Header(String),
    JsonPath(String),
    Regex { pattern: String, group: usize },
    Custom { start: String, end: String },
}

fn json_value_to_token(value: &JsonValue) -> Option<String> {
    match value {
        JsonValue::String(s) => (!s.is_empty()).then(|| s.clone()),
        JsonValue::Number(n) => Some(n.to_string()),
        JsonValue::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn extract_json_path(body: &[u8], path: &str) -> Option<String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let trimmed = trimmed
        .strip_prefix("$.")
        .or_else(|| trimmed.strip_prefix('$'))
        .unwrap_or(trimmed);
    let root: JsonValue = serde_json::from_slice(body).ok()?;
    let mut current = &root;
    for segment in trimmed.split('.').filter(|s| !s.is_empty()) {
        let mut rest = segment;
        if let Some((key, after)) = rest.split_once('[') {
            if !key.is_empty() {
                current = current.get(key)?;
            }
            rest = after;
            let mut brackets = Some(rest);
            while let Some(part) = brackets {
                let (idx_str, tail) = part.split_once(']')?;
                let idx = idx_str.trim().parse::<usize>().ok()?;
                current = current.get(idx)?;
                if tail.is_empty() {
                    brackets = None;
                } else {
                    brackets = Some(tail.strip_prefix('[')?);
                }
            }
        } else {
            current = current.get(rest)?;
        }
    }
    json_value_to_token(current)
}

/// Extract one token from `response` according to `location`.
pub fn extract_token(response: &HttpMessage, location: &TokenLocation) -> Option<String> {
    match location {
        TokenLocation::Cookie(name) => {
            if name.is_empty() {
                return None;
            }
            for item in set_cookies(response) {
                if let Some((cookie_name, value)) = item.split_once('=')
                    && cookie_name.trim() == name
                {
                    let trimmed = value.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed.to_owned());
                    }
                }
            }
            None
        }
        TokenLocation::FormField(name) => {
            if name.is_empty() {
                return None;
            }
            let body = response.body_text();
            for item in form_fields(&body) {
                if let Some((field_name, value)) = item.split_once('=')
                    && field_name == name
                    && !value.is_empty()
                {
                    return Some(value.to_owned());
                }
            }
            None
        }
        TokenLocation::Header(name) => {
            let trimmed_name = name.trim();
            if trimmed_name.is_empty() {
                return None;
            }
            let value = response.header(trimmed_name)?;
            let trimmed = value.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        }
        TokenLocation::JsonPath(path) => extract_json_path(response.body(), path),
        TokenLocation::Regex { pattern, group } => {
            if pattern.is_empty() {
                return None;
            }
            let re = cached_regex(pattern, true, true)?;
            let text = bytes::latin1(response.raw());
            let caps = re.captures(&text)?;
            let matched = caps.get(*group)?;
            let s = matched.as_str();
            (!s.is_empty()).then(|| s.to_owned())
        }
        TokenLocation::Custom { start, end } => {
            if start.is_empty() && end.is_empty() {
                return None;
            }
            let raw = response.raw();
            let from = if start.is_empty() {
                0
            } else {
                bytes::index_of(raw, start.as_bytes())? + start.len()
            };
            let to = if end.is_empty() {
                raw.len()
            } else {
                bytes::index_of_from(raw, end.as_bytes(), isize::try_from(from).ok()?)?
            };
            if to <= from {
                return None;
            }
            Some(bytes::latin1(&raw[from..to]))
        }
    }
}

/// Maximum worker threads permitted for Sequencer live capture (75% of logical CPUs, min 1).
pub fn max_live_threads() -> usize {
    max_worker_threads()
}

/// Configuration for a live Sequencer HTTP sample capture run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveCaptureConfig {
    pub threads: usize,
    pub throttle_ms: u64,
    /// Optional cap on collected tokens (`0` = collect until stopped or RAM budget reached).
    pub max_samples: usize,
}

impl Default for LiveCaptureConfig {
    fn default() -> Self {
        Self {
            threads: min_worker_threads(),
            throttle_ms: 0,
            max_samples: 0,
        }
    }
}

/// Additional transport options for live capture (HTTP/2, SNI override, upstream proxy).
#[derive(Clone, Debug)]
pub struct LiveCaptureOptions {
    pub http_mode: HttpMode,
    pub override_sni: bool,
    pub upstream_proxies: Vec<UpstreamProxy>,
    pub connect_timeout_ms: u64,
    pub read_timeout_ms: u64,
}

impl Default for LiveCaptureOptions {
    fn default() -> Self {
        Self {
            http_mode: HttpMode::Auto,
            override_sni: false,
            upstream_proxies: Vec::new(),
            connect_timeout_ms: 10_000,
            read_timeout_ms: 30_000,
        }
    }
}

/// Suite facilities the live capture shares with the rest of the application
/// (`ctx.sessions()` and `ctx.trafficLog()`): session hooks apply cookies and
/// re-auth macros to every capture request, and the traffic log records each
/// exchange under the `sequencer` tool tag.
#[derive(Clone, Default)]
pub struct CaptureContext {
    pub session: Option<Arc<dyn SessionHook>>,
    pub traffic: Option<Arc<TrafficLog>>,
}

/// Point-in-time metrics snapshot for an active or completed live capture.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LiveCaptureSnapshot {
    pub tokens: usize,
    pub requests: usize,
    pub errors: usize,
    pub traffic_log_errors: usize,
    pub running: bool,
    pub paused: bool,
    pub last_error: Option<String>,
}

enum CapturedToken {
    Raw(Arc<str>),
    Lz4 { compressed: Vec<u8>, orig_len: usize },
}

impl CapturedToken {
    fn from_string(token: String) -> (Self, usize) {
        let orig_len = token.len();
        if orig_len >= COMPRESS_MIN_BYTES
            && let Some(compressed) = compress_bytes(token.as_bytes())
        {
            let size = compressed.len().saturating_add(std::mem::size_of::<Self>());
            return (Self::Lz4 { compressed, orig_len }, size);
        }
        let size = orig_len.saturating_add(std::mem::size_of::<Self>());
        (Self::Raw(Arc::from(token)), size)
    }

    fn to_arc_str(&self) -> Option<Arc<str>> {
        match self {
            Self::Raw(s) => Some(Arc::clone(s)),
            Self::Lz4 {
                compressed,
                orig_len,
            } => {
                let raw = decompress_bytes(compressed, *orig_len)?;
                let text = String::from_utf8(raw).ok()?;
                Some(Arc::from(text))
            }
        }
    }
}

struct ActiveWorkerGuard(Arc<AtomicUsize>);
impl Drop for ActiveWorkerGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Background multi-threaded HTTP/1.1 & HTTP/2 live capture worker handle with
/// immediate socket cancellation, connection pooling, LZ4 token compression,
/// and dynamic 80% system RAM bounding.
pub struct LiveCaptureHandle {
    stop: Arc<AtomicBool>,
    paused: Arc<AtomicBool>,
    cancel: CancelToken,
    requests: Arc<AtomicUsize>,
    errors: Arc<AtomicUsize>,
    traffic_log_errors: Arc<AtomicUsize>,
    token_count: Arc<AtomicUsize>,
    used_bytes: Arc<AtomicUsize>,
    active_workers: Arc<AtomicUsize>,
    tokens: Arc<Mutex<Vec<CapturedToken>>>,
    last_error: Arc<Mutex<Option<String>>>,
    workers: Vec<JoinHandle<()>>,
}

impl LiveCaptureHandle {
    /// Start a real HTTP/HTTPS live capture against `service` using `request`
    /// with default transport options (`HttpMode::Auto`).
    pub fn start(
        service: HttpService,
        request: HttpMessage,
        location: TokenLocation,
        config: LiveCaptureConfig,
        suite: CaptureContext,
    ) -> Result<Self, String> {
        Self::start_with_options(
            service,
            request,
            location,
            config,
            suite,
            LiveCaptureOptions::default(),
        )
    }

    /// Start a live capture with explicit transport options (HTTP/2, `override_sni`,
    /// upstream proxies, and timeouts).
    pub fn start_with_options(
        service: HttpService,
        request: HttpMessage,
        location: TokenLocation,
        config: LiveCaptureConfig,
        suite: CaptureContext,
        transport: LiveCaptureOptions,
    ) -> Result<Self, String> {
        if service.host().trim().is_empty() {
            return Err("No target host is set for live capture.".to_owned());
        }
        if request.raw().is_empty() {
            return Err("No request is available for live capture.".to_owned());
        }
        let thread_count = config.threads.clamp(1, max_live_threads());
        let stop = Arc::new(AtomicBool::new(false));
        let paused = Arc::new(AtomicBool::new(false));
        let cancel = CancelToken::new();
        let requests = Arc::new(AtomicUsize::new(0));
        let errors = Arc::new(AtomicUsize::new(0));
        let traffic_log_errors = Arc::new(AtomicUsize::new(0));
        let token_count = Arc::new(AtomicUsize::new(0));
        let used_bytes = Arc::new(AtomicUsize::new(0));
        let active_workers = Arc::new(AtomicUsize::new(thread_count));
        let tokens = Arc::new(Mutex::new(Vec::new()));
        let last_error = Arc::new(Mutex::new(None));
        let h1_pool = Arc::new(H1ConnectionPool::default());
        let h2_pool = Arc::new(H2ConnectionPool::default());
        let ram_budget = usize::try_from(ram_budget_bytes()).unwrap_or(usize::MAX);

        let mut workers = Vec::with_capacity(thread_count);
        for idx in 0..thread_count {
            let svc = service.clone();
            let req_template = request.clone();
            let loc = location.clone();
            let stop_flag = Arc::clone(&stop);
            let pause_flag = Arc::clone(&paused);
            let cancel_tok = cancel.clone();
            let req_count = Arc::clone(&requests);
            let err_count = Arc::clone(&errors);
            let log_err_count = Arc::clone(&traffic_log_errors);
            let tok_count = Arc::clone(&token_count);
            let bytes_used = Arc::clone(&used_bytes);
            let active = Arc::clone(&active_workers);
            let token_buf = Arc::clone(&tokens);
            let err_buf = Arc::clone(&last_error);
            let h1_pool = Arc::clone(&h1_pool);
            let h2_pool = Arc::clone(&h2_pool);
            let transport = transport.clone();
            let throttle_ms = config.throttle_ms;
            let max_samples = config.max_samples;
            let suite = suite.clone();

            let spawn_res = crate::core::resource_pool::spawn_managed(
                crate::core::resource_pool::ThreadClass::Io,
                format!("sequencer-capture-{idx}"),
                move || {
                    let _guard = ActiveWorkerGuard(active);
                    let repeater_settings = RepeaterSettings {
                        h1_reuse: true,
                        h2_reuse: true,
                        follow_redirects: FollowRedirects::Never,
                        ..RepeaterSettings::default()
                    };
                    while !stop_flag.load(Ordering::Acquire) && !cancel_tok.is_cancelled() {
                        if pause_flag.load(Ordering::Acquire) {
                            thread::sleep(Duration::from_millis(25));
                            continue;
                        }
                        if max_samples > 0 && tok_count.load(Ordering::Acquire) >= max_samples {
                            stop_flag.store(true, Ordering::Release);
                            break;
                        }
                        let mut req = req_template.clone();
                        if let Some(hook) = suite.session.as_deref() {
                            hook.before_send("sequencer", &svc, &mut req);
                        }
                        let mut prepared = prepare_request(
                            req.raw(),
                            svc.clone(),
                            transport.http_mode,
                            transport.override_sni,
                            repeater_settings,
                            None,
                            transport.upstream_proxies.clone(),
                        );
                        prepared.connect_timeout_ms = transport.connect_timeout_ms;
                        prepared.read_timeout_ms = transport.read_timeout_ms;
                        let outcome = send_request_with_pools(
                            &prepared,
                            &cancel_tok,
                            Some(&h1_pool),
                            Some(&h2_pool),
                            true,
                            None,
                        );
                        if let (Some(hook), Ok(res)) = (suite.session.as_deref(), outcome.as_ref())
                        {
                            let _ =
                                hook.after_response("sequencer", &svc, &req, &res.response);
                        }
                        if let Some(traffic) = suite.traffic.as_ref() {
                            let response = outcome.as_ref().ok().map(|res| &res.response);
                            if traffic
                                .record("sequencer", Some(&svc), Some(&req), response)
                                .is_err()
                            {
                                log_err_count.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        req_count.fetch_add(1, Ordering::Relaxed);
                        match outcome {
                            Ok(res) => {
                                if let Some(tok) = extract_token(&res.response, &loc) {
                                    let (entry, entry_bytes) = CapturedToken::from_string(tok);
                                    let projected =
                                        bytes_used.load(Ordering::Relaxed).saturating_add(entry_bytes);
                                    if projected > ram_budget {
                                        *err_buf.lock().unwrap_or_else(|e| e.into_inner()) = Some(
                                            "Live capture reached the 80% system RAM budget.".into(),
                                        );
                                        stop_flag.store(true, Ordering::Release);
                                        cancel_tok.cancel();
                                        break;
                                    }
                                    let mut guard =
                                        token_buf.lock().unwrap_or_else(|e| e.into_inner());
                                    if max_samples == 0 || guard.len() < max_samples {
                                        guard.push(entry);
                                        tok_count.store(guard.len(), Ordering::Release);
                                        bytes_used.fetch_add(entry_bytes, Ordering::Relaxed);
                                    }
                                    if max_samples > 0 && guard.len() >= max_samples {
                                        stop_flag.store(true, Ordering::Release);
                                        cancel_tok.cancel();
                                        break;
                                    }
                                }
                            }
                            Err(err) => {
                                if stop_flag.load(Ordering::Acquire) || cancel_tok.is_cancelled() {
                                    break;
                                }
                                err_count.fetch_add(1, Ordering::Relaxed);
                                *err_buf.lock().unwrap_or_else(|e| e.into_inner()) = Some(err);
                            }
                        }
                        if throttle_ms > 0 {
                            let mut remaining = throttle_ms;
                            while remaining > 0
                                && !stop_flag.load(Ordering::Acquire)
                                && !cancel_tok.is_cancelled()
                            {
                                let step = remaining.min(50);
                                thread::sleep(Duration::from_millis(step));
                                remaining -= step;
                            }
                        }
                    }
                });
            match spawn_res {
                Ok(handle) => workers.push(handle),
                Err(e) => {
                    // Decrement count for threads that were never spawned so
                    // is_running() stays accurate if earlier workers already started.
                    active_workers.fetch_sub(thread_count - idx, Ordering::AcqRel);
                    stop.store(true, Ordering::Release);
                    cancel.cancel();
                    for worker in workers.drain(..) {
                        // ignore: cleaning up partially started worker pool on spawn error
                        let _ = worker.join();
                    }
                    return Err(format!("failed spawning sequencer capture worker: {e}"));
                }
            }
        }

        Ok(Self {
            stop,
            paused,
            cancel,
            requests,
            errors,
            traffic_log_errors,
            token_count,
            used_bytes,
            active_workers,
            tokens,
            last_error,
            workers,
        })
    }

    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Release);
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Acquire)
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Release);
        self.cancel.cancel();
    }

    pub fn is_running(&self) -> bool {
        !self.stop.load(Ordering::Acquire) || self.active_workers.load(Ordering::Acquire) > 0
    }

    pub fn used_bytes(&self) -> usize {
        self.used_bytes.load(Ordering::Relaxed)
    }

    pub fn snapshot(&self) -> LiveCaptureSnapshot {
        LiveCaptureSnapshot {
            tokens: self.token_count.load(Ordering::Acquire),
            requests: self.requests.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            traffic_log_errors: self.traffic_log_errors.load(Ordering::Relaxed),
            running: self.is_running(),
            paused: self.is_paused(),
            last_error: self
                .last_error
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
        }
    }

    pub fn tokens_snapshot(&self) -> Vec<Arc<str>> {
        self.tokens_since(0)
    }

    pub fn tokens_since(&self, start: usize) -> Vec<Arc<str>> {
        let guard = self.tokens.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get(start..)
            .unwrap_or_default()
            .iter()
            .filter_map(CapturedToken::to_arc_str)
            .collect()
    }
}

impl Drop for LiveCaptureHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.cancel.cancel();
        for worker in self.workers.drain(..) {
            // ignore: worker thread may have already exited or panicked during teardown
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancellation_during_character_analysis_does_not_enter_the_bit_phase() {
        let tokens = vec![Arc::from("sample"); MIN_SAMPLE];
        let stop = AtomicBool::new(false);
        let mut phases = Vec::new();
        let result = analyse_with_phase(&tokens, &Options::default(), &stop, |phase| {
            phases.push(phase);
            if phase == AnalysisPhase::Characters {
                stop.store(true, Ordering::Relaxed);
            }
        });
        assert!(result.is_err());
        assert_eq!(
            phases,
            [AnalysisPhase::Preparing, AnalysisPhase::Characters]
        );
    }

    #[test]
    fn sample_sources_treat_lone_carriage_returns_differently() {
        let text = "left\rright\r\nlast\r";
        let clipboard = SampleBatch::parse_clipboard(text).unwrap();
        assert_eq!(
            clipboard.tokens,
            [Arc::from("left\rright"), Arc::from("last\r")]
        );
        assert_eq!((clipboard.shortest, clipboard.longest), (5, 10));

        let file = SampleBatch::parse(text).unwrap();
        assert_eq!(
            file.tokens,
            [Arc::from("left"), Arc::from("right"), Arc::from("last")]
        );
    }

    #[test]
    fn prepared_sample_batch_appends_without_losing_existing_lengths_or_settings() {
        let mut samples = SequencerTool::default();
        samples.options.decode = true;
        samples.append("short\n").unwrap();
        let batch = SampleBatch::parse("🚲x\r\nshort\n\n").unwrap();
        assert_eq!(samples.append_batch(batch).unwrap(), 2);
        let tokens: Vec<_> = samples.tokens().iter().map(AsRef::as_ref).collect();
        assert_eq!(tokens, ["short", "🚲x", "short"]);
        assert_eq!(samples.lengths(), Some((3, 5)));
        assert!(samples.options.decode);
    }

    #[test]
    fn sequencer_analyzes_samples_and_rejects_short_sample_batches() {
        assert_eq!(pad_char("41"), 0x41);
        assert_eq!(pad_char("Z"), u16::from(b'Z'));

        let mut tool = SequencerTool::default();
        let short: String = (0..10).map(|i| format!("tok{i:04}\n")).collect();
        assert_eq!(tool.append(&short).expect("append short"), 10);
        assert!(tool.analyze_now().is_err());

        tool.clear();
        let samples: String = (0..150)
            .map(|i| {
                format!(
                    "tok{:02x}{:02x}{:02x}{:02x}\n",
                    i,
                    (i * 7) % 256,
                    (i * 13) % 256,
                    (i * 29) % 256
                )
            })
            .collect();
        assert_eq!(tool.append(&samples).expect("append samples"), 150);
        let report = tool.analyze_now().expect("analyze");
        assert!(report.summary.contains("manual load analysis"));
        assert!(report.summary.contains("tokens analysed : 150"));
        assert!(report.characters.contains("per-position Shannon entropy"));
        assert!(report.bits.contains("FIPS monobit"));
    }

    #[test]
    fn java_report_contract_for_constant_manual_and_empty_live_samples() {
        let stop = AtomicBool::new(false);
        let tokens = vec![Arc::from("AA"); MIN_SAMPLE];
        let report = analyse(&tokens, &Options::default(), &stop).unwrap();
        assert_eq!(
            report.summary,
            "manual load analysis\n====================\n\nSample\n  tokens analysed : 100\n  shortest token  : 2\n  longest token   : 2\n\nEffective entropy\n  estimated bits of entropy : 0.0000\n\nOverall result\n  quality grade : extremely poor\n  reliability   : poor\n\nThis grade is derived from the summed per-character-position Shannon\nentropy of the sample. See the character-level and bit-level tabs for\nthe detailed statistics.\n"
        );
        assert_eq!(
            report.characters,
            "CHARACTER-LEVEL ANALYSIS\n========================\n\nEffective entropy\n  summed effective entropy : 0.0000 bits\n  character positions       : 2\n\nCharacter count analysis - significance levels\n  per-position Shannon entropy (bits):\n    position    0 : 0.0000\n    position    1 : 0.0000\n\nCharacter transition analysis - significance levels\n    pos    0 -> 1    : 0.0000 bits\n\nCharacter set\n  distinct characters observed : 1\n  maximum entropy per character : 0.0000 bits\n"
        );
        assert!(report.bits.starts_with("BIT-LEVEL ANALYSIS\n==================\n\nBit conversion\n  usable bits of entropy : 1600\n\n"));
        assert!(
            report
                .bits
                .contains("ones = 400 of 1600   z = -20.0000\n    (FIPS pass/fail intervals apply to a 20000-bit stream; sample size 1600)\n  FIPS result : n/a")
        );

        let empty =
            analyse_with_kind(&[], &Options::default(), &stop, AnalysisKind::Live, |_| {}).unwrap();
        assert!(empty.summary.starts_with("live capture analysis\n"));
        assert!(empty.summary.contains("tokens analysed : 0"));
        assert!(empty.bits.contains("usable bits of entropy : 0"));
        assert!(!empty.bits.contains("NaN"));
        assert_eq!(pad_char(" "), u16::from(b' '));
    }

    /// The suite-session probe: records that `before_send` ran.
    #[derive(Default)]
    struct HookProbe {
        seen_request: Arc<AtomicBool>,
    }
    impl SessionHook for HookProbe {
        fn before_send(&self, _tool: &str, _service: &HttpService, _request: &mut HttpMessage) {
            self.seen_request.store(true, Ordering::Relaxed);
        }
        fn after_response(
            &self,
            _tool: &str,
            _service: &HttpService,
            _request: &HttpMessage,
            _response: &HttpMessage,
        ) -> bool {
            false
        }
    }

    #[test]
    fn live_capture_runs_the_session_hook_and_records_the_traffic_log() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;
        use std::time::Instant;

        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let body = "tok-0001";
            let response = format!(
                "HTTP/1.1 200 OK\r\nSet-Cookie: sid=1; Path=/\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            // Exactly as many exchanges as the sample cap asks for, so this
            // thread always reaches the end and `join` cannot wait forever.
            for _ in 0..2 {
                let Ok((mut conn, _)) = listener.accept() else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let _ = conn.read(&mut buf);
                let _ = conn.write_all(response.as_bytes());
            }
        });

        // Traffic log pointed at temp files, enabled for the sequencer tool.
        let dir = std::env::temp_dir().join(format!("kibo-sequencer-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let (request_log, response_log) = (dir.join("requests.log"), dir.join("responses.log"));
        let settings = Arc::new(crate::core::settings::Settings::default());
        for response in [false, true] {
            settings
                .set(
                    &crate::core::traffic_log::key("sequencer", response),
                    "true",
                )
                .expect("enable traffic log");
            settings
                .set(
                    &crate::core::traffic_log::file_key("sequencer", response),
                    dir.join(if response {
                        "responses.log"
                    } else {
                        "requests.log"
                    })
                    .to_str()
                    .expect("temp path"),
                )
                .expect("traffic log path");
        }
        let traffic = Arc::new(TrafficLog::new(settings, Arc::new(|_| {})).expect("traffic log"));

        let probe = Arc::new(HookProbe::default());
        let suite = CaptureContext {
            session: Some(Arc::clone(&probe) as Arc<dyn SessionHook>),
            traffic: Some(traffic),
        };

        let service = HttpService::new("127.0.0.1", port, false);
        let request = HttpMessage::new(
            format!("GET /token HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")
                .into_bytes(),
        );
        let handle = LiveCaptureHandle::start(
            service,
            request,
            TokenLocation::Custom {
                start: "tok-".into(),
                end: String::new(),
            },
            LiveCaptureConfig {
                threads: 1,
                throttle_ms: 0,
                max_samples: 2,
            },
            suite,
        )
        .expect("start live capture");

        let deadline = Instant::now() + Duration::from_secs(10);
        while handle.is_running() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(15));
        }
        assert_eq!(
            handle.tokens_snapshot().len(),
            2,
            "sample cap stops capture"
        );
        let snapshot = handle.snapshot();
        drop(handle);
        let _ = server.join();

        assert!(
            probe.seen_request.load(Ordering::Relaxed),
            "capture requests must run through the session hook"
        );

        // The log writer is asynchronous; wait for both sides to land on disk.
        let wait_written = |path: &Path, marker: &str| {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let text = std::fs::read_to_string(path).unwrap_or_default();
                if text.contains(marker) || Instant::now() >= deadline {
                    return text;
                }
                thread::sleep(Duration::from_millis(25));
            }
        };
        let requests = wait_written(&request_log, "GET /token");
        assert!(
            requests.contains("GET /token"),
            "traffic log must record capture requests: {requests:?}"
        );
        let responses = wait_written(&response_log, "Set-Cookie: sid=1");
        assert!(
            responses.contains("Set-Cookie: sid=1"),
            "traffic log must record capture responses: {responses:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!snapshot.running, "capture is over once the cap is reached");
    }

    #[test]
    fn serial_correlation_catches_12_sigma_bias_at_20k_bits() {
        // Construct 20,000 balanced bits with ~0.09 lag-1 autocorrelation
        // (far below the old 0.10 threshold, yet ~12.7 sigma!).
        let mut bits = Vec::with_capacity(20_000);
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut prev = false;
        for _ in 0..20_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let flip = (state % 1000) < 455; // P(same) = 0.545 => r ≈ 0.09
            let next = if flip { !prev } else { prev };
            bits.push(next);
            prev = next;
        }
        let rep = serial_correlation_report(&bits);
        assert!(rep.contains("z-score"), "report missing z-score: {rep}");
        assert!(rep.contains("p-value"), "report missing p-value: {rep}");
        assert!(
            rep.contains("review"),
            "0.09 correlation at n=20000 must fail review: {rep}"
        );
    }

    #[test]
    fn bit_report_preserves_non_latin1_and_applies_fips_bounds() {
        let stop = AtomicBool::new(false);
        let unicode_tokens: Vec<Arc<str>> = (0..MIN_SAMPLE)
            .map(|i| Arc::from(if i % 2 == 0 { "你好世界" } else { "αβγδ" }))
            .collect();
        let report = analyse(&unicode_tokens, &Options::default(), &stop).expect("unicode report");
        assert!(report.bits.contains("FIPS result : n/a"));
        assert!(!report.bits.contains("NaN"));
        // Verify non-Latin-1 tokens do NOT all collapse to '?' (0x3F repeated)
        let sample = prepare_tokens(&unicode_tokens, &Options::default(), &stop).unwrap();
        assert_ne!(sample[0].raw, sample[1].raw);

        // On a 20,000-bit constant stream, FIPS monobit and poker must FAIL.
        let big_const = vec![Arc::from("A".repeat(25)); MIN_SAMPLE];
        let big_report = analyse(&big_const, &Options::default(), &stop).expect("20k report");
        assert!(big_report.bits.contains("usable bits of entropy : 20000"));
        assert!(big_report.bits.contains("FIPS result : FAIL"));
    }

    #[test]
    fn compression_report_passes_uniform_hex_and_base64() {
        let mut state = 0x1234_5678_9abc_def0_u64;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let hex_tokens: Vec<Arc<str>> = (0..200)
            .map(|_| Arc::from(format!("{:016x}{:016x}", next_u64(), next_u64())))
            .collect();
        let hex_rep = compression_report(&hex_tokens).expect("hex compression");
        assert!(hex_rep.contains("baseline"), "missing baseline: {hex_rep}");
        assert!(hex_rep.contains("gzip"), "missing gzip: {hex_rep}");
        assert!(hex_rep.contains("lzw"), "missing lzw: {hex_rep}");
        assert!(hex_rep.contains("PASS"), "random hex false positive: {hex_rep}");

        let b64_tokens: Vec<Arc<str>> = (0..200)
            .map(|_| {
                let mut raw = [0u8; 24];
                for chunk in raw.chunks_exact_mut(8) {
                    chunk.copy_from_slice(&next_u64().to_le_bytes());
                }
                Arc::from(base64::engine::general_purpose::STANDARD.encode(raw))
            })
            .collect();
        let b64_rep = compression_report(&b64_tokens).expect("b64 compression");
        assert!(b64_rep.contains("gzip"), "missing gzip: {b64_rep}");
        assert!(b64_rep.contains("lzw"), "missing lzw: {b64_rep}");
        assert!(b64_rep.contains("PASS"), "random base64 false positive: {b64_rep}");

        let repeating_hex: Vec<Arc<str>> = vec![Arc::from("0123456789abcdef"); 300];
        let rep_hex = compression_report(&repeating_hex).expect("repeating hex");
        assert!(
            rep_hex.contains("review"),
            "repeating hex must trigger review: {rep_hex}"
        );
    }

    #[test]
    fn form_fields_and_new_token_locations_extract_accurately() {
        let html = r#"<input value="a>b" name="csrf" /><input name='alt' value='x>y'>"#;
        assert_eq!(form_fields(html), ["csrf=a>b", "alt=x>y"]);

        let resp = HttpMessage::new(
            b"HTTP/1.1 200 OK\r\nX-CSRF-Token: hdr-abc\r\nContent-Type: application/json\r\n\r\n{\"data\":{\"items\":[{\"tok\":\"json-xyz\"}]}}"
                .to_vec(),
        );
        assert_eq!(
            extract_token(&resp, &TokenLocation::Header("x-csrf-token".into())).as_deref(),
            Some("hdr-abc")
        );
        assert_eq!(
            extract_token(&resp, &TokenLocation::JsonPath("$.data.items[0].tok".into())).as_deref(),
            Some("json-xyz")
        );
        assert_eq!(
            extract_token(
                &resp,
                &TokenLocation::Regex {
                    pattern: r#""tok":"([^"]+)""#.into(),
                    group: 1
                }
            )
            .as_deref(),
            Some("json-xyz")
        );
        assert_eq!(
            extract_token(
                &resp,
                &TokenLocation::Custom {
                    start: "X-CSRF-Token: ".into(),
                    end: "\r\n".into()
                }
            )
            .as_deref(),
            Some("hdr-abc")
        );
    }

    #[test]
    fn insights_detect_min_entropy_duplicates_encodings_patterns_and_export() {
        let stop = AtomicBool::new(false);
        let seq_tokens: Vec<Arc<str>> = (1000..1120)
            .map(|n| Arc::from(format!("{n}")))
            .collect();
        let report = analyse(&seq_tokens, &Options::default(), &stop).expect("seq report");
        assert_eq!(report.insights.encoding, EncodingInfo::Numeric);
        assert_eq!(report.insights.duplicate_count, 0);
        assert!(report.insights.constant_positions.contains(&0));
        let mono = report.insights.monotonic_counter.as_ref().expect("monotonic");
        assert_eq!(mono.constant_delta, Some(1));
        assert!(!report.insights.multi_lag_correlation.is_empty());

        let json = report.to_json().expect("json export");
        assert!(json.contains("min_entropy_bits"));
        let csv = report.to_csv();
        assert!(csv.contains("section,metric,value"));
        assert!(csv.contains("monotonic_counter"));
        let html = report.to_html();
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("Security Insights"));

        assert_eq!(
            detect_encoding(&[Arc::from("550e8400-e29b-11d4-a716-446655440000")]),
            EncodingInfo::Uuid {
                version: 1,
                note: "contains timestamp + node ID bits (predictable)".into()
            }
        );
        assert!(matches!(
            detect_encoding(&[Arc::from("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig")]),
            EncodingInfo::Jwt { .. }
        ));
    }

    #[test]
    fn active_worker_guard_decrements_on_panic() {
        let active = Arc::new(AtomicUsize::new(1));
        let cloned = Arc::clone(&active);
        let res = thread::spawn(move || {
            let _guard = ActiveWorkerGuard(cloned);
            panic!("simulated worker panic");
        })
        .join();
        assert!(res.is_err());
        assert_eq!(active.load(Ordering::Acquire), 0);
    }

    #[test]
    fn live_capture_stop_aborts_slow_server_promptly() {
        use std::net::TcpListener;
        use std::time::Instant;

        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let port = listener.local_addr().unwrap().port();
        let stop_srv = Arc::new(AtomicBool::new(false));
        let stop_srv_bg = Arc::clone(&stop_srv);
        let srv = thread::spawn(move || {
            // Accept connection and intentionally hold it open without replying.
            if let Ok((_conn, _)) = listener.accept() {
                while !stop_srv_bg.load(Ordering::Acquire) {
                    thread::sleep(Duration::from_millis(25));
                }
            }
        });

        let service = HttpService::new("127.0.0.1", port, false);
        let request = HttpMessage::new(
            format!("GET /slow HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").into_bytes(),
        );
        let handle = LiveCaptureHandle::start(
            service,
            request,
            TokenLocation::Header("X-Token".into()),
            LiveCaptureConfig {
                threads: 1,
                throttle_ms: 0,
                max_samples: 0,
            },
            CaptureContext::default(),
        )
        .expect("start slow capture");

        thread::sleep(Duration::from_millis(120));
        let started_drop = Instant::now();
        handle.stop();
        drop(handle);
        let elapsed = started_drop.elapsed();
        stop_srv.store(true, Ordering::Release);
        let _ = srv.join();
        assert!(
            elapsed < Duration::from_secs(3),
            "stop/drop must abort active socket promptly, took {elapsed:?}"
        );
    }
}
