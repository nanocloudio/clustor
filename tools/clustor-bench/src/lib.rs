//! Shared logic for the clustor off-DUT benchmark harness: parsing
//! `fluxor-collect`'s Prometheus text, a minimal HTTP/1.1 client, a hand-rolled
//! JSON writer, and a log-linear latency histogram with
//! coordinated-omission-aware percentiles. Std-only, no external crates, so it
//! builds on an offline driver host.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// What a reading is, from its family's `# TYPE` line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Counter,
    Gauge,
    /// One of a histogram's `_bucket`, `_count` or `_sum` series, each a
    /// running total.
    Histogram,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Counter => "counter",
            Kind::Gauge => "gauge",
            Kind::Histogram => "histogram",
        }
    }

    /// Whether two scrapes are read as a difference.
    pub fn is_total(self) -> bool {
        self != Kind::Gauge
    }
}

/// One scrape of `fluxor-collect`'s Prometheus text, keyed by series: the
/// metric's name with its labels, as the text spells them.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub by_series: BTreeMap<String, (Kind, i64)>,
}

impl Snapshot {
    /// Read the text. A line that is neither a comment nor a sample of a
    /// family whose `# TYPE` came first is an error: it is not this format.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut by_series = BTreeMap::new();
        let mut family = ("", Kind::Gauge);
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            if let Some(rest) = line.strip_prefix("# TYPE ") {
                let (name, kind) = rest
                    .split_once(' ')
                    .ok_or_else(|| format!("bad TYPE line: {line}"))?;
                let kind = match kind {
                    "counter" => Kind::Counter,
                    "gauge" => Kind::Gauge,
                    "histogram" => Kind::Histogram,
                    other => return Err(format!("unknown kind {other:?}: {line}")),
                };
                family = (name, kind);
                continue;
            }
            if line.starts_with('#') {
                continue;
            }
            let (series, value) = line
                .rsplit_once(' ')
                .ok_or_else(|| format!("bad sample line: {line}"))?;
            if family.0.is_empty() || !series.starts_with(family.0) {
                return Err(format!("a sample with no TYPE line: {line}"));
            }
            let value: f64 = value
                .parse()
                .map_err(|e| format!("bad value ({e}): {line}"))?;
            by_series.insert(series.to_string(), (family.1, value as i64));
        }
        Ok(Snapshot { by_series })
    }

    pub fn get(&self, series: &str) -> Option<i64> {
        self.by_series.get(series).map(|&(_, v)| v)
    }

    /// How far a running total moved between two scrapes (clamped at 0, so
    /// a restarted node's reset reads as 0 and not as a negative spike).
    pub fn delta(&self, start: &Snapshot, series: &str) -> i64 {
        let end = self.get(series).unwrap_or(0);
        let beg = start.get(series).unwrap_or(0);
        end.saturating_sub(beg).max(0)
    }
}

/// Minimal HTTP/1.1 GET. Returns the Content-Length-delimited response body.
pub fn http_get(addr: &str, path: &str, timeout: Duration) -> Result<Vec<u8>, String> {
    let stream = TcpStream::connect(addr).map_err(|e| format!("connect {addr}: {e}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| format!("set_read_timeout: {e}"))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| format!("set_write_timeout: {e}"))?;
    let req =
        format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nAccept: */*\r\n\r\n");
    (&stream)
        .write_all(req.as_bytes())
        .map_err(|e| format!("write request: {e}"))?;
    let mut reader = BufReader::new(stream);
    let (_status, body, _close) = read_http_response(&mut reader)?;
    Ok(body)
}

/// Minimal HTTP/1.1 POST with a binary body. Returns the response status code
/// and body. Used by the load generator to drive `/propose`.
pub fn http_post(
    addr: &str,
    path: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<(u16, Vec<u8>), String> {
    let mut stream = TcpStream::connect(addr).map_err(|e| format!("connect {addr}: {e}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| format!("set_read_timeout: {e}"))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| format!("set_write_timeout: {e}"))?;
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(body);
    stream
        .write_all(&req)
        .map_err(|e| format!("write request: {e}"))?;
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("read response: {e}"))?;
    let status = parse_status(&raw)?;
    let body = split_http_body(&raw)?;
    Ok((status, body))
}

/// A minimal sequential HTTP/1.1 keep-alive client. Each worker owns one
/// instance, so a load run measures Clustor request processing rather than a
/// TCP handshake and teardown for every request.
pub struct HttpClient {
    addr: String,
    timeout: Duration,
    stream: Option<BufReader<TcpStream>>,
}

impl HttpClient {
    pub fn new(addr: &str, timeout: Duration) -> Self {
        Self {
            addr: addr.to_string(),
            timeout,
            stream: None,
        }
    }

    fn connect(&self) -> Result<BufReader<TcpStream>, String> {
        let stream =
            TcpStream::connect(&self.addr).map_err(|e| format!("connect {}: {e}", self.addr))?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|e| format!("set_read_timeout: {e}"))?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|e| format!("set_write_timeout: {e}"))?;
        Ok(BufReader::new(stream))
    }

    /// Send one POST and consume exactly one Content-Length-delimited
    /// response. A failed exchange invalidates the connection; the next call
    /// reconnects, but the failed request is not replayed because its commit
    /// outcome may be unknown.
    pub fn post(&mut self, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), String> {
        if self.stream.is_none() {
            self.stream = Some(self.connect()?);
        }
        let stream = self.stream.as_mut().expect("stream initialized above");
        let mut req = format!(
            "POST {path} HTTP/1.1\r\nHost: {}\r\nConnection: keep-alive\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\n\r\n",
            self.addr,
            body.len()
        )
        .into_bytes();
        req.extend_from_slice(body);
        if let Err(e) = stream.get_mut().write_all(&req) {
            self.stream = None;
            return Err(format!("write request: {e}"));
        }
        match read_http_response(stream) {
            Ok((status, response_body, close)) => {
                if close {
                    self.stream = None;
                }
                Ok((status, response_body))
            }
            Err(e) => {
                self.stream = None;
                Err(e)
            }
        }
    }
}

fn read_http_response<R: BufRead>(reader: &mut R) -> Result<(u16, Vec<u8>, bool), String> {
    let mut line = Vec::new();
    reader
        .read_until(b'\n', &mut line)
        .map_err(|e| format!("read status: {e}"))?;
    if line.is_empty() {
        return Err("connection closed before HTTP status".to_string());
    }
    let status = parse_status(&line)?;
    let mut content_length = None;
    let mut close = false;
    loop {
        line.clear();
        reader
            .read_until(b'\n', &mut line)
            .map_err(|e| format!("read header: {e}"))?;
        if line.is_empty() {
            return Err("connection closed in HTTP headers".to_string());
        }
        if line == b"\r\n" || line == b"\n" {
            break;
        }
        let header = std::str::from_utf8(&line).map_err(|_| "non-utf8 HTTP header")?;
        if let Some((name, value)) = header.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = Some(
                    value
                        .trim()
                        .parse::<usize>()
                        .map_err(|_| format!("invalid Content-Length: {value:?}"))?,
                );
            } else if name.eq_ignore_ascii_case("connection")
                && value.trim().eq_ignore_ascii_case("close")
            {
                close = true;
            }
        }
    }
    let len = content_length.ok_or("keep-alive response omitted Content-Length")?;
    let mut body = vec![0u8; len];
    reader
        .read_exact(&mut body)
        .map_err(|e| format!("read response body: {e}"))?;
    Ok((status, body, close))
}

fn parse_status(raw: &[u8]) -> Result<u16, String> {
    // "HTTP/1.1 NNN ..."
    let line_end = raw.iter().position(|&b| b == b'\r').unwrap_or(raw.len());
    let line = std::str::from_utf8(&raw[..line_end]).map_err(|_| "non-utf8 status line")?;
    line.split(' ')
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("unparseable status line: {line:?}"))
}

fn split_http_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    // Find the CRLFCRLF header/body separator.
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("no header/body separator in HTTP response")?;
    Ok(raw[sep + 4..].to_vec())
}

/// Log-linear latency histogram (microseconds). 64 buckets per power-of-two
/// decade from 1 µs upward; enough resolution for p50/p99/p999 on a request
/// stream without an external HdrHistogram dependency.
pub struct LatencyHist {
    /// buckets[i] counts samples whose value falls in [bound(i), bound(i+1)).
    buckets: Vec<u64>,
    count: u64,
    min: u64,
    max: u64,
    sum: u128,
}

const SUB_BITS: u32 = 6; // 64 sub-buckets per octave
const SUB: usize = 1 << SUB_BITS;

impl Default for LatencyHist {
    fn default() -> Self {
        Self::new()
    }
}

impl LatencyHist {
    pub fn new() -> Self {
        // 40 octaves × SUB covers ~1 µs .. ~10^12 µs — far past any real RTT.
        LatencyHist {
            buckets: vec![0; 40 * SUB],
            count: 0,
            min: u64::MAX,
            max: 0,
            sum: 0,
        }
    }

    fn bucket_of(us: u64) -> usize {
        if us < SUB as u64 {
            return us as usize;
        }
        let octave = 63 - us.leading_zeros(); // floor(log2(us))
        let sub = (us >> (octave - SUB_BITS)) as usize & (SUB - 1);
        (octave as usize - SUB_BITS as usize + 1) * SUB + sub
    }

    fn value_at(idx: usize) -> u64 {
        if idx < SUB {
            return idx as u64;
        }
        let octave = (idx / SUB) as u32 + SUB_BITS - 1;
        let sub = (idx % SUB) as u64;
        (1u64 << octave) + (sub << (octave - SUB_BITS))
    }

    pub fn record(&mut self, us: u64) {
        let i = Self::bucket_of(us).min(self.buckets.len() - 1);
        self.buckets[i] += 1;
        self.count += 1;
        self.min = self.min.min(us);
        self.max = self.max.max(us);
        self.sum += us as u128;
    }

    pub fn count(&self) -> u64 {
        self.count
    }

    pub fn percentile(&self, p: f64) -> u64 {
        if self.count == 0 {
            return 0;
        }
        let target = ((self.count as f64) * p / 100.0).ceil() as u64;
        let mut seen = 0u64;
        for (i, &c) in self.buckets.iter().enumerate() {
            seen += c;
            if seen >= target {
                return Self::value_at(i);
            }
        }
        self.max
    }

    pub fn mean(&self) -> u64 {
        if self.count == 0 {
            0
        } else {
            (self.sum / self.count as u128) as u64
        }
    }

    pub fn min(&self) -> u64 {
        if self.count == 0 {
            0
        } else {
            self.min
        }
    }

    pub fn max(&self) -> u64 {
        self.max
    }

    /// Merge another histogram into this one (per-thread → global).
    pub fn merge(&mut self, other: &LatencyHist) {
        for (i, &c) in other.buckets.iter().enumerate() {
            self.buckets[i] += c;
        }
        self.count += other.count;
        if other.count > 0 {
            self.min = self.min.min(other.min);
            self.max = self.max.max(other.max);
            self.sum += other.sum;
        }
    }
}

/// Minimal JSON object builder — emits a flat/nested object without pulling in
/// serde. Values are pre-formatted strings (numbers, quoted strings, nested
/// objects), so callers control escaping via [`json_str`].
#[derive(Default)]
pub struct JsonObj {
    fields: Vec<(String, String)>,
}

impl JsonObj {
    pub fn new() -> Self {
        JsonObj::default()
    }

    pub fn num(mut self, key: &str, v: impl ToString) -> Self {
        self.fields.push((key.to_string(), v.to_string()));
        self
    }

    pub fn str(mut self, key: &str, v: &str) -> Self {
        self.fields.push((key.to_string(), json_str(v)));
        self
    }

    pub fn raw(mut self, key: &str, v: String) -> Self {
        self.fields.push((key.to_string(), v));
        self
    }

    pub fn render(&self) -> String {
        let mut s = String::from("{");
        for (i, (k, v)) in self.fields.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&json_str(k));
            s.push(':');
            s.push_str(v);
        }
        s.push('}');
        s
    }
}

/// Quote + escape a string as a JSON string literal.
pub fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// FNV-1a 64-bit hash — stable config-hash for the JSON baseline metadata.
/// Delegates to `clustor-common`'s `wire::fnv1a_64` — the same
/// implementation partition routing uses on the DUT, so both sides of the
/// wire hash identically.
pub fn fnv1a64(data: &[u8]) -> u64 {
    clustor_common::wire::fnv1a_64(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "\
# TYPE fluxor_apply_index gauge
fluxor_apply_index{module=\"consensus\",module_index=\"7\"} 4001
# TYPE fluxor_commit_advances_total counter
fluxor_commit_advances_total{module=\"consensus\",module_index=\"7\"} 100
# TYPE fluxor_fsync_latency_us histogram
fluxor_fsync_latency_us_bucket{module=\"durability\",module_index=\"8\",le=\"+Inf\"} 9
";

    #[test]
    fn reads_each_kind_by_its_series() {
        let s = Snapshot::parse(TEXT).unwrap();
        let kinds: Vec<_> = s.by_series.values().copied().collect();
        assert_eq!(
            kinds,
            [
                (Kind::Gauge, 4001),
                (Kind::Counter, 100),
                (Kind::Histogram, 9)
            ]
        );
    }

    #[test]
    fn refuses_what_is_not_the_text_format() {
        assert!(Snapshot::parse("fluxor_apply_index 1").is_err());
        assert!(Snapshot::parse("# TYPE a gauge\na").is_err());
        assert!(Snapshot::parse("# TYPE a gauge\na x").is_err());
        assert!(Snapshot::parse("# TYPE a thermometer\na 1").is_err());
    }

    #[test]
    fn a_total_that_went_back_reads_as_no_movement() {
        let series = "fluxor_commit_advances_total{module=\"consensus\",module_index=\"7\"}";
        let start = Snapshot::parse(TEXT).unwrap();
        let reset = Snapshot::parse(&TEXT.replace("} 100", "} 50")).unwrap();
        let later = Snapshot::parse(&TEXT.replace("} 100", "} 130")).unwrap();
        assert_eq!(reset.delta(&start, series), 0);
        assert_eq!(later.delta(&start, series), 30);
    }

    #[test]
    fn histogram_percentiles_monotonic() {
        let mut h = LatencyHist::new();
        for v in 1..=1000 {
            h.record(v);
        }
        let p50 = h.percentile(50.0);
        let p99 = h.percentile(99.0);
        assert!(p50 < p99, "p50={p50} p99={p99}");
        assert!(p99 <= h.max());
        assert!(h.min() >= 1);
    }

    #[test]
    fn json_escapes() {
        assert_eq!(json_str("a\"b\\c"), "\"a\\\"b\\\\c\"");
    }

    #[test]
    fn keep_alive_reader_consumes_exactly_one_response() {
        let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: keep-alive\r\n\r\noneHTTP/1.1 503 Service Unavailable\r\nContent-Length: 3\r\nConnection: close\r\n\r\ntwo";
        let mut reader = BufReader::new(&wire[..]);
        assert_eq!(
            read_http_response(&mut reader).unwrap(),
            (200, b"one".to_vec(), false)
        );
        assert_eq!(
            read_http_response(&mut reader).unwrap(),
            (503, b"two".to_vec(), true)
        );
    }
}
