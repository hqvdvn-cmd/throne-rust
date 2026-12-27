use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::{CoreError, Result};

const DEFAULT_TIMEOUT: Duration = Duration::from_millis(1500);
const MAX_CONNECTIONS_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_TRAFFIC_LINE_BYTES: usize = 64 * 1024;
const MAX_HEADER_BYTES: usize = 32 * 1024;

/// Instantaneous and cumulative traffic counters reported by the local Clash API.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficStats {
    pub up_bps: u64,
    pub down_bps: u64,
    pub up_total_bytes: u64,
    pub down_total_bytes: u64,
}

/// Active connection entry reported by `GET /connections`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveConnection {
    pub id: String,
    pub network: String,
    pub host: String,
    pub dst_port: String,
    pub rule: String,
    pub chain: String,
    pub upload: u64,
    pub download: u64,
    pub start: String,
}

/// Strictly loopback HTTP client for `sing-box`'s local Clash API (`127.0.0.1:<port>`).
///
/// Connects directly via `TcpStream` to `127.0.0.1` so it is immune to system proxy
/// settings or `HTTP_PROXY` environment variables.
#[derive(Debug, Clone)]
pub struct ClashApiClient {
    port: u16,
    secret: String,
    timeout: Duration,
}

struct ParsedHeaders {
    status_code: u16,
    content_length: Option<usize>,
    chunked: bool,
}

fn percent_encode_path_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => {
                out.push_str(&format!("%{byte:02X}"));
            }
        }
    }
    out
}

fn reject_crlf(label: &str, value: &str) -> Result<()> {
    if value.contains('\r') || value.contains('\n') {
        return Err(CoreError::InvalidArgument(format!(
            "{label} must not contain CR or LF characters."
        )));
    }
    Ok(())
}

fn read_http_headers<R: BufRead>(reader: &mut R) -> Result<ParsedHeaders> {
    let mut status_line = String::new();
    let n = reader
        .read_line(&mut status_line)
        .map_err(|e| CoreError::ClashApi(format!("Failed reading HTTP status line: {e}")))?;
    if n == 0 {
        return Err(CoreError::ClashApi(
            "Clash API closed connection before sending HTTP status".to_string(),
        ));
    }

    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| {
            CoreError::ClashApi(format!(
                "Invalid HTTP status line from Clash API: {}",
                status_line.trim()
            ))
        })?;

    let mut total_header_bytes = n;
    let mut content_length = None;
    let mut chunked = false;

    loop {
        let mut line = String::new();
        let read = reader
            .read_line(&mut line)
            .map_err(|e| CoreError::ClashApi(format!("Failed reading HTTP headers: {e}")))?;
        if read == 0 {
            break;
        }
        total_header_bytes += read;
        if total_header_bytes > MAX_HEADER_BYTES {
            return Err(CoreError::ClashApi(
                "Clash API HTTP headers exceeded maximum size".to_string(),
            ));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            let name_lower = name.trim().to_ascii_lowercase();
            let val_trim = val.trim();
            if name_lower == "content-length" {
                if let Ok(len) = val_trim.parse::<usize>() {
                    content_length = Some(len);
                }
            } else if name_lower == "transfer-encoding"
                && val_trim.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }

    Ok(ParsedHeaders {
        status_code,
        content_length,
        chunked,
    })
}

fn read_chunked_body<R: BufRead>(reader: &mut R, max_bytes: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let n = reader
            .read_line(&mut size_line)
            .map_err(|e| CoreError::ClashApi(format!("Failed reading chunk size: {e}")))?;
        if n == 0 {
            break;
        }
        let hex_part = size_line
            .trim()
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_size = usize::from_str_radix(hex_part, 16).map_err(|_| {
            CoreError::ClashApi(format!("Invalid HTTP chunk size \"{hex_part}\""))
        })?;
        if chunk_size == 0 {
            break;
        }
        if out.len().saturating_add(chunk_size) > max_bytes {
            return Err(CoreError::ClashApi(
                "Clash API chunked response exceeded maximum size".to_string(),
            ));
        }
        let mut chunk = vec![0u8; chunk_size];
        reader
            .read_exact(&mut chunk)
            .map_err(|e| CoreError::ClashApi(format!("Failed reading chunk data: {e}")))?;
        out.extend_from_slice(&chunk);

        // Consume trailing CRLF after chunk payload.
        let mut crlf = String::new();
        let _ = reader.read_line(&mut crlf);
    }
    Ok(out)
}

fn read_http_body<R: BufRead>(
    reader: &mut R,
    headers: &ParsedHeaders,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    if headers.chunked {
        return read_chunked_body(reader, max_bytes);
    }
    if let Some(len) = headers.content_length {
        if len > max_bytes {
            return Err(CoreError::ClashApi(format!(
                "Clash API response ({len} bytes) exceeded maximum size ({max_bytes} bytes)"
            )));
        }
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .map_err(|e| CoreError::ClashApi(format!("Failed reading HTTP response body: {e}")))?;
        return Ok(buf);
    }

    let mut buf = Vec::new();
    let mut limited = reader.take((max_bytes as u64) + 1);
    limited
        .read_to_end(&mut buf)
        .map_err(|e| CoreError::ClashApi(format!("Failed reading HTTP response body: {e}")))?;
    if buf.len() > max_bytes {
        return Err(CoreError::ClashApi(
            "Clash API response exceeded maximum size".to_string(),
        ));
    }
    Ok(buf)
}

fn read_first_json_line_from_stream<R: BufRead>(
    reader: &mut R,
    chunked: bool,
) -> Result<String> {
    let mut accumulated = String::new();
    if chunked {
        loop {
            let mut size_line = String::new();
            let n = reader
                .read_line(&mut size_line)
                .map_err(|e| CoreError::ClashApi(format!("Failed reading /traffic chunk size: {e}")))?;
            if n == 0 {
                break;
            }
            let hex_part = size_line.trim().split(';').next().unwrap_or("").trim();
            if hex_part.is_empty() {
                continue;
            }
            let chunk_size = usize::from_str_radix(hex_part, 16).map_err(|_| {
                CoreError::ClashApi(format!("Invalid /traffic chunk size \"{hex_part}\""))
            })?;
            if chunk_size == 0 {
                break;
            }
            if accumulated.len().saturating_add(chunk_size) > MAX_TRAFFIC_LINE_BYTES {
                return Err(CoreError::ClashApi(
                    "/traffic stream sample exceeded maximum line size".to_string(),
                ));
            }
            let mut chunk = vec![0u8; chunk_size];
            reader
                .read_exact(&mut chunk)
                .map_err(|e| CoreError::ClashApi(format!("Failed reading /traffic chunk: {e}")))?;
            accumulated.push_str(&String::from_utf8_lossy(&chunk));

            // Consume CRLF after chunk payload if present.
            let mut crlf = String::new();
            let _ = reader.read_line(&mut crlf);

            if let Some(line) = extract_first_json_line(&accumulated) {
                return Ok(line);
            }
        }
    } else {
        loop {
            let mut line = String::new();
            let n = reader
                .read_line(&mut line)
                .map_err(|e| CoreError::ClashApi(format!("Failed reading /traffic line: {e}")))?;
            if n == 0 {
                break;
            }
            if line.len() > MAX_TRAFFIC_LINE_BYTES {
                return Err(CoreError::ClashApi(
                    "/traffic stream line exceeded maximum size".to_string(),
                ));
            }
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_string());
            }
        }
    }

    extract_first_json_line(&accumulated).ok_or_else(|| {
        CoreError::ClashApi("/traffic stream closed without sending a sample".to_string())
    })
}

fn extract_first_json_line(text: &str) -> Option<String> {
    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with('{') && trimmed.ends_with('}') {
            return Some(trimmed.to_string());
        }
    }
    None
}

fn check_status(status_code: u16, endpoint: &str) -> Result<()> {
    match status_code {
        200..=299 => Ok(()),
        401 | 403 => Err(CoreError::ClashApi(format!(
            "Clash API {endpoint} rejected credentials (HTTP {status_code})"
        ))),
        other => Err(CoreError::ClashApi(format!(
            "Clash API {endpoint} returned unexpected HTTP {other}"
        ))),
    }
}

impl ClashApiClient {
    /// Create a Clash API client pinned to `127.0.0.1:<port>` with Bearer auth and a 1.5s timeout.
    pub fn new(port: u16, secret: String) -> Self {
        Self {
            port,
            secret,
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Create a Clash API client with a custom socket timeout.
    pub fn with_timeout(port: u16, secret: String, timeout: Duration) -> Self {
        Self {
            port,
            secret,
            timeout,
        }
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    fn connect_loopback(&self) -> Result<TcpStream> {
        if self.port == 0 {
            return Err(CoreError::ClashApi("Clash API port cannot be 0".to_string()));
        }
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, self.port));
        let stream = TcpStream::connect_timeout(&addr, self.timeout).map_err(|e| {
            CoreError::ClashApi(format!(
                "Failed to connect to Clash API at 127.0.0.1:{}: {e}",
                self.port
            ))
        })?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;
        Ok(stream)
    }

    fn send_request(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        close_conn: bool,
    ) -> Result<TcpStream> {
        reject_crlf("clash_api_secret", &self.secret)?;
        reject_crlf("clash_api_path", path)?;

        let mut stream = self.connect_loopback()?;
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: application/json\r\n",
            self.port
        );
        if !self.secret.is_empty() {
            req.push_str(&format!("Authorization: Bearer {}\r\n", self.secret));
        }
        if let Some(payload) = body {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
        }
        if close_conn {
            req.push_str("Connection: close\r\n");
        }
        req.push_str("\r\n");

        stream
            .write_all(req.as_bytes())
            .map_err(|e| CoreError::ClashApi(format!("Failed writing request to {path}: {e}")))?;
        if let Some(payload) = body {
            stream.write_all(payload).map_err(|e| {
                CoreError::ClashApi(format!("Failed writing request body to {path}: {e}"))
            })?;
        }
        stream
            .flush()
            .map_err(|e| CoreError::ClashApi(format!("Failed flushing request to {path}: {e}")))?;
        Ok(stream)
    }

    /// `GET /connections` -> returns `(up_total_bytes, down_total_bytes, live_connections)`.
    pub fn fetch_connections(&self) -> Result<(u64, u64, Vec<LiveConnection>)> {
        let stream = self.send_request("GET", "/connections", None, true)?;
        let mut reader = BufReader::new(stream);
        let headers = read_http_headers(&mut reader)?;
        check_status(headers.status_code, "GET /connections")?;

        let body = read_http_body(&mut reader, &headers, MAX_CONNECTIONS_BODY_BYTES)?;
        let parsed: Value = serde_json::from_slice(&body).map_err(|e| {
            CoreError::ClashApi(format!("Invalid JSON in /connections response: {e}"))
        })?;

        let up_total = parsed
            .get("uploadTotal")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let down_total = parsed
            .get("downloadTotal")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);

        let mut connections = Vec::new();
        if let Some(arr) = parsed.get("connections").and_then(|v| v.as_array()) {
            for item in arr {
                let id = item
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                let meta = item.get("metadata");
                let network = meta
                    .and_then(|m| m.get("network"))
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                let host = meta
                    .and_then(|m| m.get("host"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        meta.and_then(|m| m.get("destinationIP"))
                            .and_then(|v| v.as_str())
                    })
                    .unwrap_or_default()
                    .to_string();
                let dst_port = match meta.and_then(|m| m.get("destinationPort")) {
                    Some(Value::String(s)) => s.clone(),
                    Some(Value::Number(n)) => n.to_string(),
                    _ => String::new(),
                };
                let rule_base = item
                    .get("rule")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                let rule_payload = item
                    .get("rulePayload")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                let rule = if rule_payload.is_empty() {
                    rule_base.to_string()
                } else {
                    format!("{rule_base}({rule_payload})")
                };
                let chain = item
                    .get("chains")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str())
                            .collect::<Vec<_>>()
                            .join(" -> ")
                    })
                    .unwrap_or_default();
                let upload = item.get("upload").and_then(|v| v.as_u64()).unwrap_or(0);
                let download = item.get("download").and_then(|v| v.as_u64()).unwrap_or(0);
                let start = item
                    .get("start")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();

                connections.push(LiveConnection {
                    id,
                    network,
                    host,
                    dst_port,
                    rule,
                    chain,
                    upload,
                    download,
                    start,
                });
            }
        }

        Ok((up_total, down_total, connections))
    }

    /// `GET /traffic` -> reads the first JSON sample `(up_bps, down_bps)` from the stream and closes the socket immediately.
    pub fn fetch_traffic_sample(&self) -> Result<(u64, u64)> {
        let stream = self.send_request("GET", "/traffic", None, false)?;
        let mut reader = BufReader::new(stream);
        let headers = read_http_headers(&mut reader)?;
        check_status(headers.status_code, "GET /traffic")?;

        let line = read_first_json_line_from_stream(&mut reader, headers.chunked)?;
        let parsed: Value = serde_json::from_str(&line).map_err(|e| {
            CoreError::ClashApi(format!("Invalid JSON in /traffic sample: {e}"))
        })?;
        let up_bps = parsed.get("up").and_then(|v| v.as_u64()).ok_or_else(|| {
            CoreError::ClashApi("/traffic sample missing numeric \"up\" field".to_string())
        })?;
        let down_bps = parsed.get("down").and_then(|v| v.as_u64()).ok_or_else(|| {
            CoreError::ClashApi("/traffic sample missing numeric \"down\" field".to_string())
        })?;
        Ok((up_bps, down_bps))
    }

    /// `PUT /proxies/<group>` -> switches the active outbound for a selector group.
    pub fn select_proxy(&self, group: &str, outbound_tag: &str) -> Result<()> {
        let group_trim = group.trim();
        let outbound_trim = outbound_tag.trim();
        if group_trim.is_empty() || outbound_trim.is_empty() {
            return Err(CoreError::InvalidArgument(
                "Proxy group and outbound_tag must both be non-empty.".to_string(),
            ));
        }
        reject_crlf("group", group_trim)?;
        reject_crlf("outbound_tag", outbound_trim)?;

        let path = format!("/proxies/{}", percent_encode_path_segment(group_trim));
        let payload = serde_json::to_vec(&json!({ "name": outbound_trim }))?;
        let stream = self.send_request("PUT", &path, Some(&payload), true)?;
        let mut reader = BufReader::new(stream);
        let headers = read_http_headers(&mut reader)?;
        check_status(headers.status_code, &format!("PUT {path}"))
    }
}
