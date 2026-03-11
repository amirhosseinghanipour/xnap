use serde::{Deserialize, Serialize};

use super::{DecodeError, Result};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpInfo {
    pub is_request: bool,
    pub method: Option<String>,
    pub uri: Option<String>,
    pub version: String,
    pub status_code: Option<u16>,
    pub status_text: Option<String>,
    pub host: Option<String>,
    pub user_agent: Option<String>,
    pub content_type: Option<String>,
    pub content_length: Option<u64>,
    pub headers: Vec<(String, String)>,
}

const KNOWN_METHODS: &[&str; 9] = &[
    "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "CONNECT", "TRACE",
];

pub fn parse_http(data: &[u8]) -> Result<HttpInfo> {
    let text = String::from_utf8_lossy(data);

    let header_end = text
        .find("\r\n\r\n")
        .ok_or_else(|| DecodeError::InvalidHeader("no header terminator found".into()))?;

    let header_section = &text[..header_end];
    let mut lines = header_section.split("\r\n");

    let first_line = lines
        .next()
        .ok_or_else(|| DecodeError::InvalidHeader("empty HTTP message".into()))?;

    let is_request;
    let method;
    let uri;
    let version;
    let status_code;
    let status_text;

    if first_line.starts_with("HTTP/") {
        is_request = false;
        method = None;
        uri = None;

        let parts: Vec<&str> = first_line.splitn(3, ' ').collect();
        if parts.len() < 2 {
            return Err(DecodeError::InvalidHeader(
                "malformed HTTP response line".into(),
            ));
        }
        version = parts[0].to_string();
        status_code = parts[1].parse::<u16>().ok();
        status_text = parts.get(2).map(|s| s.to_string());
    } else {
        is_request = true;
        status_code = None;
        status_text = None;

        let parts: Vec<&str> = first_line.splitn(3, ' ').collect();
        if parts.len() < 3 {
            return Err(DecodeError::InvalidHeader(
                "malformed HTTP request line".into(),
            ));
        }

        if !KNOWN_METHODS.contains(&parts[0]) {
            return Err(DecodeError::InvalidHeader(format!(
                "unknown HTTP method: {}",
                parts[0]
            )));
        }

        method = Some(parts[0].to_string());
        uri = Some(parts[1].to_string());
        version = parts[2].to_string();
    }

    let mut headers = Vec::new();
    let mut host = None;
    let mut user_agent = None;
    let mut content_type = None;
    let mut content_length = None;

    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim().to_string();
            let value = value.trim().to_string();

            match name.to_lowercase().as_str() {
                "host" => host = Some(value.clone()),
                "user-agent" => user_agent = Some(value.clone()),
                "content-type" => content_type = Some(value.clone()),
                "content-length" => content_length = value.parse::<u64>().ok(),
                _ => {}
            }

            headers.push((name, value));
        }
    }

    Ok(HttpInfo {
        is_request,
        method,
        uri,
        version,
        status_code,
        status_text,
        host,
        user_agent,
        content_type,
        content_length,
        headers,
    })
}
