//! Conditional synchronization of a single WebDAV profile resource.
//! Downloads are parsed offline. The host decides whether to activate the result.

use super::config::{Config, ImportedConfig};
use crate::common::{http, socket::DialContext};
use courierust::courierust_crypto::base64;
use courierust::courierust_http::{HeaderName, HeaderValue, Method, Request, uri::Url};
use std::time::{Duration, Instant};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SyncError {
    #[error("expected an HTTPS resource URL without credentials or fragment")]
    Url,
    #[error("invalid WebDAV credentials")]
    Credentials,
    #[error("WebDAV transport failed")]
    Transport,
    #[error("WebDAV server returned HTTP {0}")]
    Status(u16),
    #[error("remote profile changed or already exists")]
    Conflict,
    #[error("invalid WebDAV profile or profile exceeds 16 MiB")]
    Profile,
    #[error("expected a strong ETag for this resource")]
    Revision,
}

/// A strong entity tag is scoped to the URL from which it was obtained.
pub struct Revision {
    resource: String,
    tag: HeaderValue,
}

pub struct Download {
    pub profile: ImportedConfig,
    /// None means the server did not supply a usable strong ETag. Overwrite is disabled.
    pub revision: Option<Revision>,
}

pub struct WebDavProfile {
    url: Url,
    authorization: Option<HeaderValue>,
    dial: DialContext,
}

impl WebDavProfile {
    /// Plain HTTP is only available for anonymous requests to literal loopback IPs.
    pub fn new(resource: &str) -> Result<Self, SyncError> {
        let url = http::parse_url(resource).map_err(|_| SyncError::Url)?;
        let local = url
            .host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
        if !(url.scheme == "https" || (url.scheme == "http" && local))
            || resource.contains('#')
            || url.path_and_query.path().ends_with('/')
        {
            return Err(SyncError::Url);
        }
        Ok(Self {
            url,
            authorization: None,
            dial: DialContext::current(),
        })
    }

    pub fn with_dial_context(mut self, dial: DialContext) -> Self {
        self.dial = dial;
        self
    }

    pub fn basic(self, username: &str, password: &str) -> Result<Self, SyncError> {
        if username.is_empty()
            || username.contains(':')
            || password.is_empty()
            || username.contains(char::is_control)
            || password.contains(char::is_control)
            || username.len().saturating_add(password.len()) > 4096
        {
            return Err(SyncError::Credentials);
        }
        let encoded = base64::encode(format!("{username}:{password}").as_bytes());
        self.authorize(&format!("Basic {encoded}"))
    }

    pub fn bearer(self, token: &str) -> Result<Self, SyncError> {
        if token.is_empty() || token.len() > 8192 || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(SyncError::Credentials);
        }
        self.authorize(&format!("Bearer {token}"))
    }

    fn authorize(mut self, value: &str) -> Result<Self, SyncError> {
        if self.url.scheme != "https" {
            return Err(SyncError::Url);
        }
        self.authorization =
            Some(HeaderValue::from_bytes(value.as_bytes()).map_err(|_| SyncError::Credentials)?);
        Ok(self)
    }

    fn exchange(
        &self,
        request: &mut Request<courierust::courierust_body::Body>,
    ) -> Result<http::HttpResponse, SyncError> {
        if let Some(value) = &self.authorization {
            request
                .headers
                .insert(HeaderName::from_lowercase("authorization"), value.clone());
        }
        request.headers.insert(
            HeaderName::from_lowercase("accept-encoding"),
            HeaderValue::from_static("identity"),
        );
        let timeout = Duration::from_secs(30);
        let deadline = Instant::now() + timeout;
        let socket = self
            .dial
            .connect_host(&self.url.host, self.url.port, timeout)
            .map_err(|_| SyncError::Transport)?;
        http::send_once(
            &self.url,
            socket,
            deadline,
            Config::MAX_PROFILE_BYTES,
            request,
        )
        .map_err(|error| match error {
            http::HttpError::BodyTooLarge => SyncError::Profile,
            _ => SyncError::Transport,
        })
    }

    fn revision(&self, response: &http::HttpResponse) -> Option<Revision> {
        let mut values = response.headers().get_all("etag");
        let tag = values.next()?;
        let bytes = tag.as_bytes();
        if values.next().is_some()
            || bytes.len() < 2
            || bytes.first() != Some(&b'"')
            || bytes.last() != Some(&b'"')
            || bytes[1..bytes.len() - 1]
                .iter()
                .any(|b| !matches!(b, 0x21 | 0x23..=0x7e | 0x80..=0xff))
        {
            return None;
        }
        Some(Revision {
            resource: self.url.to_string(),
            tag: tag.clone(),
        })
    }

    fn tag(&self, revision: &Revision) -> Result<HeaderValue, SyncError> {
        if revision.resource != self.url.to_string() {
            return Err(SyncError::Revision);
        }
        Ok(revision.tag.clone())
    }

    /// GET a JSON or YAML profile. None is returned only on a conditional 304.
    pub fn fetch(&self, cached: Option<&Revision>) -> Result<Option<Download>, SyncError> {
        let mut request = Request::new(Method::GET, self.url.path_and_query.clone());
        if let Some(rev) = cached {
            request
                .headers
                .insert(HeaderName::from_lowercase("if-none-match"), self.tag(rev)?);
        }
        let response = self.exchange(&mut request)?;
        match response.status() {
            304 if cached.is_some() => return Ok(None),
            200 => (),
            status => return Err(SyncError::Status(status)),
        }
        let text = std::str::from_utf8(response.bytes()).map_err(|_| SyncError::Profile)?;
        let profile = super::config::codec::profile_text(text)
            .and_then(Config::import_portable)
            .map_err(|_| SyncError::Profile)?;
        Ok(Some(Download {
            profile,
            revision: self.revision(&response),
        }))
    }

    /// PUT canonical native JSON. None means create-only, never unconditional overwrite.
    pub fn store(
        &self,
        profile: &ImportedConfig,
        previous: Option<&Revision>,
    ) -> Result<Option<Revision>, SyncError> {
        let mut request = Request::new(Method::PUT, self.url.path_and_query.clone());
        let (name, condition) = match previous {
            Some(rev) => ("if-match", self.tag(rev)?),
            None => ("if-none-match", HeaderValue::from_static("*")),
        };
        request
            .headers
            .insert(HeaderName::from_lowercase(name), condition);
        request.headers.insert(
            HeaderName::from_lowercase("content-type"),
            HeaderValue::from_static("application/json"),
        );
        profile
            .check_portable_endpoints()
            .map_err(|_| SyncError::Profile)?;
        profile.validate().map_err(|_| SyncError::Profile)?;
        let json = nextjson::to_string(profile).map_err(|_| SyncError::Profile)?;
        Config::import_json(&json).map_err(|_| SyncError::Profile)?;
        request.body = json.into_bytes().into();
        let response = self.exchange(&mut request)?;
        match response.status() {
            200 | 201 | 204 => Ok(self.revision(&response)),
            412 => Err(SyncError::Conflict),
            status => Err(SyncError::Status(status)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};

    #[test]
    fn rejects_local_identity_paths_on_download_and_before_upload() {
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let path = format!("http://{}/dav/profile.json", server.local_addr().unwrap());
        let dav = WebDavProfile::new(&path).unwrap();
        let worker = std::thread::spawn(move || {
            let (mut socket, _) = server.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(&socket);
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap() != 0 && line != "\r\n" {
                line.clear();
            }
            let data = "proxies: [{type: ts, name: edge, auth-key: secret, stateFile: local.json}]\nrules: ['MATCH,edge']";
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{data}",
                data.len()
            )
            .unwrap();
        });
        assert!(matches!(dav.fetch(None), Err(SyncError::Profile)));
        worker.join().unwrap();
        let mut profile =
            Config::import_yaml("mixed-port: 17890\nrules: ['MATCH,DIRECT']").unwrap();
        let listener = &mut profile.config.inbounds[0];
        listener.inbound_type = super::super::config::InboundType::Mitm;
        listener
            .options
            .insert("upstream-ca-cert".into(), "local.pem".into());
        assert!(matches!(dav.store(&profile, None), Err(SyncError::Profile)));
    }

    #[test]
    fn conditional_round_trip_and_conflict() {
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let path = format!("http://{}/dav/profile.json", server.local_addr().unwrap());
        let dav = WebDavProfile::new(&path).unwrap();
        let worker = std::thread::spawn(move || {
            let mut saved = Vec::new();
            for (method, guard, status) in [
                ("PUT", "if-none-match: *", 201),
                ("GET", "", 200),
                ("GET", "if-none-match: \"v1\"", 304),
                ("PUT", "if-match: \"v1\"", 412),
                ("GET", "", 302),
            ] {
                let (mut socket, _) = server.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut reader = BufReader::new(&socket);
                let head: Vec<_> = reader
                    .by_ref()
                    .lines()
                    .map(Result::unwrap)
                    .take_while(|s| !s.is_empty())
                    .collect();
                assert_eq!(head[0], format!("{method} /dav/profile.json HTTP/1.1"));
                assert!(guard.is_empty() || head.iter().any(|s| s.eq_ignore_ascii_case(guard)));
                if method == "PUT" {
                    let size = head
                        .iter()
                        .find_map(|s| {
                            s.to_lowercase()
                                .strip_prefix("content-length: ")?
                                .parse::<usize>()
                                .ok()
                        })
                        .unwrap();
                    saved.resize(size, 0);
                    reader.read_exact(&mut saved).unwrap();
                }
                let body = if status == 200 { saved.as_slice() } else { &[] };
                write!(socket,"HTTP/1.1 {status} Test\r\nLocation: /other\r\nETag: \"v1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).unwrap();
                socket.write_all(body).unwrap();
            }
        });
        let source = Config::import_yaml("mixed-port: 17890\nrules: ['MATCH,DIRECT']").unwrap();
        assert!(dav.store(&source, None).unwrap().is_some());
        let downloaded = dav.fetch(None).unwrap().unwrap();
        assert_eq!(downloaded.profile.config.inbounds[0].port, 17890);
        let rev = downloaded.revision.as_ref().unwrap();
        assert!(dav.fetch(Some(rev)).unwrap().is_none());
        assert!(matches!(
            dav.store(&source, Some(rev)),
            Err(SyncError::Conflict)
        ));
        assert!(matches!(dav.fetch(None), Err(SyncError::Status(302))));
        worker.join().unwrap();
        assert!(WebDavProfile::new(&path).unwrap().basic("a", "b").is_err());
        assert!(WebDavProfile::new("https://a:b@host/file").is_err());
        assert!(WebDavProfile::new("http://example.org/file").is_err());
        let other = WebDavProfile::new("https://example.org/file").unwrap();
        assert!(matches!(other.fetch(Some(rev)), Err(SyncError::Revision)));
    }
}
