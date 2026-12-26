//! Plain HTTP policies for proxy listeners. The HTTP/1 and HTTP/2 server
//! already own complete messages. Reuse the streaming listener's transforms
//! without serializing and reparsing a synthetic exchange.
use super::{
    MAX_HEAD, MitmScripts, body, canonical_host, clear_body_metadata, forward, matches_authority,
    policy::Exchange,
};
use crate::common::listener::Accepted;
use crate::engine::error::{Error, Result};
use crate::engine::http_module::{BODY_LIMIT, Local};
use crate::engine::inbound::http::error_response;
use crate::engine::outbound::OutboundManager;
use crate::engine::routing::{RouteRequest, Router};
use crate::flow::tun_bridge::TcpHint;
use courierust::courierust_body::Body;
use courierust::courierust_http::{
    HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode,
};
use std::collections::HashSet;
use std::sync::Arc;

pub(crate) struct Cleartext {
    tag: String,
    allowed: Option<HashSet<String>>,
    scripts: Arc<MitmScripts>,
}

impl Cleartext {
    pub(crate) fn new(
        tag: String,
        allowed: Option<HashSet<String>>,
        scripts: Arc<MitmScripts>,
    ) -> Self {
        Self {
            tag,
            allowed,
            scripts,
        }
    }

    pub(crate) fn enabled(&self, port: u16) -> bool {
        self.scripts.has_cleartext(&self.tag, None, port)
    }

    pub(super) fn allows(&self, host: &str) -> bool {
        self.allowed.as_ref().is_none_or(|list| list.contains(host))
    }

    pub(crate) fn origin(&self, host: &str, port: u16) -> Option<String> {
        if !self.enabled(port) {
            return None;
        }
        let host = canonical_host(host)?;
        if !self.allows(&host) || !self.scripts.has_cleartext(&self.tag, Some(&host), port) {
            return None;
        }
        Some(host)
    }

    pub(crate) fn tun_origin(&self, url: &str, port: u16) -> Option<String> {
        let (host, requested) = super::cleartext_target(url)?;
        if requested != port {
            return None;
        }
        self.origin(&host, port)
    }

    pub(crate) fn tunnel(
        &self,
        client: Accepted,
        host: String,
        request: RouteRequest<'_>,
        router: &Router,
        outbounds: &OutboundManager,
        bridge: Option<TcpHint>,
    ) -> Result<()> {
        let Accepted { stream, slot, .. } = client;
        let timeout = Some(std::time::Duration::from_secs(30));
        stream.set_read_timeout(timeout)?;
        stream.set_write_timeout(timeout)?;
        let ctx = super::MitmContext {
            scripts: &self.scripts,
            tag: &self.tag,
            router,
            outbounds,
            host,
            port: request
                .dst_port
                .ok_or_else(|| Error::protocol("Missing tunnel port"))?,
            request,
            channel: super::Channel::Tunnel,
            user: None,
            slot,
        };
        ctx.serve(&mut std::io::BufReader::new(&stream), &stream, None, bridge)
    }

    pub(crate) fn buffered<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        method: &'a Method,
        path: &str,
        headers: &HeaderMap,
    ) -> Option<Buffered<'a>> {
        let exchange =
            Exchange::cleartext(&self.scripts, &self.tag, host, port, method, path, headers)?;
        Some(Buffered {
            host,
            port,
            method,
            exchange,
        })
    }
}

pub(crate) struct Buffered<'a> {
    host: &'a str,
    port: u16,
    method: &'a Method,
    exchange: Exchange<'a>,
}

impl<'a> Buffered<'a> {
    pub(super) fn https(
        ctx: &'a super::MitmContext<'_>,
        method: &'a Method,
        path: &str,
        headers: &HeaderMap,
    ) -> Option<Self> {
        let exchange = Exchange::new(ctx, method, path.to_owned(), headers);
        // A live connection may outlast the binding which selected its ALPN.
        // Check and execute the same snapshot on each new stream.
        exchange.accepts_h2().then_some(Self {
            host: &ctx.host,
            port: ctx.port,
            method,
            exchange,
        })
    }

    pub(crate) fn path(&self) -> &str {
        &self.exchange.path
    }

    pub(super) fn preserves_upload(&self) -> bool {
        !self.exchange.needs_body(false)
    }

    pub(crate) fn request(
        &mut self,
        headers: &mut HeaderMap,
        body: &mut Body,
    ) -> Result<Option<Response<Body>>> {
        let default_port = if self.exchange.accepts_h2() { 443 } else { 80 };
        if !matches_authority(headers, self.host, self.port, default_port)
            || self.path().starts_with("//")
            || *self.method == Method::CONNECT
        {
            return Ok(Some(error_response(
                StatusCode::BAD_REQUEST,
                "Invalid inspected HTTP origin",
            )));
        }
        headers.remove("proxy-authorization");
        self.apply(headers, body, None, None)
    }

    pub(crate) fn response_limit(&self, budget: usize, length: Option<u64>) -> usize {
        if self.exchange.accepts_body(true, length)
            && self.exchange.response_script_limit().is_none()
        {
            budget.min(BODY_LIMIT)
        } else {
            budget
        }
    }

    pub(crate) fn response(&mut self, mut response: Response<Body>) -> Result<Response<Body>> {
        self.exchange
            .select_response(response.status, &response.headers);
        if let Some(reply) = self.apply(
            &mut response.headers,
            &mut response.body,
            Some(response.status),
            response.trailers.as_mut(),
        )? {
            return Ok(reply);
        }
        response.trailers.take_if(|fields| fields.is_empty());
        let mut size = 32;
        for (key, value) in response.headers.iter() {
            size += key.as_str().len() + value.as_bytes().len() + 4;
            if size > MAX_HEAD {
                return Err(Error::protocol("HTTP policy response head exceeds limit"));
            }
        }
        Ok(response)
    }

    fn apply(
        &mut self,
        headers: &mut HeaderMap,
        body: &mut Body,
        status: Option<StatusCode>,
        trailers: Option<&mut HeaderMap>,
    ) -> Result<Option<Response<Body>>> {
        let response = status.is_some();
        let no_body = status
            .is_some_and(|code| forward::bodyless_response(*self.method == Method::HEAD, code));
        let bytes = body.as_bytes().unwrap_or_default();
        let known = body::identity(headers).then_some(bytes.len() as u64);
        if !response && known.is_some_and(|n| self.exchange.upload_exceeds_limit(n)) {
            return Ok(Some(error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "HTTP policy body exceeds limit",
            )));
        }
        let _slot;
        let mut buffer = None;
        if !no_body && self.exchange.accepts_body(response, known) {
            _slot = self
                .exchange
                .body_slot()
                .ok_or_else(|| Error::network("HTTP policy busy"))?;
            let optional = response
                .then(|| self.exchange.response_script_limit())
                .flatten();
            let limit = if response {
                optional.unwrap_or(BODY_LIMIT)
            } else {
                self.exchange.upload_limit()
            };
            let mut input = bytes;
            match body::probe(&mut input, headers, false, Some(bytes.len() as u64), limit) {
                Ok(body::Prepared::Transform(data)) => {
                    buffer = Some(data);
                    clear_body_metadata(headers);
                    if let Some(fields) = trailers {
                        fields.remove("content-digest");
                    }
                }
                Ok(_) if optional.is_some() => (), // Keep the original buffered representation.
                Ok(_) if !response => {
                    return Ok(Some(error_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "HTTP policy body exceeds limit",
                    )));
                }
                Err(_) if !response => {
                    return Ok(Some(error_response(
                        StatusCode::BAD_REQUEST,
                        "Invalid HTTP policy body",
                    )));
                }
                _ => return Err(Error::protocol("Invalid HTTP policy body")),
            }
        }
        if let Some(reply) = self.exchange.process_message(
            headers,
            status,
            buffer.as_mut(),
            !response && !bytes.is_empty(),
        ) {
            return self.local(reply).map(Some);
        }
        if let Some(data) = buffer {
            if !response && data.is_empty() {
                headers.insert(
                    HeaderName::from_static("content-length"),
                    HeaderValue::from_static("0"),
                );
            }
            *body = Body::from(data);
        }
        Ok(None)
    }

    fn local(&self, reply: Local) -> Result<Response<Body>> {
        let mut response = Response::with_status(reply.code);
        response.headers = Exchange::local_headers(&reply)?;
        response.headers.remove("connection");
        // For inspected HTTP/2, local_headers already carries the HEAD
        // representation length. HTTP/1 still derives that length from Body.
        if !reply.body.is_empty() && (*self.method != Method::HEAD || !self.exchange.accepts_h2()) {
            response.body = Body::from(reply.body.to_vec());
        }
        Ok(response)
    }
}
