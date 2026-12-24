//! In-process mock Tailscale control plane for tests.
//!
//! Implements `/key`, the ts2021 HTTP upgrade + Noise server handshake, and a
//! minimal HTTP/2 server answering `/machine/register` and streaming
//! `/machine/map` responses.

use super::key;
use super::map::encode_frame;
use super::noise;
use crate::common::stream::BoxStream;
use courierust::courierust_bytes::Bytes;
use courierust::courierust_h2::connection::{Config, Connection, Event};
use courierust::courierust_h2::settings::Settings;
use courierust::courierust_hpack::{HeaderField, HeaderList};
use courierust::courierust_http::header::{HeaderName, HeaderValue};
use nextjson::Value;
use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

fn field(name: &'static str, value: &str) -> HeaderField {
    let name = if name.starts_with(':') {
        HeaderName::from_lowercase(name)
    } else {
        HeaderName::from_static(name)
    };
    HeaderField::new(
        name,
        HeaderValue::from_bytes(value.as_bytes()).expect("header value"),
    )
}

pub struct MockState {
    pub register_bodies: Vec<Value>,
    pub map_bodies: Vec<Value>,
    pub map_frames: VecDeque<String>,
}

pub struct MockControl {
    pub url: String,
    pub control_public: [u8; 32],
    pub state: Arc<Mutex<MockState>>,
    stop: Arc<AtomicBool>,
    accept: Option<JoinHandle<()>>,
}

impl MockControl {
    pub fn spawn(initial_map: Option<String>) -> Self {
        let control_private = key::generate_private_key().unwrap();
        let control_public = key::public_from_private(&control_private);
        let state = Arc::new(Mutex::new(MockState {
            register_bodies: Vec::new(),
            map_bodies: Vec::new(),
            map_frames: initial_map.into_iter().collect(),
        }));
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind mock control");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let state_thread = state.clone();
        let accept = thread::spawn(move || {
            while !stop_thread.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let state = state_thread.clone();
                        let stop = stop_thread.clone();
                        thread::spawn(move || {
                            let _ = serve_connection(
                                stream,
                                control_private,
                                control_public,
                                state,
                                stop,
                            );
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            url: format!("http://127.0.0.1:{}", addr.port()),
            control_public,
            state,
            stop,
            accept: Some(accept),
        }
    }

    #[allow(dead_code)]
    pub fn push_map_frame(&self, json: impl Into<String>) {
        self.state.lock().unwrap().map_frames.push_back(json.into());
    }
}

impl Drop for MockControl {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.accept.take() {
            let _ = handle.join();
        }
    }
}

fn read_head(stream: &mut TcpStream) -> std::io::Result<(String, String, HashMap<String, String>)> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let n = stream.read(&mut byte)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "mock control client disconnected",
            ));
        }
        head.push(byte[0]);
        if head.len() > 64 * 1024 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "head too large",
            ));
        }
    }
    let text = String::from_utf8_lossy(&head);
    let mut lines = text.split("\r\n");
    let request = lines.next().unwrap_or("");
    let mut parts = request.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    Ok((method, target, headers))
}

fn serve_connection(
    mut stream: TcpStream,
    control_private: [u8; 32],
    control_public: [u8; 32],
    state: Arc<Mutex<MockState>>,
    stop: Arc<AtomicBool>,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let (method, target, headers) = read_head(&mut stream)?;
    let path = target.split('?').next().unwrap_or("");
    if method == "GET" && path.ends_with("/key") {
        let body = format!(
            "{{\"publicKey\":\"{}\",\"legacyPublicKey\":\"{}\"}}",
            key::format_machine_public(&control_public),
            key::format_machine_public(&control_public)
        );
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(response.as_bytes())?;
        stream.flush()?;
        return Ok(());
    }
    if method != "POST" || !path.ends_with("/ts2021") {
        let _ = stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return Ok(());
    }
    let Some(handshake) = headers.get("x-tailscale-handshake") else {
        let _ = stream.write_all(
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        return Ok(());
    };
    let init = crate::crypto::codec::base64_decode(handshake).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "bad handshake base64")
    })?;
    stream.write_all(
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: tailscale-control-protocol\r\nConnection: Upgrade\r\n\r\n",
    )?;
    stream.flush()?;
    stream.set_read_timeout(Some(Duration::from_millis(200)))?;
    let boxed: BoxStream = Box::new(stream);
    let noise_conn = match noise::server_handshake(boxed, &control_private, &init) {
        Ok(conn) => conn,
        Err(_e) => {
            return Ok(());
        }
    };
    let (mut reader, mut writer) = noise_conn.into_halves();
    {
        use courierust::courierust_io::Write as CWrite;
        let early = br#"{"nodeKeyChallenge":"chalpub000000000000000000000000000000000000000000000000000000000"}"#;
        let mut payload = Vec::with_capacity(9 + early.len());
        payload.extend_from_slice(b"\xff\xff\xffTS");
        payload.extend_from_slice(&(early.len() as u32).to_be_bytes());
        payload.extend_from_slice(early);
        CWrite::write_all(&mut writer, &payload)?;
        CWrite::flush(&mut writer)?;
    }
    let mut first_frame = [0u8; 9];
    {
        use courierust::courierust_io::Read as CRead;
        let mut preface = [0u8; 24];
        let mut offset = 0;
        while offset < preface.len() {
            match reader.read(&mut preface[offset..]) {
                Ok(0) => return Ok(()),
                Ok(n) => offset += n,
                Err(e) if e.kind == courierust::courierust_error::ErrorKind::Timeout => continue,
                Err(_) => return Ok(()),
            }
        }
        if !courierust::courierust_h2::connection::is_preface(&preface) {
            return Ok(());
        }
        offset = 0;
        while offset < first_frame.len() {
            match reader.read(&mut first_frame[offset..]) {
                Ok(0) => return Ok(()),
                Ok(n) => offset += n,
                Err(e) if e.kind == courierust::courierust_error::ErrorKind::Timeout => continue,
                Err(_) => return Ok(()),
            }
        }
        if first_frame[3] != 0x04 || first_frame[4] != 0 || first_frame[5..9] != [0, 0, 0, 0] {
            return Ok(());
        }
    }
    let local = Settings {
        enable_push: 0,
        initial_window_size: 256 * 1024,
        ..Settings::default()
    };
    let config = Config {
        client: false,
        local_settings: local,
        auto_release_credit: true,
        ..Config::default()
    };
    let mut conn: Connection<_, _> =
        Connection::new_with_seed(reader, writer, config, &first_frame);
    let _ = conn.flush();
    let mut streams: HashMap<u32, (String, Vec<u8>)> = HashMap::new();
    let mut map_stream: Option<u32> = None;
    while !stop.load(Ordering::Acquire) {
        // A control server can push a delta while the client is idle.
        if let Err(e) = conn.poll_available(64)
            && e.kind != courierust::courierust_error::ErrorKind::Timeout
        {
            break;
        }
        let mut events = Vec::new();
        while let Some(event) = conn.next_event() {
            events.push(event);
        }
        for event in events {
            match event {
                Event::Headers {
                    stream_id,
                    headers,
                    end_stream,
                    ..
                } => {
                    let path = headers
                        .iter()
                        .find(|f| f.name.as_str() == ":path")
                        .and_then(|f| f.value.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    streams.insert(stream_id, (path, Vec::new()));
                    if end_stream {
                        let (path, body) = streams.remove(&stream_id).unwrap_or_default();
                        handle_h2_request(
                            &mut conn,
                            &state,
                            stream_id,
                            &path,
                            &body,
                            &mut map_stream,
                        )
                        .ok();
                    }
                }
                Event::Data {
                    stream_id,
                    data,
                    end_stream,
                } => {
                    if let Some((_, body)) = streams.get_mut(&stream_id) {
                        body.extend_from_slice(&data);
                    }
                    if end_stream {
                        let (path, body) = streams.remove(&stream_id).unwrap_or_default();
                        handle_h2_request(
                            &mut conn,
                            &state,
                            stream_id,
                            &path,
                            &body,
                            &mut map_stream,
                        )
                        .ok();
                    }
                }
                Event::Rst { stream_id, .. } | Event::StreamError { stream_id, .. } => {
                    streams.remove(&stream_id);
                }
                Event::GoAway { .. } => break,
                _ => {}
            }
        }
        if let Some(sid) = map_stream {
            let frames: Vec<String> = {
                let mut state = state.lock().unwrap();
                state.map_frames.drain(..).collect()
            };
            for frame in frames {
                let bytes = encode_frame(frame.as_bytes());
                let _ = conn.send_data(sid, Bytes::from(bytes), false);
            }
        }
        if let Err(_e) = conn.flush() {
            break;
        }
    }
    let _ = conn.flush();
    Ok(())
}

fn handle_h2_request<R: courierust::courierust_io::Read, W: courierust::courierust_io::Write>(
    conn: &mut Connection<R, W>,
    state: &Arc<Mutex<MockState>>,
    stream_id: u32,
    path: &str,
    body: &[u8],
    map_stream: &mut Option<u32>,
) -> Result<(), courierust::courierust_error::Error> {
    if path.ends_with("/machine/register") {
        let value: Value =
            nextjson::from_str(std::str::from_utf8(body).unwrap_or("null")).unwrap_or(Value::Null);
        state.lock().unwrap().register_bodies.push(value);
        let response = br#"{"User":{},"Login":{},"NodeKeyExpired":false,"MachineAuthorized":true,"AuthURL":"","Error":""}"#;
        let headers: HeaderList = vec![
            field(":status", "200"),
            field("content-type", "application/json"),
            field("content-length", &response.len().to_string()),
        ];
        conn.send_headers(stream_id, &headers, false)?;
        conn.send_data(stream_id, Bytes::from(response.to_vec()), true)?;
        conn.flush()?;
        return Ok(());
    }
    if path.ends_with("/machine/map") {
        let value: Value =
            nextjson::from_str(std::str::from_utf8(body).unwrap_or("null")).unwrap_or(Value::Null);
        state.lock().unwrap().map_bodies.push(value);
        let headers: HeaderList = vec![
            field(":status", "200"),
            field("content-type", "application/json"),
        ];
        conn.send_headers(stream_id, &headers, false)?;
        *map_stream = Some(stream_id);
        conn.flush()?;
        return Ok(());
    }
    let headers: HeaderList = vec![field(":status", "404")];
    conn.send_headers(stream_id, &headers, true)?;
    conn.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::tailscale::control::{self, ControlConnection, ControlEndpoint};
    use crate::protocol::tailscale::map::Netmap;
    use std::time::{Duration, Instant};

    #[test]
    fn register_and_stream_map_over_mock_control() {
        let map = r#"{
            "Node": {"ID": 1, "StableID": "self", "Name": "self.tail.ts.net.", "Key": "nodekey:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "Addresses": ["100.64.0.1/32"], "HomeDERP": 2},
            "DERPMap": {"Regions": {"2": {"RegionID": 2, "Nodes": [{"Name": "2a", "HostName": "derp.example"}]}}},
            "Peers": [{"ID": 7, "Name": "peer.tail.ts.net.", "Key": "nodekey:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "Addresses": ["100.64.0.2/32"], "Endpoints": ["198.51.100.7:41641"], "HomeDERP": 2}]
        }"#;
        let mock = MockControl::spawn(Some(map.to_string()));
        let endpoint = ControlEndpoint::parse(&mock.url).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let server_key = control::fetch_server_public_key(&endpoint, &[], deadline).unwrap();
        assert_eq!(server_key, mock.control_public);

        let machine = key::generate_private_key().unwrap();
        let node = key::generate_private_key().unwrap();
        let node_public = key::public_from_private(&node);
        let disco = key::generate_private_key().unwrap();
        let disco_public = key::public_from_private(&disco);
        let mut conn =
            ControlConnection::open(&endpoint, &machine, &server_key, &[], deadline).unwrap();
        conn.set_lb_node_key(&node_public);
        let hostinfo = control::hostinfo("test-host", "backend-log-id", false);
        let register = control::build_register_request(
            &node_public,
            Some("tskey-auth-test"),
            hostinfo.clone(),
        );
        let body = nextjson::to_string(&register).unwrap().into_bytes();
        let response = conn.register(&body, deadline).unwrap();
        control::check_register_response(&response).unwrap();

        let map_request = control::build_map_request(
            &node_public,
            &disco_public,
            hostinfo,
            &["192.0.2.10:41641".parse().unwrap()],
        );
        let map_body = nextjson::to_string(&map_request).unwrap().into_bytes();
        conn.start_map(&map_body, deadline).unwrap();
        let mut netmap = Netmap::default();
        let map_deadline = Instant::now() + Duration::from_secs(5);
        while netmap.self_node.is_none() {
            let frames = conn.poll_map().unwrap();
            for frame in frames {
                let value: Value =
                    nextjson::from_str(std::str::from_utf8(&frame).unwrap()).unwrap();
                netmap.apply(&value).unwrap();
            }
            assert!(Instant::now() < map_deadline, "timed out waiting for map");
        }
        assert_eq!(netmap.self_node.as_ref().unwrap().id, 1);
        assert_eq!(netmap.peers.len(), 1);
        assert!(netmap.peer_for_ip("100.64.0.2".parse().unwrap()).is_some());
        let state = mock.state.lock().unwrap();
        assert_eq!(state.register_bodies.len(), 1);
        assert_eq!(state.map_bodies.len(), 1);
        assert_eq!(
            state.register_bodies[0]
                .get("Auth")
                .and_then(|a| a.get("AuthKey"))
                .and_then(Value::as_str),
            Some("tskey-auth-test")
        );
        drop(state);
        drop(conn);
    }
}
