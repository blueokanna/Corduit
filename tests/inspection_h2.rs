#![cfg(feature = "tls-mitm")]

use corduit::ffi::{corduit_call, corduit_string_free};
use corduit::protocol::cert::{CertificateAuthority, pem_encode, pkcs8_pem};
use nextjson::{Value, json};
use std::ffi::{CStr, CString};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};

struct Peer(Child);

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = corduit::api::stop_proxy();
    }
}

fn module(args: Value) {
    let input = CString::new(nextjson::to_string(&args).unwrap()).unwrap();
    unsafe {
        let result = corduit_call(c"profile_http_module".as_ptr(), input.as_ptr());
        let text = CStr::from_ptr(result.data).to_string_lossy().into_owned();
        corduit_string_free(result.data);
        assert_eq!(result.code, 0, "{text}");
    }
}

#[test]
#[ignore = "build tests/fixtures/inspection-h2/main.go and set CORDUIT_INSPECTION_H2_PEER"]
fn inspected_h2_with_go_client_and_origin() {
    let exe = std::env::var_os("CORDUIT_INSPECTION_H2_PEER").unwrap();
    for (h2, name) in [
        (true, "localhost"),
        (false, "localhost"),
        (true, "api_dq.example.test"),
    ] {
        let legacy = name.contains('_');
        let ca = CertificateAuthority::generate("Review CA").unwrap();
        let origin = CertificateAuthority::generate("Origin CA").unwrap();
        let issued = origin.issue_server(name, &[name.into()], &[]).unwrap();
        let proxy = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let mut peer = Peer(
            Command::new(&exe)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut output = BufReader::new(peer.0.stdout.take().unwrap()).lines();
        let mut input = peer.0.stdin.take().unwrap();
        let config = json!({"Proxy":proxy.to_string(), "Name":name, "CA":ca.certificate_pem(),
            "Cert":pem_encode("CERTIFICATE", &issued.certificate_der),
            "Key":pkcs8_pem(&issued.key_pkcs8_der), "HTTP2":h2});
        writeln!(input, "{}", nextjson::to_string(&config).unwrap()).unwrap();
        let port = output.next().unwrap().unwrap().parse::<u16>().unwrap();
        let mut profile = format!(
            r#"general:
  authentication: [{{username: u, password: p}}]
inbounds:
  - type: mitm
    listen: 127.0.0.1
    tag: review
    port: {}
    allowed-hosts: [{name}]
    ca-cert: {}
    ca-key: {}
    upstream-ca-cert: {}
outbounds: [{{type: direct, tag: DIRECT}}, {{type: reject, tag: REJECT}}]
rules:
  - {{match: 'URL-REGEX,^https://{}:{port}/(echo[?]q=1|hold|cancel|rpc|shutdown|meta-(head|204|205|304)|digest(-(empty|reply|corrupt|repeat|zero))?)$', action: direct}}
  - {{match: MATCH, action: reject}}"#,
            proxy.port(),
            nextjson::to_string(&ca.certificate_pem()).unwrap(),
            nextjson::to_string(&ca.key_pem()).unwrap(),
            nextjson::to_string(&origin.certificate_pem()).unwrap(),
            regex::escape(name)
        );
        if legacy {
            profile.push_str(&format!(
                "\ndns: {{nameserver: [], hosts: {{{name}: 127.0.0.1}}}}\n"
            ));
        }
        corduit::api::start_proxy_from_yaml(profile).unwrap();
        let text = r#"[MITM]
hostname = localhost:0
h2 = true
[rewrite_local]
^https://localhost:\d+/qx-check \r\nUser-Agent: before\r\n url-and-header reject-dict
^https://localhost:\d+/qx-check ^POST /qx-check\?v=1$ url-and-header reject-array
^https://localhost:\d+/qx-check ^POST url-and-header reject
^https://localhost:\d+/qx-check url reject-200
^https://localhost:\d+/qx-file$ url echo-response text/html\r\nX-Robots-Tag: noindex echo-response index.html
^https://localhost:\d+/qx-reject$ url reject
^https://localhost:\d+/send url request-header (\r\n)Accept-Encoding:.+(\r\n) request-header $1Accept-Encoding: gzip, deflate, br$2
[URL Rewrite]
^https://localhost:\d+/send /echo header
[Header Rewrite]
http-request ^https://localhost: header-replace User-Agent reviewed
[Body Rewrite]
http-request ^https://localhost:\d+/send old "after edit"
http-response ^https://localhost:\d+/(echo|hold|meta-) original "reviewed text"
[Map Local]
^https://localhost:\d+/local$ data-type=text data="{}" header="application/json""#;
        let mut bind = json!({"action":"bind", "tag":"review", "hosts":[name], "port":port, "text":text, "files":{"qx-data:index.html":"PGI+bG9jYWw8L2I+"}});
        if legacy {
            let qx = text
                .replace(
                    "[MITM]\nhostname = localhost:0\nh2 = true\n",
                    &format!("hostname = {name}\n"),
                )
                .replace("localhost", &regex::escape(name));
            let fields = bind.as_object_mut().unwrap();
            fields.insert("text".into(), qx.into());
            fields.insert("allow_h2".into(), Value::Bool(true));
        } else if !h2 {
            // Loon modules can leave the protocol choice to the host.
            let fields = bind.as_object_mut().unwrap();
            fields.insert("text".into(), text.replace("h2 = true\n", "").into());
            fields.insert("allow_h2".into(), Value::Bool(true));
        }
        module(bind.clone());
        writeln!(input, "bound").unwrap();
        assert_eq!(
            output.next().transpose().unwrap().as_deref(),
            Some("remove")
        );
        module(json!({"action":"remove", "tag":"review", "host":name, "port":port}));
        writeln!(input, "removed").unwrap();
        if h2 {
            // The Go peer waits for its denied request and held response
            // before asking for the binding to be restored.
            assert_eq!(
                output.next().transpose().unwrap().as_deref(),
                Some("restore")
            );
            module(bind);
            writeln!(input, "rebound").unwrap();
            assert_eq!(output.next().transpose().unwrap().as_deref(), Some("stop"));
            corduit::api::stop_proxy().unwrap();
        }
        assert!(peer.0.wait().unwrap().success());
    }
}
