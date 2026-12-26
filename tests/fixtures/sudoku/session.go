package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/SUDOKU-ASCII/sudoku/pkg/obfs/httpmask"
)

func secureConn(raw net.Conn, config *tls.Config) net.Conn {
	must(raw.SetDeadline(time.Now().Add(15 * time.Second)))
	if config == nil {
		return raw
	}
	secured := tls.Server(raw, config)
	must(secured.Handshake())
	state := secured.ConnectionState()
	if state.ServerName != "corduit.test" || state.NegotiatedProtocol != "http/1.1" {
		log.Fatal("wrong HTTPMask SNI or ALPN")
	}
	return secured
}

// Suppress the first successful upload ACK only after the upstream server
// has processed the body. Retrying must not deliver the KIP hello twice.
type lostAck struct{ net.Conn }

func (c lostAck) Write(p []byte) (int, error) {
	if !bytes.HasPrefix(p, []byte("HTTP/1.1 200 ")) {
		log.Fatal("unexpected upload failure")
	}
	return len(p), nil
}

type sessionPeer struct {
	accepted                            chan net.Conn
	server                              *httpmask.TunnelServer
	authority, transport                string
	mu                                  sync.Mutex
	firstUpload                         string
	retried, idle, fin, close, fallback bool
	probeClosed, h2, multiplexed        bool
}

// Terminate HTTP/2 at a standard Go reverse proxy. The v0.5.2-2 origin
// still handles every request and owns the KIP session and sequence state.
func newH2Peer(front net.Listener, config *tls.Config, server *httpmask.TunnelServer, authority, transport string) *sessionPeer {
	origin, err := net.Listen("tcp4", "127.0.0.1:0")
	must(err)
	p := newSessionPeer(origin, nil, server, authority, transport)
	p.h2 = true
	proxy := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: origin.Addr().String()})
	proxy.Transport = &http.Transport{DisableCompression: true, DisableKeepAlives: true}
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		w.WriteHeader(http.StatusBadGateway)
	}
	var pulls = make(map[string]string)
	config = config.Clone()
	config.NextProtos = []string{"h2"}
	srv := &http.Server{TLSConfig: config, ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.TLS.ServerName != "corduit.test" || r.Host != authority {
			log.Fatal("wrong HTTP/2 version, authority or SNI")
		}
		token := r.URL.Query().Get("token")
		p.mu.Lock()
		if r.Method == "GET" && token != "" {
			pulls[token] = r.RemoteAddr
		} else if r.Method == "POST" && r.URL.Query().Has("seq") && pulls[token] == r.RemoteAddr {
			p.multiplexed = true
		}
		p.mu.Unlock()
		proxy.ServeHTTP(w, r)
	})}
	go func() { _ = srv.ServeTLS(front, "", "") }()
	return p
}

func newSessionPeer(listener net.Listener, config *tls.Config, server *httpmask.TunnelServer, authority, transport string) *sessionPeer {
	p := &sessionPeer{accepted: make(chan net.Conn, 1), server: server, authority: authority, transport: transport}
	go func() {
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			go func() { p.serve(secureConn(raw, config)) }()
		}
	}()
	return p
}

func (p *sessionPeer) serve(raw net.Conn) {
	reader := bufio.NewReader(raw)
	var head bytes.Buffer
	for head.Len() < 16384 {
		line, err := reader.ReadString('\n')
		must(err)
		head.WriteString(line)
		if line == "\r\n" {
			break
		}
	}
	text := head.String()
	first, _, _ := strings.Cut(text, "\r\n")
	if !strings.Contains(text, "\r\nHost: "+p.authority+"\r\n") || !strings.Contains(first, " /corduit_1/") {
		log.Fatal("wrong HTTPMask authority or prefix")
	}
	p.mu.Lock()
	poll := strings.Contains(text, "\r\nX-Sudoku-Tunnel: poll\r\n")
	if p.transport == "auto-pull-fallback" && !poll {
		// A stream token was issued but its first pull fails. No KIP data
		// may arrive on the failed session, and close is independent of poll.
		status, body := "200 OK", ""
		switch first {
		case "GET /corduit_1/session HTTP/1.1":
			body = "token=probe\ncap=upload-seq"
		case "GET /corduit_1/stream?token=probe HTTP/1.1":
			p.fallback = true
			status = "404 Not Found"
		case "POST /corduit_1/api/v1/upload?token=probe&close=1 HTTP/1.1":
			p.probeClosed = true
		default:
			log.Fatal("unexpected stream request after failed first pull")
		}
		p.mu.Unlock()
		_, err := fmt.Fprintf(raw, "HTTP/1.1 %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", status, len(body), body)
		must(err)
		raw.Close()
		return
	}
	if p.transport == "auto-fallback" && !poll && strings.HasPrefix(first, "GET /corduit_1/session ") {
		p.fallback = true
	} else if poll != (p.transport == "poll" || strings.HasSuffix(p.transport, "-fallback")) {
		log.Fatal("wrong HTTPMask codec")
	}
	if strings.HasPrefix(first, "GET /corduit_1/stream?") && !p.idle {
		p.idle = true
		p.mu.Unlock()
		_, err := io.WriteString(raw, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sudoku-Stream-EOF\r\n\r\n0\r\n\r\n")
		must(err)
		raw.Close()
		return
	}
	if strings.Contains(first, "?seq=1&token=") {
		if p.firstUpload == "" {
			p.firstUpload = first
			raw = lostAck{raw}
		} else if p.firstUpload == first {
			p.retried = true
		}
	}
	p.fin = p.fin || strings.Contains(first, "&fin=1 ")
	p.close = p.close || strings.Contains(first, "&close=1 ")
	p.mu.Unlock()
	replay := bufio.NewReader(io.MultiReader(&head, reader))
	result, conn, err := p.server.HandleConn(&bufferedConn{Conn: raw, reader: replay})
	must(err)
	switch result {
	case httpmask.HandleStartTunnel:
		p.accepted <- conn
	case httpmask.HandleDone:
	default:
		log.Fatal("unexpected HTTPMask passthrough")
	}
}

func (p *sessionPeer) verify() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.retried || !p.idle || !p.fin || !p.close || p.fallback != strings.HasSuffix(p.transport, "-fallback") || p.probeClosed != (p.transport == "auto-pull-fallback") || p.h2 != p.multiplexed {
		log.Fatal("missing HTTPMask retry, idle response, control or fallback")
	}
}
