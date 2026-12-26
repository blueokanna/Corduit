package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"time"
)

// Terminate the selected protocol inside SOCKS. No target is ever dialled.
func serveProxy(config *tls.Config, control *bufio.Reader) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	must(err)
	defer listener.Close()
	fmt.Println(listener.Addr().(*net.TCPAddr).Port)
	// A fresh completion channel per pair prevents a previous round from
	// releasing the valid response. Both requests must arrive before either reply.
	races := make(chan chan struct{})
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go proxyQuery(conn, config, races)
		}
	}()
	_, _ = control.ReadByte()
}

func proxyQuery(conn net.Conn, config *tls.Config, races chan chan struct{}) {
	defer conn.Close()
	must(conn.SetDeadline(time.Now().Add(5 * time.Second)))
	var request [10]byte
	_, err := io.ReadFull(conn, request[:3])
	must(err)
	if !bytes.Equal(request[:3], []byte{5, 1, 0}) {
		log.Fatal("bad SOCKS greeting")
	}
	_, err = conn.Write([]byte{5, 0})
	must(err)
	_, err = io.ReadFull(conn, request[:])
	must(err)
	if !bytes.Equal(request[:8], []byte{5, 1, 0, 1, 192, 0, 2, 53}) {
		log.Fatalf("unexpected SOCKS target %x", request)
	}
	port := binary.BigEndian.Uint16(request[8:])
	_, err = conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 2, 0})
	must(err)
	switch port {
	case 53:
		framed(conn, "proxy.example.", 20)
		return
	case 54:
		// A partial response must still be covered by the original deadline.
		_, _ = conn.Write([]byte{0})
		_, _ = io.Copy(io.Discard, conn)
		return
	case 853, 443, 8443, 8444, 8445, 8446, 8447, 8448, 8449, 8450, 8451:
	default:
		log.Fatalf("unexpected proxy port %d", port)
	}
	tc := config.Clone()
	alpn := "http/1.1"
	if port == 853 {
		alpn = "dot"
	}
	tc.NextProtos = []string{alpn}
	secure := tls.Server(conn, tc)
	err = secure.Handshake()
	if port == 8446 || port == 8447 {
		if err == nil {
			var first [1]byte
			if n, _ := secure.Read(first[:]); n != 0 {
				log.Fatal("untrusted TLS endpoint received a query")
			}
		}
		return
	}
	must(err)
	defer secure.Close()
	state := secure.ConnectionState()
	if state.NegotiatedProtocol != alpn || (port != 443 && state.ServerName != "resolver.example") {
		log.Fatalf("unexpected TLS negotiation %q %q", state.NegotiatedProtocol, state.ServerName)
	}
	if port == 853 {
		framed(secure, "proxy.example.", 21)
		return
	}
	r, err := http.ReadRequest(bufio.NewReader(secure))
	must(err)
	host, path := fmt.Sprintf("resolver.example:%d", port), "/test/query"
	if port == 443 {
		host, path = "192.0.2.53", "/dns-query"
	}
	if r.Method != "POST" || r.Host != host || r.RequestURI != path || r.Header.Get("Accept") != "application/dns-message" || r.Header.Get("Content-Type") != "application/dns-message" || r.ContentLength < 12 || r.ContentLength > 65535 {
		log.Fatalf("bad DoH request %q %q %v", r.Host, r.RequestURI, r.Header)
	}
	body, err := io.ReadAll(r.Body)
	must(err)
	if binary.BigEndian.Uint16(body) != 0 {
		log.Fatal("unexpected client DNS ID in tunnel")
	}
	data := answer(body, "proxy.example.", 22)
	var wrongID chan struct{}
	if port == 8451 {
		wrongID = make(chan struct{})
		select {
		case races <- wrongID:
		case <-time.After(3 * time.Second):
			log.Fatal("missing concurrent valid DNS query")
		}
	}
	switch port {
	case 8443:
		_, err = fmt.Fprintf(secure, "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n%s\r\n%x\r\n%s\r\n0\r\n\r\n", data[:2], len(data)-2, data[2:])
	case 8444:
		_, err = io.WriteString(secure, "HTTP/1.1 302 Found\r\nLocation: https://192.0.2.53/dns-query\r\nContent-Length: 0\r\n\r\n")
	case 8448, 8449:
		policy := "public, max-age=30"
		if port == 8449 {
			policy = "max-age=30, no-store"
		}
		_, err = fmt.Fprintf(secure, "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nAge: 13\r\nCache-Control: %s\r\nContent-Length: %d\r\n\r\n%s", policy, len(data), data)
	default:
		if port == 8445 || port == 8451 {
			data[1] ^= 1
		} else if port == 8450 {
			deadline := time.After(3 * time.Second)
			select {
			case wrongID = <-races:
			case <-deadline:
				log.Fatal("the other DNS endpoint was not queried concurrently")
			}
			select {
			case <-wrongID:
			case <-deadline:
				log.Fatal("wrong-ID connection remained open")
			}
			data = answer(body, "proxy.example.", 23)
		}
		_, err = fmt.Fprintf(secure, "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: %d\r\n\r\n%s", len(data), data)
	}
	must(err)
	if port == 8451 {
		var extra [1]byte
		if n, err := secure.Read(extra[:]); n != 0 || err == nil {
			log.Fatal("unexpected data after wrong DNS ID")
		}
		close(wrongID)
	}
}
