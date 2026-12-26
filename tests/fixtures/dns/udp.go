// Serve DNS over QUIC and HTTP/3 inside SOCKS5 UDP associations. The only
// accepted destination is TEST-NET-1. No UDP packet is forwarded off-host.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func serveQuicProxy(secure *tls.Config, control *bufio.Reader) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	must(err)
	defer listener.Close()
	fmt.Println(listener.Addr().(*net.TCPAddr).Port)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go association(conn, secure)
		}
	}()
	_, _ = control.ReadByte()
}

type socksSocket struct {
	net.PacketConn
	peer   net.Addr
	header []byte
}

func (s *socksSocket) ReadFrom(b []byte) (int, net.Addr, error) {
	var buf [8192]byte
	n, addr, err := s.PacketConn.ReadFrom(buf[:])
	if err != nil {
		return 0, nil, err
	}
	if s.peer == nil {
		if n < 1210 || !bytes.Equal(buf[:8], []byte{0, 0, 0, 1, 192, 0, 2, 53}) {
			log.Fatal("invalid QUIC initial or SOCKS destination")
		}
		s.peer, s.header = addr, bytes.Clone(buf[:10])
	}
	if addr.String() != s.peer.String() || n < 10 || !bytes.Equal(s.header, buf[:10]) {
		log.Fatal("SOCKS UDP path changed during a QUIC exchange")
	}
	return copy(b, buf[10:n]), addr, nil
}

func (s *socksSocket) WriteTo(p []byte, addr net.Addr) (int, error) {
	_, err := s.PacketConn.WriteTo(append(bytes.Clone(s.header), p...), addr)
	return len(p), err
}

func association(conn net.Conn, secure *tls.Config) {
	defer conn.Close()
	must(conn.SetDeadline(time.Now().Add(10 * time.Second)))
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
	if request != [10]byte{5, 3, 0, 1} {
		log.Fatal("expected UDP ASSOCIATE")
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	must(err)
	defer pc.Close()
	_, err = conn.Write(binary.BigEndian.AppendUint16([]byte{5, 0, 0, 1, 127, 0, 0, 1}, uint16(pc.LocalAddr().(*net.UDPAddr).Port)))
	must(err)
	go func() { _, _ = io.Copy(io.Discard, conn); pc.Close() }()
	socket := &socksSocket{PacketConn: pc}
	first := make([]byte, 4096)
	n, peer, err := socket.ReadFrom(first)
	if err != nil {
		return
	}
	port := binary.BigEndian.Uint16(socket.header[8:])
	// Replay the first packet to quic-go after selecting its application protocol.
	path := &initialPacket{PacketConn: socket, data: first[:n], peer: peer}
	switch port {
	case 853, 8853, 8854, 8855, 8856:
		tc := secure.Clone()
		tc.NextProtos = []string{"doq"}
		listener, err := quic.Listen(path, tc, nil)
		must(err)
		defer listener.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c, err := listener.Accept(ctx)
		if err != nil {
			return
		}
		if c.ConnectionState().TLS.ServerName != "resolver.example" {
			log.Fatal("invalid DoQ SNI")
		}
		stream, err := c.AcceptStream(ctx)
		if err != nil {
			return
		}
		query, err := io.ReadAll(io.LimitReader(stream, 65538))
		must(err)
		if len(query) < 14 || int(binary.BigEndian.Uint16(query)) != len(query)-2 || binary.BigEndian.Uint16(query[2:]) != 0 {
			log.Fatal("invalid DoQ frame")
		}
		data := answer(query[2:], "doq.example.", 31)
		if port == 8855 {
			data[1] ^= 1
		}
		wire := append(binary.BigEndian.AppendUint16(nil, uint16(len(data))), data...)
		if port == 8853 {
			wire = append(wire, 0)
		}
		if port == 8854 {
			wire = wire[:len(wire)-1]
		}
		_, err = stream.Write(wire)
		must(err)
		if port != 8856 {
			must(stream.Close())
		}
		select {
		case <-ctx.Done():
		case <-c.Context().Done():
		}
	case 443, 8443, 8444, 8445, 8446:
		server := &http3.Server{TLSConfig: secure, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host := "resolver.example"
			if port != 443 {
				host = fmt.Sprintf("%s:%d", host, port)
			}
			if r.ProtoMajor != 3 || r.TLS.ServerName != "resolver.example" || r.Method != "POST" || r.RequestURI != "/test/query" || r.Host != host || r.Header.Get("Content-Type") != "application/dns-message" || r.Header.Get("Accept") != "application/dns-message" {
				log.Fatal("invalid DoH3 request")
			}
			query, err := io.ReadAll(io.LimitReader(r.Body, 65536))
			must(err)
			if len(query) < 12 || int64(len(query)) != r.ContentLength || binary.BigEndian.Uint16(query) != 0 {
				log.Fatal("invalid DoH3 body")
			}
			data := answer(query, "h3.example.", 32)
			w.Header().Set("Age", "13")
			w.Header().Set("Cache-Control", "public, max-age=30")
			w.Header().Set("Content-Type", "application/dns-message")
			switch port {
			case 8443:
				w.Header().Set("Cache-Control", "no-store")
			case 8444:
				http.Redirect(w, r, "https://resolver.example/other", 302)
				return
			case 8445:
				w.Header().Set("Content-Type", "text/plain")
			case 8446:
				data[1] ^= 1
			}
			_, _ = w.Write(data[:2])
			w.(http.Flusher).Flush()
			_, _ = w.Write(data[2:])
		})}
		defer server.Close()
		_ = server.Serve(path)
	default:
		log.Fatalf("unexpected UDP port %d", port)
	}
}

type initialPacket struct {
	net.PacketConn
	data []byte
	peer net.Addr
}

func (p *initialPacket) ReadFrom(buf []byte) (int, net.Addr, error) {
	if p.data != nil {
		n := copy(buf, p.data)
		p.data = nil
		return n, p.peer, nil
	}
	return p.PacketConn.ReadFrom(buf)
}
