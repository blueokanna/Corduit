// Loopback DNS endpoints for testing Surge [Host] and Quantumult X [dns].
// Each accepts one distinct question and has no upstream resolver.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/dns/dnsmessage"
)

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func answer(payload []byte, name string, last byte) []byte {
	var msg dnsmessage.Message
	must(msg.Unpack(payload))
	if msg.Response || !msg.RecursionDesired || len(msg.Questions) != 1 {
		log.Fatal("invalid DNS question")
	}
	q := msg.Questions[0]
	if q.Name.String() != name || q.Type != dnsmessage.TypeA || q.Class != dnsmessage.ClassINET {
		log.Fatalf("unexpected question for %s: %v", name, q)
	}
	if name == "doq.example." && msg.ID != 0 {
		log.Fatal("nonzero DoQ message ID")
	}
	msg.Response, msg.RecursionAvailable = true, true
	msg.Additionals = nil
	msg.Answers = []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 60},
		Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, last}},
	}}
	out, err := msg.Pack()
	must(err)
	return out
}

func framed(stream io.ReadWriter, name string, last byte) {
	var size uint16
	must(binary.Read(stream, binary.BigEndian, &size))
	query := make([]byte, size)
	_, err := io.ReadFull(stream, query)
	must(err)
	if name == "doq.example." {
		if n, err := stream.Read(make([]byte, 1)); n != 0 || err != io.EOF {
			log.Fatal("missing DoQ FIN")
		}
	}
	out := answer(query, name, last)
	buf := binary.BigEndian.AppendUint16(nil, uint16(len(out)))
	_, err = stream.Write(append(buf, out...))
	must(err)
}

func main() {
	time.AfterFunc(30*time.Second, func() { log.Fatal("DNS peer timed out") })
	stdin := bufio.NewReader(os.Stdin)
	line, err := stdin.ReadBytes('\n')
	must(err)
	var input struct{ Cert, Key string }
	must(json.Unmarshal(line, &input))
	cert, err := tls.X509KeyPair([]byte(input.Cert), []byte(input.Key))
	must(err)
	secure := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	if len(os.Args) == 2 && os.Args[1] == "proxy" {
		serveProxy(secure, stdin)
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "quic-proxy" {
		serveQuicProxy(secure, stdin)
		return
	}
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	must(err)
	defer tcp.Close()
	doqTLS := secure.Clone()
	doqTLS.NextProtos = []string{"doq"}
	doq, err := quic.ListenAddr("127.0.0.1:0", doqTLS, nil)
	must(err)
	defer doq.Close()
	race := len(os.Args) == 2 && os.Args[1] == "qx-race"
	dohReady := make(chan struct{})
	doqReady := make(chan struct{})
	go func() {
		ctx := context.Background()
		conn, err := doq.Accept(ctx)
		must(err)
		if conn.ConnectionState().TLS.ServerName != "resolver.example" {
			log.Fatal("incorrect DoQ SNI")
		}
		stream, err := conn.AcceptStream(ctx)
		must(err)
		if race {
			close(doqReady)
			<-dohReady
		}
		framed(stream, "doq.example.", 11)
		must(stream.Close())
	}()
	if race || (len(os.Args) == 2 && os.Args[1] == "qx") {
		host := fmt.Sprintf("resolver.example:%d", tcp.Addr().(*net.TCPAddr).Port)
		doh := &http.Server{TLSConfig: secure, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if (!race && r.ProtoMajor != 2) || r.TLS.ServerName != "resolver.example" || r.Host != host || r.Method != "POST" || r.RequestURI != "/qx/query" || r.Header.Get("Content-Type") != "application/dns-message" || r.Header.Get("Accept") != "application/dns-message" {
				log.Fatalf("unexpected QX DoH request %s %s %s %s", r.Proto, r.Host, r.Method, r.RequestURI)
			}
			query, err := io.ReadAll(io.LimitReader(r.Body, 65536))
			must(err)
			if race {
				// Neither transport can answer until both have received a request.
				var msg dnsmessage.Message
				must(msg.Unpack(query))
				if len(msg.Questions) != 1 || msg.Questions[0].Name.String() != "doq.example." || msg.Questions[0].Type != dnsmessage.TypeA {
					log.Fatal("expected the same question over DoH and DoQ")
				}
				close(dohReady)
				<-doqReady
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/dns-message")
			_, err = w.Write(answer(query, "api.doh.example.", 13))
			must(err)
		})}
		go func() {
			if err := doh.ServeTLS(tcp, "", ""); err != http.ErrServerClosed {
				must(err)
			}
		}()
		fmt.Println(tcp.Addr().(*net.TCPAddr).Port, doq.Addr().(*net.UDPAddr).Port)
		_, _ = stdin.ReadByte()
		must(doh.Close())
		return
	}
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	must(err)
	defer udp.Close()
	go func() {
		conn, err := tcp.Accept()
		must(err)
		defer conn.Close()
		framed(conn, "tcp.example.", 10)
	}()
	server := &http3.Server{TLSConfig: secure, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 3 || r.TLS.ServerName != "resolver.example" || r.Method != "POST" || r.RequestURI != "/test/query" || r.Header.Get("Content-Type") != "application/dns-message" {
			log.Fatalf("unexpected DoH3 request %s %s %s", r.Proto, r.Method, r.RequestURI)
		}
		query, err := io.ReadAll(io.LimitReader(r.Body, 65536))
		must(err)
		w.Header().Set("Content-Type", "application/dns-message")
		_, err = w.Write(answer(query, "h3.example.", 12))
		must(err)
	})}
	go func() {
		if err := server.Serve(udp); err != http.ErrServerClosed {
			must(err)
		}
	}()
	fmt.Println(tcp.Addr().(*net.TCPAddr).Port, doq.Addr().(*net.UDPAddr).Port, udp.LocalAddr().(*net.UDPAddr).Port)
	_, _ = stdin.ReadByte()
}
