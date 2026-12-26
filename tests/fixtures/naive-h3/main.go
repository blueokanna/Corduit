// Loopback HTTP/3 CONNECT peer. Never dial the requested authority.
package main

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/quic-go/quic-go/http3"
)

func tunnel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect || r.ProtoMajor != 3 || r.Host != "origin.invalid:443" ||
		r.Header.Get("Proxy-Authorization") != "Basic dTpw" || r.Header.Get("Padding") == "" ||
		r.Header.Get("Padding-Type-Request") != "1, 0" {
		log.Fatal("unexpected CONNECT")
	}
	switch mode := r.Header.Get("X-Extra"); mode {
	case "records", "short-header", "short-data", "short-padding":
		records(w, r, mode)
		return
	case "verified":
	default:
		log.Fatal("unexpected CONNECT marker")
	}
	w.WriteHeader(http.StatusEarlyHints)
	fmt.Println("pending")
	// Flush would commit a final 200. Keep both halves open until the client
	// closes the connection or the fixture's watchdog expires.
	<-r.Context().Done()
}

func records(w http.ResponseWriter, r *http.Request, mode string) {
	w.Header().Set("Padding-Type-Reply", "1")
	w.WriteHeader(http.StatusOK)
	flush := w.(http.Flusher).Flush
	flush()
	// Verify all eight client records and the switch to unframed bytes.
	for n := 1; n <= 8; n++ {
		var header [3]byte
		if _, err := io.ReadFull(r.Body, header[:]); err != nil || int(binary.BigEndian.Uint16(header[:2])) != n {
			log.Fatalf("record %d header %x: %v", n, header, err)
		}
		data := make([]byte, n+int(header[2]))
		if _, err := io.ReadFull(r.Body, data); err != nil || !bytes.Equal(data[:n], bytes.Repeat([]byte{byte(n)}, n)) {
			log.Fatalf("record %d data: %v", n, err)
		}
	}
	tail, err := io.ReadAll(io.LimitReader(r.Body, 16))
	if err != nil || string(tail) != "plain-upload" {
		log.Fatalf("unframed upload %q: %v", tail, err)
	}
	write := func(b []byte) {
		if _, err := w.Write(b); err != nil {
			log.Fatal(err)
		}
		flush()
	}
	switch mode {
	case "short-header":
		write([]byte{0, 3})
	case "short-data":
		write([]byte{0, 3, 2, 'a'})
	case "short-padding":
		write([]byte{0, 3, 2, 'a', 'b', 'c', 0xff})
	case "records":
		var wire []byte
		for i, n := range []int{1, 0, 259, 0, 4097, 65535, 3, 9} {
			pad := []int{0, 255, 1, 31, 63, 126, 127, 255}[i]
			wire = binary.BigEndian.AppendUint16(wire, uint16(n))
			wire = append(wire, byte(pad))
			for j := 0; j < n; j++ {
				wire = append(wire, byte(29*i+7*j))
			}
			wire = append(wire, bytes.Repeat([]byte{0xee}, pad)...)
		}
		wire = append(wire, "\x00\x00\x03plain-download"...)
		// Split the first record header and later records across DATA frames.
		for _, n := range []int{1, 1, 5, 269, 4096, 8191, 16384} {
			write(wire[:n])
			wire = wire[n:]
		}
		write(wire)
	}
}

func main() {
	time.AfterFunc(20*time.Second, func() { log.Fatal("peer timeout") })
	cert, err := tls.LoadX509KeyPair("cert.pem", "key.pem")
	if err != nil {
		log.Fatal(err)
	}
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	defer socket.Close()
	server := http3.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
		Handler:   http.HandlerFunc(tunnel),
	}
	fmt.Fprintln(os.Stdout, socket.LocalAddr())
	log.Fatal(server.Serve(socket))
}
