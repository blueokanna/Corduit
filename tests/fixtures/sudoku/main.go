// Loopback-only interoperability fixture. No forwarding to external destinations.
package main

import (
	"bufio"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SUDOKU-ASCII/sudoku/internal/config"
	"github.com/SUDOKU-ASCII/sudoku/internal/tunnel"
	"github.com/SUDOKU-ASCII/sudoku/pkg/crypto"
	"github.com/SUDOKU-ASCII/sudoku/pkg/obfs/httpmask"
	"github.com/SUDOKU-ASCII/sudoku/pkg/obfs/sudoku"
)

// Preserve the header for the upstream handshake after inspecting the wire.
type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func main() {
	// Keep library initialization logs separate from the ready message.
	ready := os.Stdout
	os.Stdout = os.Stderr
	key, err := crypto.GenerateMasterKey()
	must(err)
	private, err := crypto.SplitPrivateKey(key.Private)
	must(err)
	uplink, downlink, explicit := strings.Cut(os.Args[3], "/")
	if !explicit {
		uplink, downlink = "classic", os.Args[3]
	}
	packedUplink := uplink == "packed-up"
	if !packedUplink && uplink != "classic" && uplink != "classic-0" && uplink != "classic-100" {
		log.Fatal("invalid uplink mode")
	}
	if downlink != "packed" && downlink != "pure" {
		log.Fatal("invalid downlink mode")
	}
	cfg := &config.Config{Key: crypto.EncodePoint(key.Public), AEAD: os.Args[1], EnablePureDownlink: downlink == "pure"}
	var tables []*sudoku.Table
	for _, pattern := range strings.Split(os.Args[4], ",") {
		table, err := sudoku.NewTableWithCustom(cfg.Key, os.Args[2], pattern)
		must(err)
		tables = append(tables, table)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	must(err)
	defer listener.Close()
	legacy := len(os.Args) > 5 && os.Args[5] == "legacy"
	wss := len(os.Args) > 5 && os.Args[5] == "wss"
	ws := wss || len(os.Args) > 5 && os.Args[5] == "ws"
	transport := ""
	if len(os.Args) > 5 {
		transport = strings.TrimSuffix(os.Args[5], "-tls")
	}
	h2 := strings.HasSuffix(transport, "-h2")
	transport = strings.TrimSuffix(transport, "-h2")
	stream := transport == "stream-one"
	split := transport == "stream" || transport == "poll" || transport == "auto" || transport == "auto-fallback" || transport == "auto-pull-fallback"
	secure := wss || len(os.Args) > 5 && strings.HasSuffix(os.Args[5], "-tls")
	var acceptor *tls.Config
	if secure {
		pair, err := tls.LoadX509KeyPair(filepath.Join(os.Args[6], "cert.pem"), filepath.Join(os.Args[6], "key.pem"))
		must(err)
		acceptor = &tls.Config{Certificates: []tls.Certificate{pair}, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12}
	}
	var upgrade *httpmask.TunnelServer
	authority := fmt.Sprintf("corduit.test:%d", listener.Addr().(*net.TCPAddr).Port)
	if len(os.Args) > 5 && (os.Args[5] == "link" || legacy || ws || stream || split) {
		client := &config.Config{
			Mode: "client", Name: "sdk", ServerAddress: listener.Addr().String(), Key: private,
			ASCII: os.Args[2], AEAD: cfg.AEAD, EnablePureDownlink: cfg.EnablePureDownlink,
			HTTPMask: config.HTTPMaskConfig{Disable: true},
		}
		if legacy {
			client.HTTPMask = config.HTTPMaskConfig{Mode: "legacy", PathRoot: "corduit_1"}
		}
		if ws || stream || split {
			// An explicit override port takes priority over the server port.
			mode := "ws"
			if stream {
				mode = "stream"
			} else if split {
				mode, _, _ = strings.Cut(transport, "-")
			}
			client.ServerAddress = "127.0.0.1:1"
			client.HTTPMask = config.HTTPMaskConfig{Mode: mode, Host: authority, TLS: secure, PathRoot: "corduit_1"}
			if strings.HasSuffix(transport, "-fallback") {
				mode = "poll"
			}
			upgrade = httpmask.NewTunnelServer(httpmask.TunnelServerOptions{Mode: mode, AuthKey: cfg.Key, PathRoot: "corduit_1"})
		}
		if strings.Contains(os.Args[4], ",") {
			client.CustomTables = strings.Split(os.Args[4], ",")
		} else {
			client.CustomTable = os.Args[4]
		}
		link, err := config.BuildShortLinkFromConfig(client, "")
		must(err)
		fmt.Fprintln(ready, link)
	} else {
		fmt.Fprintln(ready, listener.Addr().(*net.TCPAddr).Port, private)
	}
	commands := []byte{tunnel.KIPTypeOpenTCP, tunnel.KIPTypeStartUoT, tunnel.KIPTypeStartUoT}
	var httpSessions *sessionPeer
	if ws {
		// The first attempt must fail in HTTPMask, before KIP is available.
		commands = append([]byte{0, tunnel.KIPTypeOpenTCP, tunnel.KIPTypeOpenTCP}, commands...)
	} else if stream {
		commands = append([]byte{tunnel.KIPTypeOpenTCP}, commands...)
	} else if split {
		commands = append([]byte{tunnel.KIPTypeOpenTCP, tunnel.KIPTypeOpenTCP}, commands...)
		if h2 {
			httpSessions = newH2Peer(listener, acceptor, upgrade, authority, transport)
		} else {
			httpSessions = newSessionPeer(listener, acceptor, upgrade, authority, transport)
		}
	}
	for session, kind := range commands {
		var raw net.Conn
		if split {
			select {
			case raw = <-httpSessions.accepted:
			case <-time.After(15 * time.Second):
				log.Fatal("missing HTTPMask session")
			}
		} else {
			must(listener.(*net.TCPListener).SetDeadline(time.Now().Add(15 * time.Second)))
			raw, err = listener.Accept()
			must(err)
			raw = secureConn(raw, acceptor)
		}
		if legacy || ws || stream {
			reader := bufio.NewReader(raw)
			prefix := "GET /corduit_1/ HTTP/1.1\r\nHost: " + listener.Addr().String() + "\r\n"
			if ws {
				prefix = "GET /corduit_1/ws HTTP/1.1\r\nHost: " + authority + "\r\n"
			} else if stream {
				prefix = "POST /corduit_1/api/v1/upload HTTP/1.1\r\nHost: " + authority + "\r\n"
			}
			wire, err := reader.Peek(len(prefix))
			must(err)
			if string(wire) != prefix {
				log.Fatal("unexpected HTTP method, path or authority")
			}
			raw = &bufferedConn{Conn: raw, reader: reader}
		}
		if ws || stream {
			result, upgraded, err := upgrade.HandleConn(raw)
			must(err)
			if kind == 0 {
				if result != httpmask.HandleDone || upgraded != nil {
					log.Fatal("HTTPMask accepted an unrelated credential")
				}
				raw.Close()
				continue
			}
			if result != httpmask.HandleStartTunnel || upgraded == nil {
				log.Fatal("HTTPMask handshake rejected")
			}
			raw = upgraded
		}
		if uplink == "classic-0" || uplink == "classic-100" {
			// Inspect all 74 KIP hello bytes and 30 bytes of authenticated
			// framing, then let the upstream server consume the same bytes.
			width := 4
			if uplink == "classic-100" {
				width = 9
			}
			must(raw.SetReadDeadline(time.Now().Add(5 * time.Second)))
			reader := bufio.NewReader(raw)
			wire, err := reader.Peek(104 * width)
			must(err)
			for i, b := range wire {
				slot := i % width
				padding := width == 9 && (slot == 0 || slot%2 == 1)
				if padding != (b >= 32 && b < 64) || !padding && b != '\n' && (b < 64 || b >= 127) {
					log.Fatalf("invalid ASCII clue or padding at byte %d", i)
				}
			}
			must(raw.SetReadDeadline(time.Time{}))
			raw = &bufferedConn{Conn: raw, reader: reader}
		}
		conn, meta, err := tunnel.ServerHandshake(raw, cfg, tables)
		must(err)
		if meta.UplinkPacked != packedUplink {
			log.Fatal("unexpected Sudoku uplink encoding")
		}
		must(conn.SetDeadline(time.Now().Add(15 * time.Second)))
		msg, err := tunnel.ReadKIPMessage(conn)
		must(err)
		if msg.Type != kind {
			log.Fatal("wrong command")
		}
		if kind == tunnel.KIPTypeOpenTCP && hex.EncodeToString(msg.Payload) != "01010203041f90" {
			log.Fatal("wrong target")
		}
		if kind == tunnel.KIPTypeStartUoT && len(msg.Payload) != 0 {
			log.Fatal("unexpected UoT payload")
		}
		if (ws && (session == 2 || session == 3)) || (split && (session == 1 || session == 2)) || (stream && session == 1) {
			// Emulate a second hop inside the authenticated tunnel. Do not
			// connect to either the KIP address or the CONNECT destination.
			const request = "CONNECT origin.invalid:443 HTTP/1.1\r\nHost: origin.invalid:443\r\nProxy-Connection: keep-alive\r\n\r\n"
			var wire [len(request)]byte
			_, err = io.ReadFull(conn, wire[:])
			must(err)
			if string(wire[:]) != request {
				log.Fatal("wrong CONNECT request")
			}
			if (ws && session == 2) || (split && session == 1) {
				fmt.Fprintln(ready, "pending")
				if n, err := conn.Read(wire[:1]); n != 0 || err == nil || os.IsTimeout(err) {
					log.Fatal("pending CONNECT did not close")
				}
			} else {
				_, err = io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\nready")
				must(err)
				_, err = io.CopyN(conn, conn, 5)
				must(err)
			}
		} else if kind == tunnel.KIPTypeOpenTCP && ws {
			// WebSocket Close ends both directions. Echo before sending Close.
			_, err = io.CopyN(conn, conn, 65534)
			must(err)
		} else if kind == tunnel.KIPTypeOpenTCP {
			_, err = io.Copy(conn, conn)
			must(err)
		} else if session == len(commands)-1 {
			// One persistent IPv6 association with multiple replies per request.
			writer := tunnel.NewUoTWriter(conn, func(err error) { log.Fatal(err) })
			// A 23-byte addressed header leaves 16,361 bytes in the first
			// record. Check both sides of the split and the IPv6 UDP limit.
			for i, size := range []int{0, 1, 255, 16360, 16361, 16362, 16384, 60000, 65527} {
				addr, packet, err := tunnel.ReadUoTDatagram(conn)
				must(err)
				if addr != "[2001:db8::1]:5353" || len(packet) != size {
					log.Fatalf("IPv6 datagram %d: got %s, %d bytes, want %d bytes", i, addr, len(packet), size)
				}
				must(writer.WriteDatagram(addr, packet))
				must(writer.WriteDatagram(addr, []byte{byte(i)}))
			}
			_, err = io.Copy(io.Discard, conn)
			must(err)
			writer.Close()
		} else {
			addr, packet, err := tunnel.ReadUoTDatagram(conn)
			must(err)
			if addr != "peer.example:5353" {
				log.Fatal("wrong datagram address")
			}
			writer := tunnel.NewUoTWriter(conn, func(err error) { log.Fatal(err) })
			must(writer.WriteDatagram(addr, packet))
			_, err = io.Copy(io.Discard, conn)
			must(err)
			writer.Close()
		}
		conn.Close()
	}
	if split {
		httpSessions.verify()
	}
}
