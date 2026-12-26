// Loopback CSTP and GPST peer. Inner listeners are on a private gVisor stack.
// No system routes, privileged interface, external login or forwarding.
package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"golang.org/x/net/dns/dnsmessage"
)

const mtu = 1340

// Deliberately put a denied address first, including when every A answer
// is denied and the client must continue with AAAA on the same link.
func resolve(socket net.PacketConn) {
	var buf [mtu]byte
	for {
		n, peer, err := socket.ReadFrom(buf[:])
		if err != nil {
			return
		}
		var msg dnsmessage.Message
		if msg.Unpack(buf[:n]) != nil || len(msg.Questions) != 1 || msg.Response {
			log.Fatal("unexpected DNS packet")
		}
		q := msg.Questions[0]
		msg.Response = true
		msg.RecursionAvailable = true
		h := dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: dnsmessage.ClassINET, TTL: 60}
		switch q.Type {
		case dnsmessage.TypeA:
			msg.Answers = append(msg.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AResource{A: [4]byte{10, 75, 0, 9}}})
			if q.Name.String() == "mixed.invalid." {
				msg.Answers = append(msg.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AResource{A: [4]byte{10, 75, 0, 1}}})
			} else if q.Name.String() != "ipv6.invalid." {
				log.Fatal("unexpected A query")
			}
		case dnsmessage.TypeAAAA:
			if q.Name.String() != "ipv6.invalid." {
				log.Fatal("unexpected AAAA query")
			}
			for _, addr := range []string{"fd75::9", "fd75::1"} {
				msg.Answers = append(msg.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr(addr).As16()}})
			}
		default:
			log.Fatal("unexpected DNS record type")
		}
		wire, err := msg.Pack()
		if err != nil {
			log.Fatal(err)
		}
		if _, err = socket.WriteTo(wire, peer); err != nil {
			log.Fatal(err)
		}
	}
}

func serve(version uint16, gpst bool) error {
	cert, err := tls.LoadX509KeyPair("cert.pem", "key.pem")
	if err != nil {
		return err
	}
	addresses := []netip.Addr{netip.MustParseAddr("10.75.0.1"), netip.MustParseAddr("fd75::1")}
	dev, stack, err := netstack.CreateNetTUN(addresses, nil, mtu)
	if err != nil {
		return err
	}
	dns, err := stack.ListenUDPAddrPort(netip.AddrPortFrom(addresses[0], 53))
	if err != nil {
		return err
	}
	go resolve(dns)
	for _, ip := range addresses {
		listener, err := stack.ListenTCPAddrPort(netip.AddrPortFrom(ip, 8080))
		if err != nil {
			return err
		}
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				go func() {
					defer conn.Close()
					io.Copy(conn, conn)
				}()
			}
		}()
		udp, err := stack.ListenUDPAddrPort(netip.AddrPortFrom(ip, 8081))
		if err != nil {
			return err
		}
		go func() {
			var b [mtu]byte
			for {
				n, peer, err := udp.ReadFrom(b[:])
				if err != nil {
					return
				}
				if _, err = udp.WriteTo(b[:n], peer); err != nil {
					log.Fatal(err)
				}
				if _, err = udp.WriteTo([]byte("extra"), peer); err != nil {
					log.Fatal(err)
				}
			}
		}()
	}
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer ln.Close()
	ln.SetDeadline(time.Now().Add(15 * time.Second))
	port := ln.Addr().(*net.TCPAddr).Port
	fmt.Println(port)
	config := &tls.Config{MinVersion: version, MaxVersion: version,
		NextProtos: []string{"http/1.1"}, Certificates: []tls.Certificate{cert}, DynamicRecordSizingDisabled: true}
	if gpst {
		return serveGlobalProtect(ln, config, dev)
	}
	raw, err := ln.AcceptTCP()
	if err != nil {
		return err
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(30 * time.Second))
	conn := tls.Server(raw, config)
	if err := conn.Handshake(); err != nil {
		return fmt.Errorf("handshake: %w", err)
	}
	state := conn.ConnectionState()
	reader := bufio.NewReader(conn)
	req, err := http.ReadRequest(reader)
	if err != nil {
		return fmt.Errorf("CONNECT (%s): %w", tls.CipherSuiteName(state.CipherSuite), err)
	}
	if state.ServerName != "localhost" || state.NegotiatedProtocol != "http/1.1" ||
		req.Method != "CONNECT" || req.RequestURI != "/CSCOSSLC/tunnel" || req.Host != fmt.Sprintf("localhost:%d", port) ||
		req.Header.Get("Cookie") != "webvpn=session+private/abc==" || req.Header.Get("X-CSTP-Version") != "1" ||
		req.Header.Get("X-CSTP-Mtu") != "1400" || req.Header.Get("X-CSTP-Address-Type") != "IPv6,IPv4" ||
		req.Header.Get("X-CSTP-Full-IPv6-Capability") != "true" || reader.Buffered() != 0 {
		return errors.New("unexpected TLS or CSTP CONNECT negotiation")
	}
	if _, err = io.WriteString(conn, "HTTP/1.1 200 CONNECTED\r\nX-CSTP-Version: 1\r\nX-CSTP-MTU: 1340\r\n"+
		"X-CSTP-Split-Include: 10.75.0.0/255.255.255.0\r\nX-CSTP-Split-Include-IP6: fd75::/64\r\n"+
		"X-CSTP-Split-Exclude: 10.75.0.9/32\r\nX-CSTP-Split-Exclude-IP6: fd75::9/128\r\nX-CSTP-DNS: 10.75.0.1\r\n"+
		"X-CSTP-Address: 10.75.0.2\r\nX-CSTP-Address-IP6: fd75::2/64\r\nX-CSTP-DPD: 2\r\nX-CSTP-Keepalive: 1\r\n\r\nSTF\x01"); err != nil {
		return err
	}
	if _, err = conn.Write([]byte("\x00\x00\x03\x00STF\x01\x00\x00\x03\x00")); err != nil {
		return err
	}
	go func() {
		frame := make([]byte, mtu+8)
		copy(frame, "STF\x01")
		var sizes [1]int
		for {
			if _, err := dev.Read([][]byte{frame}, sizes[:], 8); err != nil {
				log.Fatal(err)
			}
			binary.BigEndian.PutUint16(frame[4:], uint16(sizes[0]))
			if _, err := conn.Write(frame[:8+sizes[0]]); err != nil {
				return
			}
		}
	}()
	var buf [16384]byte
	var probes, responses, keepalives int
	for {
		// Go reads one application record at a time with a full-size buffer.
		n, err := conn.Read(buf[:])
		if err != nil {
			return fmt.Errorf("CSTP data (%s): %w", tls.CipherSuiteName(state.CipherSuite), err)
		}
		if n < 8 || !bytes.Equal(buf[:4], []byte("STF\x01")) || buf[7] != 0 || int(binary.BigEndian.Uint16(buf[4:])) != n-8 {
			return errors.New("expected a single complete STF frame per TLS record")
		}
		if buf[6] != 0 && n != 8 {
			return errors.New("unexpected control payload")
		}
		switch buf[6] {
		case 0:
			if n <= 8 || n > mtu+8 {
				return errors.New("bad IP packet length")
			}
			if _, err = dev.Write([][]byte{bytes.Clone(buf[8:n])}, 0); err != nil {
				return err
			}
		case 3:
			probes++
			if probes == 2 {
				if responses != 2 || keepalives == 0 {
					return errors.New("missing DPD replies or keepalive")
				}
				_, err = conn.Write([]byte("STF\x01\x00\x00\x09\x00"))
				if err != nil {
					return err
				}
				raw.SetReadDeadline(time.Now().Add(3 * time.Second))
				for {
					_, err = conn.Read(buf[:])
					if err == nil {
						continue
					}
					if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
						return err
					}
					return nil
				}
			}
			if _, err = conn.Write([]byte("STF\x01\x00\x00\x04\x00")); err != nil {
				return err
			}
		case 4:
			responses++
		case 7:
			keepalives++
		default:
			return fmt.Errorf("unknown record type %d", buf[6])
		}
	}
}

func main() {
	versions := map[string]uint16{"1.2": tls.VersionTLS12, "1.3": tls.VersionTLS13}
	if (len(os.Args) != 2 && len(os.Args) != 3) || versions[os.Args[1]] == 0 || (len(os.Args) == 3 && os.Args[2] != "gpst") {
		log.Fatal("expected TLS version 1.2 or 1.3 followed by optional gpst")
	}
	if err := serve(versions[os.Args[1]], len(os.Args) == 3); err != nil {
		log.Fatalf("TLS %s: %v", os.Args[1], err)
	}
}
