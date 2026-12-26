package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

func serveGlobalProtect(ln *net.TCPListener, config *tls.Config, dev tun.Device) error {
	accept := func() (*tls.Conn, *http.Request, error) {
		raw, err := ln.AcceptTCP()
		if err != nil {
			return nil, nil, err
		}
		raw.SetDeadline(time.Now().Add(35 * time.Second))
		conn := tls.Server(raw, config)
		reader := bufio.NewReader(conn)
		req, err := http.ReadRequest(reader)
		if err != nil {
			raw.Close()
			return nil, nil, err
		}
		state := conn.ConnectionState()
		if state.ServerName != "localhost" || state.NegotiatedProtocol != "http/1.1" || req.Header.Get("Cookie") != "" {
			raw.Close()
			return nil, nil, errors.New("unexpected GlobalProtect TLS or cookie header")
		}
		return conn, req, nil
	}
	conn, req, err := accept()
	if err != nil {
		return err
	}
	defer conn.Close()
	if req.Method != "POST" || req.RequestURI != "/ssl-vpn/getconfig.esp" || req.Host != fmt.Sprintf("localhost:%d", ln.Addr().(*net.TCPAddr).Port) || req.ParseForm() != nil ||
		req.PostForm.Get("client-type") != "1" || req.PostForm.Get("protocol-version") != "p1" || req.PostForm.Get("user") != `test\a+b&c` ||
		req.PostForm.Get("authcookie") != "session+private/abc==" || req.PostForm.Get("domain") != "a&b" || req.PostForm.Get("portal") != "employee" || req.PostForm.Get("computer") != "test host" {
		return errors.New("invalid GlobalProtect configuration request")
	}
	const body = `<response status="success"><need-tunnel>yes</need-tunnel>
		<ip-address>10.75.0.2</ip-address><ip-address-v6>fd75::2/64</ip-address-v6>
		<mtu>1340</mtu><lifetime>120</lifetime><dns><member>10.75.0.1</member></dns>
		<access-routes><member>10.75.0.0/24</member></access-routes>
		<access-routes-v6><member>fd75::/64</member></access-routes-v6>
		<exclude-access-routes><member>10.75.0.9/32</member></exclude-access-routes>
		<exclude-access-routes-v6><member>fd75::9/128</member></exclude-access-routes-v6>
		<ssl-tunnel-url>/custom/tunnel.sslvpn</ssl-tunnel-url></response>`
	if config.MaxVersion == tls.VersionTLS13 {
		_, err = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n\r\n", len(body), body)
	} else {
		_, err = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	}
	if err != nil {
		return err
	}
	conn.Close()
	conn, req, err = accept()
	if err != nil {
		return err
	}
	defer conn.Close()
	if req.Method != "GET" || req.RequestURI != "/custom/tunnel.sslvpn?user=test%5Ca%2Bb%26c&authcookie=session%2Bprivate%2Fabc%3D%3D" {
		return errors.New("unexpected GlobalProtect GET or leaked login fields")
	}
	var ping [16]byte
	copy(ping[:], "\x1a\x2b\x3c\x4d")
	if _, err := io.WriteString(conn, "START_"); err != nil {
		return err
	}
	if _, err := conn.Write(append([]byte("TUNNEL"), ping[:]...)); err != nil {
		return err
	}
	go func() {
		frame := make([]byte, mtu+16)
		copy(frame, ping[:])
		frame[8] = 1
		var sizes [1]int
		for {
			if _, err := dev.Read([][]byte{frame}, sizes[:], 16); err != nil {
				return
			}
			family := uint16(0x0800)
			if frame[16]>>4 == 6 {
				family = 0x86dd
			}
			binary.BigEndian.PutUint16(frame[4:], family)
			binary.BigEndian.PutUint16(frame[6:], uint16(sizes[0]))
			if _, err := conn.Write(frame[:16+sizes[0]]); err != nil {
				return
			}
		}
	}()
	var buf [16384]byte
	for {
		n, err := conn.Read(buf[:])
		if err != nil {
			return err
		}
		if bytes.Equal(buf[:n], ping[:]) {
			_, err = conn.Write(ping[:])
			return err
		}
		if n < 36 || n > mtu+16 || !bytes.Equal(buf[:4], ping[:4]) || binary.LittleEndian.Uint64(buf[8:16]) != 1 || int(binary.BigEndian.Uint16(buf[6:])) != n-16 {
			return errors.New("bad GPST frame header")
		}
		family := binary.BigEndian.Uint16(buf[4:])
		if !(family == 0x0800 && buf[16]>>4 == 4 || family == 0x86dd && buf[16]>>4 == 6) {
			return errors.New("wrong GPST EtherType")
		}
		if _, err = dev.Write([][]byte{bytes.Clone(buf[16:n])}, 0); err != nil {
			return err
		}
	}
}
