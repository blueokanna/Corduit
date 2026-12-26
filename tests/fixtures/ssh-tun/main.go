// Loopback-only tun@openssh.com peer. It terminates SSH with x/crypto and
// checks the IP packets in user space, without a TUN device or forwarding.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"time"

	"golang.org/x/crypto/ssh"
)

var be = binary.BigEndian

func checksum(sum uint32, data []byte) uint16 {
	for len(data) >= 2 {
		sum += uint32(be.Uint16(data))
		data = data[2:]
	}
	if len(data) != 0 {
		sum += uint32(data[0]) << 8
	}
	for sum > 65535 {
		sum = (sum >> 16) + (sum & 65535)
	}
	return ^uint16(sum)
}

func echo(ch ssh.Channel, v6 bool) error {
	var frame [1504]byte
	if _, err := io.ReadFull(ch, frame[:4]); err != nil {
		return err
	}
	family, header, width := uint32(2), 20, 4
	src, dst := net.ParseIP("10.75.0.2").To4(), net.ParseIP("10.75.0.1").To4()
	if v6 {
		family, header, width = 24, 40, 16
		src, dst = net.ParseIP("fd75::2"), net.ParseIP("fd75::1")
	}
	if be.Uint32(frame[:]) != family {
		return errors.New("wrong OpenSSH address family")
	}
	ip := frame[4:]
	if _, err := io.ReadFull(ch, ip[:header]); err != nil {
		return err
	}
	size := int(be.Uint16(ip[2:])) - header
	if v6 {
		if ip[0]>>4 != 6 || ip[6] != 17 {
			return errors.New("expected IPv6 UDP")
		}
		size = int(be.Uint16(ip[4:]))
	} else if ip[0] != 0x45 || ip[9] != 17 || checksum(0, ip[:header]) != 0 {
		return errors.New("invalid IPv4 UDP header")
	}
	addresses := ip[header-2*width : header]
	if !bytes.Equal(addresses[:width], src) || !bytes.Equal(addresses[width:], dst) || size < 8 || size > len(ip)-header {
		return errors.New("unexpected tunnel addresses or packet length")
	}
	udp := ip[header : header+size]
	if _, err := io.ReadFull(ch, udp); err != nil {
		return err
	}
	pseudo := uint32(^checksum(0, addresses)) + 17
	if int(be.Uint16(udp[4:])) != size || be.Uint16(udp[2:]) != 5353 || checksum(pseudo+uint32(size), udp) != 0 {
		return errors.New("invalid UDP length, destination port or checksum")
	}
	// Swapping the address and port pairs preserves both checksums.
	copy(addresses, dst)
	copy(addresses[width:], src)
	udp[0], udp[1], udp[2], udp[3] = udp[2], udp[3], udp[0], udp[1]
	if _, err := ch.Write(frame[:4+header+size]); err != nil {
		return err
	}
	// Send a second, shorter datagram in a separate CHANNEL_DATA message.
	udp = ip[header : header+14]
	copy(udp[8:], "second")
	be.PutUint16(udp[4:], 14)
	be.PutUint16(udp[6:], 0)
	check := checksum(pseudo+14, udp)
	if check == 0 {
		check = 65535
	}
	be.PutUint16(udp[6:], check)
	if v6 {
		be.PutUint16(ip[4:], 14)
	} else {
		be.PutUint16(ip[2:], 34)
		be.PutUint16(ip[10:], 0)
		be.PutUint16(ip[10:], checksum(0, ip[:header]))
	}
	_, err := ch.Write(frame[:4+header+14])
	return err
}

func serve() error {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		return err
	}
	cfg := &ssh.ServerConfig{PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		if meta.User() != "tester" || string(password) != "tunnel-test" {
			return nil, errors.New("unexpected credentials")
		}
		return nil, nil
	}}
	cfg.AddHostKey(signer)
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer listener.Close()
	listener.SetDeadline(time.Now().Add(15 * time.Second))
	fmt.Println(listener.Addr().(*net.TCPAddr).Port, ssh.FingerprintSHA256(signer.PublicKey()))
	socket, err := listener.AcceptTCP()
	if err != nil {
		return err
	}
	defer socket.Close()
	socket.SetDeadline(time.Now().Add(60 * time.Second))
	conn, channels, requests, err := ssh.NewServerConn(socket, cfg)
	if err != nil {
		return err
	}
	defer conn.Close()
	go ssh.DiscardRequests(requests)
	open, ok := <-channels
	if !ok || open.ChannelType() != "tun@openssh.com" || !bytes.Equal(open.ExtraData(), []byte{0, 0, 0, 1, 0, 0, 0, 75}) {
		return errors.New("expected point-to-point tunnel on unit 75")
	}
	ch, requests, err := open.Accept()
	if err != nil {
		return err
	}
	go ssh.DiscardRequests(requests)
	for _, v6 := range []bool{false, true} {
		for i := 0; i < 820; i++ {
			if err := echo(ch, v6); err != nil {
				return fmt.Errorf("IPv6=%t packet %d: %w", v6, i, err)
			}
		}
	}
	// Wait for the client to consume the last pair and disconnect.
	var last [1]byte
	if n, err := ch.Read(last[:]); n != 0 || err == nil {
		return errors.New("extra tunnel data")
	}
	return nil
}

func main() {
	if err := serve(); err != nil {
		log.Fatal(err)
	}
}
