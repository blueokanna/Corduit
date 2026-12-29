// A loopback implementation of the private mesh ICE and contact exchange.
// Build with the existing pinned x/crypto dependency of the ssh-tun fixture.
package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/nacl/secretbox"
)

var be = binary.BigEndian

func must[T any](value T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return value
}

func node(text string) []byte {
	key := must(hex.DecodeString(strings.TrimPrefix(text, "nodekey:")))
	if len(key) != 32 {
		log.Fatal("invalid node key")
	}
	return key
}

func local(text string) netip.AddrPort {
	addr := must(netip.ParseAddrPort(text))
	if !addr.Addr().IsLoopback() || !addr.Addr().Is4() || addr.Port() == 0 {
		log.Fatal("expected an IPv4 loopback endpoint")
	}
	return addr
}

type direction struct {
	ice, contacts [32]byte
	src, dst      []byte
}

func credentials(shared, src, dst []byte) direction {
	derive := func(label string) [32]byte {
		h := hmac.New(sha256.New, shared)
		h.Write([]byte(label))
		h.Write(src)
		h.Write(dst)
		return [32]byte(h.Sum(nil))
	}
	return direction{derive("Corduit mesh ICE v1"), derive("Corduit mesh contacts v1"), src, dst}
}

func attribute(msg []byte, kind uint16, data []byte) []byte {
	msg = be.AppendUint16(msg, kind)
	msg = be.AppendUint16(msg, uint16(len(data)))
	msg = append(msg, data...)
	for len(msg)%4 != 0 {
		msg = append(msg, 0)
	}
	return msg
}

// Encode the expected byte sequence independently, including the two distinct
// STUN lengths used by MESSAGE-INTEGRITY and FINGERPRINT.
func (d *direction) binding(tx []byte, mapped netip.AddrPort) []byte {
	const cookie = 0x2112a442
	msg := append([]byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42}, tx...)
	if mapped.IsValid() {
		msg[0] = 1
		ip := mapped.Addr().As4()
		xor := be.AppendUint16([]byte{0, 1}, mapped.Port()^(cookie>>16))
		msg = attribute(msg, 0x20, be.AppendUint32(xor, be.Uint32(ip[:])^cookie))
	} else {
		name := fmt.Sprintf("%x:%x", d.dst[:8], d.src[:8])
		msg = attribute(msg, 6, []byte(name))
		msg = attribute(msg, 0x24, be.AppendUint32(nil, 1862270975))
		if bytes.Compare(d.src, d.dst) > 0 {
			msg = attribute(msg, 0x802a, d.src[:8])
			msg = attribute(msg, 0x25, nil)
		} else {
			msg = attribute(msg, 0x8029, d.src[:8])
		}
	}
	be.PutUint16(msg[2:], uint16(len(msg)+24-20))
	mac := hmac.New(sha1.New, d.ice[:])
	mac.Write(msg)
	msg = attribute(msg, 8, mac.Sum(nil))
	be.PutUint16(msg[2:], uint16(len(msg)+8-20))
	return attribute(msg, 0x8028, be.AppendUint32(nil, crc32.ChecksumIEEE(msg)^0x5354554e))
}

func (d *direction) find(target, id []byte) []byte {
	var nonce [24]byte
	rand.Read(nonce[:])
	plain := be.AppendUint64(nil, uint64(time.Now().UnixMicro()))
	plain = append(plain, target...)
	plain = append(plain, 0, 0) // Find, zero hops
	plain = append(plain, id...)
	packet := append([]byte("CM\x02\x00"), d.src...)
	return secretbox.Seal(append(packet, nonce[:]...), plain, &nonce, &d.contacts)
}

func (d *direction) checkFound(packet, target, id []byte, endpoint netip.AddrPort) {
	if len(packet) != 176 || string(packet[:4]) != "CM\x02\x00" || !bytes.Equal(packet[4:36], d.src) {
		log.Fatal("unexpected contact envelope")
	}
	msg, ok := secretbox.Open(nil, packet[60:], (*[24]byte)(packet[36:60]), &d.contacts)
	if !ok || len(msg) != 100 || !bytes.Equal(msg[8:40], target) || msg[40] != 1 || msg[41] != 0 || !bytes.Equal(msg[42:50], id) {
		log.Fatal("invalid authenticated Found reply")
	}
	delta := time.Since(time.UnixMicro(int64(be.Uint64(msg))))
	addr := netip.AddrFrom16([16]byte(msg[82:98])).Unmap()
	if delta < -time.Second || delta > 10*time.Second || !bytes.Equal(msg[50:82], target) || netip.AddrPortFrom(addr, be.Uint16(msg[98:])) != endpoint {
		log.Fatal("incorrect contact or timestamp")
	}
}

func main() {
	if len(os.Args) != 5 {
		log.Fatal("expected local key, address, target key and target address")
	}
	remote, addr := node(os.Args[1]), local(os.Args[2])
	target, endpoint := node(os.Args[3]), local(os.Args[4])
	private := must(ecdh.X25519().GenerateKey(rand.Reader))
	pub := private.PublicKey().Bytes()
	shared := must(private.ECDH(must(ecdh.X25519().NewPublicKey(remote))))
	in, out := credentials(shared, remote, pub), credentials(shared, pub, remote)
	sock := must(net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, net.UDPAddrFromAddrPort(addr)))
	defer sock.Close()
	if err := sock.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		log.Fatal(err)
	}
	self := local(sock.LocalAddr().String())
	fmt.Printf("nodekey:%x %s\n", pub, self)
	read := func() []byte {
		var buf [1500]byte
		return buf[:must(sock.Read(buf[:]))]
	}
	request := read()
	if len(request) < 20 || !hmac.Equal(request, in.binding(request[8:20], netip.AddrPort{})) {
		log.Fatal("wrong ICE check or credentials")
	}
	must(sock.Write(in.binding(request[8:20], addr)))
	var tx [12]byte
	rand.Read(tx[:])
	must(sock.Write(out.binding(tx[:], netip.AddrPort{})))
	if !hmac.Equal(read(), out.binding(tx[:], self)) {
		log.Fatal("wrong reciprocal ICE response")
	}
	// Wait for the harness to verify both neighbours before asking for one.
	var ready [1]byte
	must(io.ReadFull(os.Stdin, ready[:]))
	var id [8]byte
	rand.Read(id[:])
	must(sock.Write(out.find(target, id[:])))
	in.checkFound(read(), target, id[:], endpoint)
}
