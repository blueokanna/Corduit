// Loopback peer backed by the official AmneziaWG device and its userspace TUN.
package main

import (
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
)

var loopback = netip.MustParseAddr("127.0.0.1")

type endpoint struct{ netip.AddrPort }

func (e endpoint) ClearSrc()           {}
func (e endpoint) SrcToString() string { return loopback.String() }
func (e endpoint) SrcIP() netip.Addr   { return loopback }
func (e endpoint) DstToString() string { return e.String() }
func (e endpoint) DstIP() netip.Addr   { return e.Addr() }
func (e endpoint) DstToBytes() []byte {
	bytes, _ := e.MarshalBinary()
	return bytes
}

type localBind struct {
	mu     sync.Mutex
	socket *net.UDPConn
}

func (b *localBind) BatchSize() int       { return 1 }
func (b *localBind) SetMark(uint32) error { return nil }
func (b *localBind) ParseEndpoint(value string) (conn.Endpoint, error) {
	addr, err := netip.ParseAddrPort(value)
	return endpoint{addr}, err
}

func (b *localBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.socket != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	socket, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, port)))
	if err != nil {
		return nil, 0, err
	}
	b.socket = socket
	read := func(packets [][]byte, sizes []int, endpoints []conn.Endpoint) (int, error) {
		n, addr, err := socket.ReadFromUDPAddrPort(packets[0])
		if err != nil {
			return 0, err
		}
		sizes[0], endpoints[0] = n, endpoint{addr}
		return 1, nil
	}
	return []conn.ReceiveFunc{read}, socket.LocalAddr().(*net.UDPAddr).AddrPort().Port(), nil
}

func (b *localBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.socket == nil {
		return nil
	}
	err := b.socket.Close()
	b.socket = nil
	return err
}

func (b *localBind) Send(packets [][]byte, dest conn.Endpoint) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.socket == nil {
		return net.ErrClosed
	}
	addr := dest.(endpoint).AddrPort
	for _, packet := range packets {
		if _, err := b.socket.WriteToUDPAddrPort(packet, addr); err != nil {
			return err
		}
	}
	return nil
}

func main() {
	if len(os.Args) != 2 {
		log.Fatal("expected path to the peer UAPI configuration")
	}
	config, err := os.ReadFile(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	addr := netip.MustParseAddr("198.18.0.2")
	tun, stack, err := netstack.CreateNetTUN([]netip.Addr{addr}, nil, 1420)
	if err != nil {
		log.Fatal(err)
	}
	bind := &localBind{}
	peer := device.NewDevice(tun, bind, device.NewLogger(device.LogLevelSilent, ""))
	defer peer.Close()
	if err := peer.IpcSet(string(config)); err != nil {
		log.Fatal(err)
	}
	if err := peer.Up(); err != nil {
		log.Fatal(err)
	}
	tcp, err := stack.ListenTCPAddrPort(netip.AddrPortFrom(addr, 8080))
	if err != nil {
		log.Fatal(err)
	}
	defer tcp.Close()
	go func() {
		for {
			stream, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer stream.Close()
				io.Copy(stream, stream)
			}()
		}
	}()
	udp, err := stack.ListenUDPAddrPort(netip.AddrPortFrom(addr, 8081))
	if err != nil {
		log.Fatal(err)
	}
	defer udp.Close()
	go func() {
		buffer := make([]byte, 65536)
		for {
			n, source, err := udp.ReadFrom(buffer)
			if err != nil {
				return
			}
			udp.WriteTo(buffer[:n], source)
			udp.WriteTo(buffer[:n], source)
		}
	}()
	bind.mu.Lock()
	fmt.Println(bind.socket.LocalAddr().(*net.UDPAddr).AddrPort().Port())
	bind.mu.Unlock()
	io.Copy(io.Discard, os.Stdin)
}
