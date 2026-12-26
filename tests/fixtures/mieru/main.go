// Start the upstream mita proxy without its management daemon or persistent files.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"time"

	"github.com/enfein/mieru/v3/pkg/appctl"
	pb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	mierulog "github.com/enfein/mieru/v3/pkg/log"
	"google.golang.org/protobuf/proto"
)

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func main() {
	mierulog.SetOutput(os.Stderr)
	mierulog.SetLevel("WARN")
	if len(os.Args) != 2 {
		log.Fatal("expected one record mode")
	}
	time.AfterFunc(90*time.Second, func() { log.Fatal("peer deadline exceeded") })
	var key [24]byte
	_, err := rand.Read(key[:])
	must(err)
	password := hex.EncodeToString(key[:])
	mode, ok := pb.LowEntropyMode_value["LOW_ENTROPY_MODE_"+os.Args[1]]
	if !ok {
		log.Fatal("invalid low entropy mode")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	must(err)
	port := listener.Addr().(*net.TCPAddr).Port
	config := &pb.ServerConfig{
		ListenIPAddress: proto.String("127.0.0.1"),
		PortBindings: []*pb.PortBinding{{
			Port: proto.Int32(int32(port)), Protocol: pb.TransportProtocol_TCP.Enum(),
		}},
		Users: []*pb.User{{
			Name: proto.String("corduit"), Password: &password, AllowLoopbackIP: proto.Bool(true),
		}},
		Egress: &pb.Egress{Rules: []*pb.EgressRule{
			// SOCKS5 UDP ASSOCIATE starts with the unspecified address 0.0.0.0:0.
			{IpRanges: []string{"127.0.0.1/32", "::1/128", "0.0.0.0/32"}, Action: pb.EgressAction_DIRECT.Enum()},
			{IpRanges: []string{"*"}, DomainNames: []string{"*"}, Action: pb.EgressAction_REJECT.Enum()},
		}},
	}
	if mode != 0 {
		config.TrafficPattern = &pb.TrafficPattern{LowEntropy: &pb.LowEntropyPattern{
			Mode:         pb.LowEntropyMode(mode).Enum(),
			MaskRotation: pb.LowEntropyMaskRotation_LOW_ENTROPY_MASK_ROTATE_RIGHT_7.Enum(),
		}}
	}
	must(appctl.ValidateFullServerConfig(config))
	must(listener.Close())
	must(appctl.StartServerProxy(config))
	fmt.Println(port, password)
	// Keep the proxy alive only while the Rust parent holds the pipe open.
	_, err = io.Copy(io.Discard, os.Stdin)
	must(err)
}
