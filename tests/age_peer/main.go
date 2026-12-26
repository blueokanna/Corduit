// Independent peer. Only disposable test keys are sent over stdin.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"io"
	"os"

	"filippo.io/age"
	"filippo.io/age/agessh"
	"golang.org/x/crypto/ssh"
)

func check(err error) {
	if err != nil {
		panic("age interoperability failure")
	}
}
func field() []byte {
	var n uint32
	check(binary.Read(os.Stdin, binary.BigEndian, &n))
	if n > 4096 {
		panic("bad size")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(os.Stdin, b)
	check(err)
	return b
}
func sendField(b []byte) {
	check(binary.Write(os.Stdout, binary.BigEndian, uint32(len(b))))
	_, err := os.Stdout.Write(b)
	check(err)
}

// Exercise the reverse direction too, including SSH's random check words,
// varied padding and a nonempty comment. Only emit secrets to the test pipe.
func sendKeys() {
	x, err := age.GenerateX25519Identity()
	check(err)
	sendField([]byte(x.Recipient().String()))
	sendField([]byte(x.String()))
	pq, err := age.GenerateHybridIdentity()
	check(err)
	sendField([]byte(pq.Recipient().String()))
	sendField([]byte(pq.String()))
	for i := 0; i < 8; i++ {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		check(err)
		key, err := ssh.NewPublicKey(pub)
		check(err)
		block, err := ssh.MarshalPrivateKey(priv, string(bytes.Repeat([]byte{'a'}, i)))
		check(err)
		sendField(bytes.TrimSpace(ssh.MarshalAuthorizedKey(key)))
		sendField(pem.EncodeToMemory(block))
	}
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--exchange" {
		sendKeys()
	}
	for {
		var kind [1]byte
		if _, err := io.ReadFull(os.Stdin, kind[:]); err == io.EOF {
			return
		} else {
			check(err)
		}
		public, secret := string(field()), field()
		var r age.Recipient
		var id age.Identity
		var err error
		switch kind[0] {
		case 0:
			r, err = age.ParseX25519Recipient(public)
			check(err)
			id, err = age.ParseX25519Identity(string(secret))
		case 1:
			r, err = age.ParseHybridRecipient(public)
			check(err)
			id, err = age.ParseHybridIdentity(string(secret))
		case 2:
			r, err = agessh.ParseRecipient(public)
			check(err)
			id, err = agessh.ParseIdentity(secret)
		default:
			panic("unknown key type")
		}
		check(err)
		var buf bytes.Buffer
		w, err := age.Encrypt(&buf, r)
		check(err)
		_, err = w.Write([]byte("corduit interop"))
		check(err)
		check(w.Close())
		reader, err := age.Decrypt(&buf, id)
		check(err)
		data, err := io.ReadAll(reader)
		check(err)
		if string(data) != "corduit interop" {
			panic("wrong message")
		}
	}
}
