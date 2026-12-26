// Independent peer. Only disposable test keys are sent over stdin.
package main

import (
	"bytes"
	"encoding/binary"
	"filippo.io/age"
	"filippo.io/age/agessh"
	"io"
	"os"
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
func main() {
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
