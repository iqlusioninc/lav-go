package lav_test

import (
	"bytes"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	lav "github.com/iqlusioninc/lav-go"
	"github.com/iqlusioninc/lav-go/experimental/compact"
	"github.com/iqlusioninc/lav-go/experimental/packed"
)

// TestLiveRustInterop exchanges fresh public artifacts with the Rust helper.
// Each verifier receives just the setup seed, public key, output, message,
// and proof bytes from the other implementation.
func TestLiveRustInterop(t *testing.T) {
	helper := os.Getenv("LAV_RUST_INTEROP")
	if helper == "" {
		t.Skip("set LAV_RUST_INTEROP to the testdata/rust-interop executable")
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	check(os.Mkdir(filepath.Join(dir, "go"), 0700))
	msg := make([]byte, 113)
	_, err := rand.Read(msg)
	check(err)
	sk, err := lav.GenerateKey()
	check(err)
	value, p, err := packed.Prove(sk, msg)
	check(err)
	compactValue, c, err := compact.Prove(sk, msg)
	check(err)
	if !bytes.Equal(value.Bytes(), compactValue.Bytes()) {
		t.Fatal("Go profiles disagree on the VRF output")
	}
	key := sk.VerifyingKey()
	seed := key.PublicParams().Seed()
	for name, b := range map[string][]byte{
		"setup": seed[:], "message": msg, "key": key.Bytes(), "output": value.Bytes(),
		"packed": p.Bytes(), "compact": c.Bytes(),
	} {
		check(os.WriteFile(filepath.Join(dir, "go", name), b, 0600))
	}

	cmd := exec.Command(helper, dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Rust interoperability helper: %v\n%s", err, out)
	}

	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, "rust", name))
		check(err)
		return b
	}
	setup := read("setup")
	if len(setup) != lav.SeedSize {
		t.Fatalf("bad Rust setup seed length: %d", len(setup))
	}
	key, err = lav.NewPublicParams([lav.SeedSize]byte(setup)).ParseVerifyingKey(read("key"))
	check(err)
	value, err = lav.ParseOutput(read("output"))
	check(err)
	p, err = packed.ParseProof(read("packed"))
	check(err)
	c, err = compact.ParseProof(read("compact"))
	check(err)
	msg = read("message")
	if !packed.Verify(key, msg, value, p) || !compact.Verify(key, msg, value, c) {
		t.Fatal("Go rejected a fresh Rust proof")
	}
	msg = append(msg, 0)
	if packed.Verify(key, msg, value, p) || compact.Verify(key, msg, value, c) {
		t.Fatal("Go accepted a Rust proof for a changed message")
	}
}
