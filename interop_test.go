package lav_test

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"

	lav "github.com/iqlusioninc/lav-go"
	"github.com/iqlusioninc/lav-go/experimental/compact"
	"github.com/iqlusioninc/lav-go/experimental/packed"
)

type kat map[string]string

func readKATs(t *testing.T) []kat {
	t.Helper()
	src, err := os.ReadFile("testdata/lav-kats.rsp")
	if err != nil {
		t.Fatal(err)
	}
	var cases []kat
	for _, record := range strings.Split(strings.TrimSpace(string(src)), "\n\n") {
		k := kat{}
		for _, line := range strings.Split(record, "\n") {
			name, value, ok := strings.Cut(line, "=")
			if !ok {
				t.Fatalf("invalid KAT line %q", line)
			}
			k[strings.TrimSpace(name)] = strings.TrimSpace(value)
		}
		cases = append(cases, k)
	}
	if len(cases) != 3 {
		t.Fatalf("expected three C KATs, got %d", len(cases))
	}
	return cases
}

func (k kat) hex(t *testing.T, name string) []byte {
	t.Helper()
	b, err := hex.DecodeString(k[name])
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (k kat) residueBytes(t *testing.T, name string) []byte {
	t.Helper()
	var b []byte
	for _, s := range strings.Fields(k[name]) {
		x, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			t.Fatal(err)
		}
		b = binary.LittleEndian.AppendUint32(b, uint32(x))
	}
	return b
}

func fixture(t *testing.T, profile string, count int) []byte {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("testdata/%s/%d.bin", profile, count))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestInteroperability(t *testing.T) {
	for i, k := range readKATs(t) {
		t.Run(k["count"], func(t *testing.T) {
			pp := lav.NewPublicParams([32]byte(k.hex(t, "param_seed")))
			sk := pp.NewProvingKey([32]byte(k.hex(t, "key_seed")))
			msg, seed := k.hex(t, "msg"), k.hex(t, "eval_seed")
			pk, expected := k.residueBytes(t, "pk.t"), k.residueBytes(t, "v")
			if !bytes.Equal(sk.VerifyingKey().Bytes(), pk) {
				t.Fatal("public key differs from C")
			}
			// Construct the verifier entirely from public C fixture data.
			vk, err := pp.ParseVerifyingKey(pk)
			if err != nil {
				t.Fatal(err)
			}
			out, err := lav.ParseOutput(expected)
			if err != nil {
				t.Fatal(err)
			}
			changedOutput := bytes.Clone(expected)
			changedOutput[0] ^= 1
			badOut, err := lav.ParseOutput(changedOutput)
			if err != nil {
				t.Fatal(err)
			}
			badMsg := append(bytes.Clone(msg), 0)
			wrongParams := lav.NewPublicParams([32]byte{0x5a})
			wrongVK, err := wrongParams.ParseVerifyingKey(pk)
			if err != nil {
				t.Fatal(err)
			}

			t.Run("reference", func(t *testing.T) {
				o, p, err := sk.ProveWithRand(bytes.NewReader(seed), msg)
				if err != nil || !bytes.Equal(o.Bytes(), expected) {
					t.Fatalf("prove differs from C, err=%v", err)
				}
				if !vk.Verify(msg, out, p) || vk.Verify(badMsg, out, p) || vk.Verify(msg, badOut, p) || wrongVK.Verify(msg, out, p) {
					t.Fatal("unexpected verification result")
				}
				checkCProof(t, k, pp, vk, msg, out, p)
				if !bytes.Equal(packed.Pack(p).Bytes(), fixture(t, "packed", i)) {
					t.Fatal("packed reference proof differs from Rust")
				}
			})
			t.Run("packed", func(t *testing.T) {
				b := fixture(t, "packed", i)
				p, err := packed.ParseProof(b)
				if err != nil {
					t.Fatal(err)
				}
				if !packed.Verify(vk, msg, out, p) || packed.Verify(vk, badMsg, out, p) ||
					packed.Verify(vk, msg, badOut, p) || packed.Verify(wrongVK, msg, out, p) {
					t.Fatal("unexpected verification result for Rust packed proof")
				}
				if !vk.Verify(msg, out, p.Unpack(pp)) {
					t.Fatal("unpacked Rust proof failed reference verification")
				}
				o, generated, err := packed.ProveWithRand(bytes.NewReader(seed), sk, msg)
				if err != nil || !bytes.Equal(o.Bytes(), expected) || !bytes.Equal(generated.Bytes(), b) {
					t.Fatalf("generated proof differs from Rust, err=%v", err)
				}
				b[0] ^= 0x80
				changed, err := packed.ParseProof(b)
				if err == nil && packed.Verify(vk, msg, out, changed) {
					t.Fatal("accepted changed proof")
				}
				if !packed.Verify(vk, msg, out, p) {
					t.Fatal("parsed proof aliases caller's input")
				}
			})
			t.Run("compact", func(t *testing.T) {
				b := fixture(t, "compact", i)
				p, err := compact.ParseProof(b)
				if err != nil {
					t.Fatal(err)
				}
				if !compact.Verify(vk, msg, out, p) || compact.Verify(vk, badMsg, out, p) ||
					compact.Verify(vk, msg, badOut, p) || compact.Verify(wrongVK, msg, out, p) {
					t.Fatal("unexpected verification result for Rust compact proof")
				}
				o, generated, err := compact.ProveWithRand(bytes.NewReader(seed), sk, msg)
				if err != nil || !bytes.Equal(o.Bytes(), expected) || !bytes.Equal(generated.Bytes(), b) {
					t.Fatalf("generated proof differs from Rust, err=%v", err)
				}
				b[5] ^= 1 // First byte of the final challenge seed, still well-formed.
				changed, err := compact.ParseProof(b)
				if err != nil || compact.Verify(vk, msg, out, changed) {
					t.Fatalf("unexpected result for changed challenge, err=%v", err)
				}
				if !compact.Verify(vk, msg, out, p) {
					t.Fatal("parsed proof aliases caller's input")
				}
			})
		})
	}
}

func TestInvalidEncodings(t *testing.T) {
	pk := readKATs(t)[0].residueBytes(t, "pk.t")
	pp := lav.NewPublicParams([32]byte{})
	for _, b := range [][]byte{nil, pk[:len(pk)-1], append(bytes.Clone(pk), 0), bytes.Repeat([]byte{0xff}, len(pk))} {
		if _, err := pp.ParseVerifyingKey(b); err == nil {
			t.Fatal("accepted malformed public key")
		}
	}
	const p = 2281701377
	bad := make([]byte, 128)
	binary.LittleEndian.PutUint32(bad, p)
	for _, b := range [][]byte{nil, bad[:127], append(bytes.Clone(bad), 0), bad} {
		if _, err := lav.ParseOutput(b); err == nil {
			t.Fatal("accepted malformed output")
		}
	}
	for _, profile := range []string{"packed", "compact"} {
		t.Run(profile, func(t *testing.T) {
			wire := fixture(t, profile, 0)
			for _, bad := range [][]byte{nil, wire[:4], wire[:len(wire)-1], append(bytes.Clone(wire), 0)} {
				var err error
				if profile == "packed" {
					_, err = packed.ParseProof(bad)
				} else {
					_, err = compact.ParseProof(bad)
				}
				if err == nil {
					t.Fatal("accepted malformed proof")
				}
			}
		})
	}
}
