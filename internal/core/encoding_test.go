package core

import (
	"bytes"
	"fmt"
	"os"
	"testing"
)

func TestProofEncoding(t *testing.T) {
	for _, profile := range []string{"packed", "compact"} {
		for i := 0; i < 3; i++ {
			t.Run(fmt.Sprintf("%s/%d", profile, i), func(t *testing.T) {
				fixture, err := os.ReadFile(fmt.Sprintf("../../testdata/%s/%d.bin", profile, i))
				if err != nil {
					t.Fatal(err)
				}
				compact := profile == "compact"
				proof, err := DecodeProof(fixture, compact)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(EncodeProof(proof, compact), fixture) {
					t.Fatal("re-encoded bytes differ from Rust fixture")
				}
				for _, malformed := range [][]byte{nil, fixture[:1], fixture[:len(fixture)-1], append(bytes.Clone(fixture), 0)} {
					if _, err := DecodeProof(malformed, compact); err == nil {
						t.Fatal("accepted truncated or extended proof")
					}
				}
				if _, err := DecodeProof(fixture, !compact); err == nil {
					t.Fatal("accepted the other profile's vector")
				}
				if i == 0 {
					bad := bytes.Clone(fixture)
					bad[len(bad)-1] |= 1
					if _, err := DecodeProof(bad, compact); err == nil {
						t.Fatal("accepted nonzero padding")
					}
				}
			})
		}
	}
}

func TestInvalidFieldEncodings(t *testing.T) {
	for _, tc := range []struct {
		name string
		code coefficientCode
		emit func(*bitWire)
	}{
		{"negative zero", innerZCode, func(w *bitWire) { w.bits(1, 1); w.rice(0, 7, 32768) }},
		{"positive int16 overflow", innerZCode, func(w *bitWire) { w.bits(0, 1); w.rice(32768, 7, 32768) }},
		{"out of range rice code", innerZCode, func(w *bitWire) { w.bits(1, 1); w.rice(32769, 7, 32768) }},
		{"reserved ternary", ternaryCode, func(w *bitWire) { w.bits(3, 2) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var writer bitWire
			tc.emit(&writer)
			reader := bitWire{data: writer.data, reading: true}
			var target [1]int16
			wireCoefficients(&reader, tc.code, target[:])
			if !reader.bad {
				t.Fatal("accepted invalid coefficient")
			}
		})
	}
	for _, tc := range []struct {
		name       string
		count, gap uint32
	}{
		{"too many hints", 129, 0}, {"out of range index", 1, 896}, {"no space for next hint", 2, 895},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var writer bitWire
			writer.bits(tc.count, 8)
			writer.rice(tc.gap, 3, 896)
			reader := bitWire{data: writer.data, reading: true}
			var hints Hints
			reader.hints(&hints)
			if !reader.bad {
				t.Fatal("accepted invalid hint list")
			}
		})
	}
}

// Exercise the tie and wrap rules at both edges of the last cyclic bin.
func TestCompactHintBoundaries(t *testing.T) {
	for _, tc := range []struct{ x, high, low int64 }{
		{0, 0, 0}, {compactGamma, 0, compactGamma}, {compactGamma + 1, 1, 1 - compactGamma},
		{QHat - 1, 0, -1}, {QHat - compactGamma, 0, -compactGamma},
		{QHat - compactGamma - 1, 507, compactGamma},
	} {
		for _, x := range []int64{tc.x, tc.x - QHat} {
			hi, lo := compactDecompose(x)
			if hi != tc.high || lo != tc.low {
				t.Fatalf("decompose(%d) = %d, %d", x, hi, lo)
			}
		}
	}
	for bin := int64(0); bin < 508; bin++ {
		for _, offset := range []int64{-compactGamma, 1 - compactGamma, -1, 0, 1, compactGamma - 1, compactGamma} {
			x := bin*compactWidth + offset
			base, _ := compactDecompose(x)
			for _, change := range []int64{1 - compactGamma, -1, 0, 1, compactGamma - 1} {
				want, _ := compactDecompose(x + change)
				if got := useHint(x, base != want); got != want {
					t.Fatalf("useHint(%d, %t) = %d, want %d", x, base != want, got, want)
				}
			}
		}
	}
}

// Every accepted input has exactly one canonical encoding for its decoded
// fields. Seed both profiles so mutations can reach their variable-length tails.
func FuzzProofDecoding(f *testing.F) {
	for _, profile := range []string{"packed", "compact"} {
		data, err := os.ReadFile("../../testdata/" + profile + "/0.bin")
		if err != nil {
			f.Fatal(err)
		}
		f.Add(profile == "compact", data)
	}
	f.Add(true, []byte("LaVC\x01"))
	f.Fuzz(func(t *testing.T, compact bool, data []byte) {
		proof, err := DecodeProof(data, compact)
		if err == nil && !bytes.Equal(EncodeProof(proof, compact), data) {
			t.Fatal("accepted noncanonical encoding")
		}
	})
}
