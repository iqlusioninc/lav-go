package lav_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"os"
	"os/exec"
	"reflect"
	"strconv"
	"strings"
	"testing"

	lav "github.com/iqlusioninc/lav-go"
	"github.com/iqlusioninc/lav-go/experimental/cref"
)

// The field order below matches print_proof in the C KAT driver.
type field struct {
	name string
	data any
}

func proofFields(p *cref.Coefficients) []field {
	i := &p.Lanes
	return []field{
		{"sigma.t.t0", p.T0[:]}, {"sigma.t.t", p.T[:]},
		{"sigma.pi.c", p.C[:]}, {"sigma.pi.z", p.Z[:]}, {"sigma.pi.f", p.F[:]},
		{"sigma.pi.lanes_proof.tN", i.TN[:]}, {"sigma.pi.lanes_proof.w", i.W[:]},
		{"sigma.pi.lanes_proof.alpha", i.Alpha[:]}, {"sigma.pi.lanes_proof.gamma", i.Gamma[:]},
		{"sigma.pi.lanes_proof.h", i.H[:]}, {"sigma.pi.lanes_proof.v", i.V[:]},
		{"sigma.pi.lanes_proof.v_prime", i.VPrime[:]}, {"sigma.pi.lanes_proof.c", i.C[:]},
		{"sigma.pi.lanes_proof.z", i.Z[:]},
	}
}

func loadCProof(t *testing.T, k kat) *cref.Coefficients {
	t.Helper()
	proof := new(cref.Coefficients)
	for _, f := range proofFields(proof) {
		values := strings.Fields(k[f.name])
		var fill func(reflect.Value)
		fill = func(v reflect.Value) {
			if v.Kind() == reflect.Array || v.Kind() == reflect.Slice {
				for j := 0; j < v.Len(); j++ {
					fill(v.Index(j))
				}
				return
			}
			if len(values) == 0 {
				t.Fatalf("missing %s coefficient", f.name)
			}
			x, err := strconv.ParseInt(values[0], 10, v.Type().Bits())
			if err != nil {
				t.Fatal(err)
			}
			v.SetInt(x)
			values = values[1:]
		}
		fill(reflect.ValueOf(f.data))
		if len(values) != 0 {
			t.Fatalf("extra %s coefficient", f.name)
		}
	}
	return proof
}

func checkCProof(t *testing.T, k kat, pp *lav.PublicParams, vk *lav.VerifyingKey, msg []byte, out lav.Output, proof *lav.Proof) {
	t.Helper()
	want := loadCProof(t, k)
	got := cref.Export(proof)
	if got == nil || *got != *want {
		t.Fatal("exported proof coefficients differ from C")
	}
	fromC, err := cref.Import(pp, want)
	if err != nil || !vk.Verify(msg, out, fromC) {
		t.Fatalf("rejected original C proof: %v", err)
	}
	if reexport := cref.Export(fromC); reexport == nil || *reexport != *want {
		t.Fatal("C import/export changed a coefficient")
	}
	want.Lanes.H[0] ^= 1
	got.Lanes.H[0] ^= 1
	if !vk.Verify(msg, out, fromC) || !vk.Verify(msg, out, proof) {
		t.Fatal("caller mutation affected a proof")
	}
}

func TestMalformedCProof(t *testing.T) {
	k := readKATs(t)[0]
	pp := lav.NewPublicParams([32]byte(k.hex(t, "param_seed")))
	ref := loadCProof(t, k)
	if _, err := cref.Import(nil, ref); err == nil {
		t.Fatal("accepted missing setup")
	}
	if _, err := cref.Import(new(lav.PublicParams), ref); err == nil {
		t.Fatal("accepted uninitialized setup")
	}
	if _, err := cref.Import(pp, nil); err == nil {
		t.Fatal("accepted missing coefficients")
	}
	if cref.Export(nil) != nil || cref.Export(new(lav.Proof)) != nil {
		t.Fatal("exported uninitialized proof")
	}
	for _, tc := range []struct {
		name   string
		change func(*cref.Coefficients)
	}{
		{"T0 modulus", func(p *cref.Coefficients) { p.T0[0][0] = 67112897 }},
		{"T negative", func(p *cref.Coefficients) { p.T[5][127] = -1 }},
		{"outer challenge", func(p *cref.Coefficients) { p.C[0] = 0 }},
		{"outer response", func(p *cref.Coefficients) { p.Z[39][31] = math.MinInt64 }},
		{"outer F", func(p *cref.Coefficients) { p.F[0] = 6256030 }},
		{"TN", func(p *cref.Coefficients) { p.Lanes.TN[2][127] = math.MaxInt64 }},
		{"W residue", func(p *cref.Coefficients) { p.Lanes.W[0][0] = -1 }},
		{"W relation", func(p *cref.Coefficients) { p.Lanes.W[0][0] ^= 1 }},
		{"alpha", func(p *cref.Coefficients) { p.Lanes.Alpha[0][0] = -1 }},
		{"gamma", func(p *cref.Coefficients) { p.Lanes.Gamma[63] = 67112897 }},
		{"H", func(p *cref.Coefficients) { p.Lanes.H[0] = -1 }},
		{"V", func(p *cref.Coefficients) { p.Lanes.V[0] = -1 }},
		{"VPrime", func(p *cref.Coefficients) { p.Lanes.VPrime[0] = -1 }},
		{"inner challenge", func(p *cref.Coefficients) { p.Lanes.C[0] = 2 }},
		{"inner weight", func(p *cref.Coefficients) { p.Lanes.C = cref.Short{} }},
		{"inner norm", func(p *cref.Coefficients) { p.Lanes.Z[21][127] = math.MaxInt16 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			edit := *ref
			tc.change(&edit)
			if _, err := cref.Import(pp, &edit); err == nil {
				t.Fatal("accepted malformed coefficients")
			}
		})
	}
}

func TestLiveCVerifier(t *testing.T) {
	bin := os.Getenv("LAV_C_VERIFIER")
	if bin == "" {
		t.Skip("set LAV_C_VERIFIER to the testdata/c_verify.c executable")
	}
	msg := []byte("Go proof\x00for the original C verifier")
	sk, err := lav.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	vk := sk.VerifyingKey()
	setup := vk.PublicParams().Seed()
	out, proof, err := sk.Prove(msg)
	if err != nil {
		t.Fatal(err)
	}
	var wire bytes.Buffer
	write := func(x any) {
		if err := binary.Write(&wire, binary.LittleEndian, x); err != nil {
			t.Fatal(err)
		}
	}
	write(setup)
	write(vk.Bytes())
	write(uint32(len(msg)))
	msgOffset := wire.Len()
	write(msg)
	write(out.Coefficients())
	for _, field := range proofFields(cref.Export(proof)) {
		write(field.data)
	}

	verify := func() error {
		cmd := exec.Command(bin)
		cmd.Stdin = bytes.NewReader(wire.Bytes())
		return cmd.Run()
	}
	if err := verify(); err != nil {
		t.Fatalf("C rejected fresh Go proof: %v", err)
	}
	wire.Bytes()[msgOffset] ^= 1
	var status *exec.ExitError
	if err := verify(); !errors.As(err, &status) || status.ExitCode() != 1 {
		t.Fatalf("expected rejection for changed message, got %v", err)
	}
}
