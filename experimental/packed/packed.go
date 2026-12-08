// Package packed implements the experimental Lav128Packed proof encoding.
// This highly experimental port uses the LaV reference proof protocol and produces exactly the bytes
// used by the RustCrypto lav-vrf experimental-packed feature. Pack and Unpack
// convert existing proofs without using the proving key or fresh randomness.
//
// The reference verifier accepts prover-supplied inner LANES challenges.
// Soundness against untrusted provers has not been established. Use with caution.
package packed

import (
	"bytes"
	"crypto/rand"
	"io"

	lav "github.com/iqlusioninc/lav-go"
	"github.com/iqlusioninc/lav-go/internal/core"
)

// Proof holds a canonically encoded Lav128Packed proof.
// Its zero value is invalid.
type Proof struct {
	wire []byte
}

// Prove returns the deterministic VRF output and a randomized packed proof.
func Prove(sk *lav.ProvingKey, msg []byte) (lav.Output, *Proof, error) {
	return ProveWithRand(rand.Reader, sk, msg)
}

// ProveWithRand reads fresh proof randomness from r. Use a cryptographically
// secure source in applications.
func ProveWithRand(r io.Reader, sk *lav.ProvingKey, msg []byte) (lav.Output, *Proof, error) {
	value, p, err := sk.ProveWithRand(r, msg)
	if err != nil {
		return lav.Output{}, nil, err
	}
	return value, Pack(p), nil
}

// Pack losslessly encodes a reference proof. It returns nil for an invalid
// zero-valued or nil proof.
func Pack(p *lav.Proof) *Proof {
	raw := core.Raw((*core.Proof)(p))
	if raw == nil {
		return nil
	}
	return &Proof{wire: core.EncodeProof(raw, false)}
}

// ParseProof checks the canonical wire encoding and copies the input.
// Use Verify to check the decoded proof against a message and output.
func ParseProof(data []byte) (*Proof, error) {
	if _, err := core.DecodeProof(data, false); err != nil {
		return nil, err
	}
	return &Proof{wire: bytes.Clone(data)}, nil
}

// Bytes returns a fresh copy of the proof encoding.
func (p *Proof) Bytes() []byte {
	if p == nil {
		return nil
	}
	return bytes.Clone(p.wire)
}

// Unpack expands a packed proof with the public setup of its originating
// key. It returns nil for a zero-valued or nil proof or setup. Use Verify to
// authenticate the reconstructed proof.
func (p *Proof) Unpack(pp *lav.PublicParams) *lav.Proof {
	if p == nil || len(p.wire) == 0 || pp == nil {
		return nil
	}
	raw, err := core.DecodeProof(p.wire, false)
	if err != nil {
		return nil
	}
	return (*lav.Proof)(core.Unpack((*core.PublicParams)(pp), raw))
}

// Verify checks that p is a valid proof for msg and value under vk.
func Verify(vk *lav.VerifyingKey, msg []byte, value lav.Output, p *Proof) bool {
	if vk == nil {
		return false
	}
	return vk.Verify(msg, value, p.Unpack(vk.PublicParams()))
}
