// Package compact implements RustCrypto's Lav128Compact v1 proof-size experiment.
// Its rounded commitments, transcript-derived inner challenges and hints change
// the proof protocol. Setup, keys and VRF outputs are shared with package lav.
// Generate compact proofs directly with Prove.
//
// This profile is highly experimental and potentially insecure. The concrete binding bound cited in the Rust protocol
// notes exceeds the modulus; zero knowledge and side-channel resistance have
// not been established. Use disposable keys for experiments.
//
// See the [protocol notes] for the binding and zero-knowledge assumptions.
//
// [protocol notes]: https://github.com/RustCrypto/VRFs/blob/7870496/lav-vrf/COMPACT.md
package compact

import (
	"bytes"
	"crypto/rand"
	"io"

	lav "github.com/iqlusioninc/lav-go"
	"github.com/iqlusioninc/lav-go/internal/core"
)

// Proof holds a canonically encoded Lav128Compact v1 proof.
// Its zero value is invalid.
type Proof struct {
	wire []byte
}

// Prove returns the deterministic VRF output and a randomized compact proof.
func Prove(sk *lav.ProvingKey, msg []byte) (lav.Output, *Proof, error) {
	return ProveWithRand(rand.Reader, sk, msg)
}

// ProveWithRand reads fresh proof randomness from r. Use a cryptographically
// secure source and disposable experimental keys.
func ProveWithRand(r io.Reader, sk *lav.ProvingKey, msg []byte) (lav.Output, *Proof, error) {
	value, p, err := core.ProveWithRand(r, (*core.ProvingKey)(sk), msg, true)
	if err != nil {
		return lav.Output{}, nil, err
	}
	return lav.Output(value), &Proof{wire: core.EncodeProof(core.Raw(p), true)}, nil
}

// ParseProof checks the v1 framing and canonical fields and copies the input.
// Use Verify to check the decoded proof against a message and output.
func ParseProof(data []byte) (*Proof, error) {
	if _, err := core.DecodeProof(data, true); err != nil {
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

// Verify checks that p satisfies the experimental compact transcript for msg,
// value and vk.
func Verify(vk *lav.VerifyingKey, msg []byte, value lav.Output, p *Proof) bool {
	if vk == nil || p == nil || len(p.wire) == 0 {
		return false
	}
	raw, err := core.DecodeProof(p.wire, true)
	if err != nil {
		return false
	}
	return core.Verify((*core.VerifyingKey)(vk), msg, core.Output(value), core.Wrap(raw), true)
}
