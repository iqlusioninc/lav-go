// Package lav is a highly experimental, Codex-generated Go implementation
// of Lav128, the lattice-based VRF in Raymond K. Zhao's C reference.
//
// # Security
//
// The reference verifier accepts inner LANES challenges supplied by the
// prover. Soundness against malicious provers has not been established.
// This implementation is unaudited. Use it for research and interoperability.
// The experimental/packed and experimental/compact packages document the
// two additional RustCrypto profiles.
package lav

import (
	"crypto/rand"
	"io"

	"github.com/iqlusioninc/lav-go/internal/core"
)

const (
	// SeedSize is the length of each independent setup, key, or proof seed.
	SeedSize = core.SeedSize
	// OutputSize is the length of the canonical VRF output in bytes.
	OutputSize = core.OutputSize
	// VerifyingKeySize excludes the externally supplied public setup seed.
	VerifyingKeySize = core.VerifyingKeySize
)

// ErrInvalidEncoding indicates a wrong length or noncanonical coefficient in a key or output.
var ErrInvalidEncoding = core.ErrEncoding

// PublicParams holds an immutable, shared public setup. Construct it with
// NewPublicParams or GeneratePublicParams. Its seed may be distributed.
type PublicParams core.PublicParams

// NewPublicParams expands the public setup seed recorded by all participants.
func NewPublicParams(seed [SeedSize]byte) *PublicParams {
	return (*PublicParams)(core.NewPublicParams(seed))
}

// GeneratePublicParams draws a public setup seed from crypto/rand.Reader.
func GeneratePublicParams() (*PublicParams, error) {
	return GeneratePublicParamsWithRand(rand.Reader)
}

// GeneratePublicParamsWithRand reads one public setup seed from r.
// Supply a cryptographically secure reader for independent setups.
func GeneratePublicParamsWithRand(r io.Reader) (*PublicParams, error) {
	pp, err := core.GenerateParams(r)
	return (*PublicParams)(pp), err
}

// Seed returns a copy of the public setup seed.
func (pp *PublicParams) Seed() [SeedSize]byte { return (*core.PublicParams)(pp).Seed() }

// ProvingKey holds secret key material. Generate it with GenerateKey or
// derive it under an existing public setup with PublicParams.NewProvingKey.
// A key supports concurrent proofs with independent randomness.
type ProvingKey core.ProvingKey

// String omits the key material.
func (ProvingKey) String() string { return "lav.ProvingKey([REDACTED])" }

// GoString omits the key material from Go-syntax formatting.
func (sk ProvingKey) GoString() string { return sk.String() }

// GenerateKey generates a public setup and an independent secret key using crypto/rand.Reader.
func GenerateKey() (*ProvingKey, error) { return GenerateKeyWithRand(rand.Reader) }

// GenerateKeyWithRand reads independent 32-byte setup and key seeds from r.
// Supply a cryptographically secure reader.
func GenerateKeyWithRand(r io.Reader) (*ProvingKey, error) {
	sk, err := core.GenerateKey(r)
	return (*ProvingKey)(sk), err
}

// GenerateKey generates a key under this setup using crypto/rand.Reader.
func (pp *PublicParams) GenerateKey() (*ProvingKey, error) {
	return pp.GenerateKeyWithRand(rand.Reader)
}

// GenerateKeyWithRand samples a fresh key seed for this setup from r.
// Supply a cryptographically secure reader.
func (pp *PublicParams) GenerateKeyWithRand(r io.Reader) (*ProvingKey, error) {
	sk, err := (*core.PublicParams)(pp).GenerateKey(r)
	return (*ProvingKey)(sk), err
}

// NewProvingKey derives a key from a secret uniformly random seed.
// It returns nil for an uninitialized setup.
func (pp *PublicParams) NewProvingKey(seed [SeedSize]byte) *ProvingKey {
	return (*ProvingKey)((*core.PublicParams)(pp).NewProvingKey(seed))
}

// VerifyingKey contains a rounded public key and its public setup.
type VerifyingKey core.VerifyingKey

// VerifyingKey returns the public key corresponding to sk.
func (sk *ProvingKey) VerifyingKey() *VerifyingKey {
	return (*VerifyingKey)((*core.ProvingKey)(sk).VerifyingKey())
}

// PublicParams returns the public setup associated with vk.
func (vk *VerifyingKey) PublicParams() *PublicParams {
	return (*PublicParams)((*core.VerifyingKey)(vk).PublicParams())
}

// Bytes returns the canonical little-endian key coefficients. Distribute the
// setup seed separately so recipients can reconstruct the same public matrices.
func (vk *VerifyingKey) Bytes() []byte { return (*core.VerifyingKey)(vk).Bytes() }

// Coefficients returns a copy of the 48 public polynomials in C reference order.
func (vk *VerifyingKey) Coefficients() [48][32]int64 { return (*core.VerifyingKey)(vk).Coefficients() }

// ParseVerifyingKey parses a public key under this setup.
func (pp *PublicParams) ParseVerifyingKey(b []byte) (*VerifyingKey, error) {
	vk, err := (*core.PublicParams)(pp).ParseVerifyingKey(b)
	return (*VerifyingKey)(vk), err
}

// VerifyingKeyFromCoefficients checks the canonical public polynomials and pairs them with pp.
func (pp *PublicParams) VerifyingKeyFromCoefficients(c [48][32]int64) (*VerifyingKey, error) {
	vk, err := (*core.PublicParams)(pp).VerifyingKeyFromCoefficients(c)
	return (*VerifyingKey)(vk), err
}

// Output is the deterministic rounded value for a key and message. It supports equality with ==.
type Output core.Output

// Bytes returns 32 little-endian unsigned 32-bit coefficients.
func (value Output) Bytes() []byte { return core.Output(value).Bytes() }

// Coefficients returns a copy of the 32 coefficients in C reference order.
func (value Output) Coefficients() [32]int64 { return core.Output(value).Coefficients() }

// ParseOutput parses a canonical output. Check the claim with VerifyingKey.Verify.
func ParseOutput(b []byte) (Output, error) {
	value, err := core.ParseOutput(b)
	return Output(value), err
}

// OutputFromCoefficients checks the 32 canonical coefficients of a claimed output.
func OutputFromCoefficients(c [32]int64) (Output, error) {
	value, err := core.OutputFromCoefficients(c)
	return Output(value), err
}

// Proof is a randomized Lav128 proof in reference coefficient form. The C
// implementation defines no wire format. Package experimental/packed provides
// RustCrypto's lossless encoding of this proof.
type Proof core.Proof

// Prove computes the VRF output and a fresh reference proof using crypto/rand.Reader.
func (sk *ProvingKey) Prove(msg []byte) (Output, *Proof, error) {
	return sk.ProveWithRand(rand.Reader, msg)
}

// ProveWithRand computes the output and reads 32 bytes of fresh private proof
// randomness from r. Reusing proof coins across messages is unsafe.
func (sk *ProvingKey) ProveWithRand(r io.Reader, msg []byte) (Output, *Proof, error) {
	out, p, err := core.ProveWithRand(r, (*core.ProvingKey)(sk), msg, false)
	return Output(out), (*Proof)(p), err
}

// Verify reports whether the reference verifier accepts value and proof for msg.
func (vk *VerifyingKey) Verify(msg []byte, value Output, p *Proof) bool {
	return core.Verify((*core.VerifyingKey)(vk), msg, core.Output(value), (*core.Proof)(p), false)
}
