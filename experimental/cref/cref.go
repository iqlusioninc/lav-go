// Package cref exchanges Lav128 proof coefficients with the original C
// implementation. Copy each array in reference order. The C structures contain
// pointers, so their native memory layout cannot be exchanged directly.
//
// This highly experimental API exposes the reference protocol, whose soundness
// against malicious provers has not been established. Use with caution.
package cref

import (
	"errors"

	lav "github.com/iqlusioninc/lav-go"
	"github.com/iqlusioninc/lav-go/internal/core"
)

// Poly is a 32-coefficient outer-ring polynomial in C reference order.
type Poly = core.Poly

// Hat is a 128-coefficient inner-ring polynomial in the reference NTT basis.
type Hat = core.Hat

// Short is an inner challenge or response polynomial in the coefficient basis.
type Short = core.Short

// Coefficients holds the C R_PROOF fields. T0 and T come from sigma.t,
// and C, Z and F come from sigma.pi. The arrays own all their coefficients.
type Coefficients struct {
	T0    [7]Hat
	T     [6]Hat
	C     Poly
	Z     [40]Poly
	F     Poly
	Lanes LanesCoefficients
}

// LanesCoefficients holds the used fields of sigma.pi.lanes_proof. C uses
// four alpha polynomials in LaV; the two unused C storage slots have no meaning.
type LanesCoefficients struct {
	TN           [3]Hat
	W            [7]Hat
	Alpha        [4]Hat
	Gamma        [64]int64
	H, V, VPrime Hat
	C            Short
	Z            [22]Short
}

// Export copies the full reference proof, including W. It returns nil for an
// uninitialized proof. The returned coefficients can be modified independently.
func Export(p *lav.Proof) *Coefficients {
	r := core.Raw((*core.Proof)(p))
	if r == nil {
		return nil
	}
	i := &r.Pi.Lanes
	c := &Coefficients{
		T0: r.T.T0, T: r.T.T,
		C: r.Pi.C, Z: r.Pi.Z, F: r.Pi.F,
		Lanes: LanesCoefficients{
			TN: i.TN, W: i.W, Gamma: i.Gamma, H: i.H, V: i.V,
			VPrime: i.VPrime, C: i.C, Z: i.Z,
		},
	}
	copy(c.Lanes.Alpha[:], i.Alpha[:4])
	return c
}

// Import copies reference coefficients and checks their ranges, the inner
// response norm and the supplied commitment masks under pp. Use the
// verifying key's Verify method to check the message and claimed VRF output.
func Import(pp *lav.PublicParams, c *Coefficients) (*lav.Proof, error) {
	if c == nil {
		return nil, errCoefficients
	}
	i := &c.Lanes
	r := &core.RoundProof{
		T: core.Commitment{T0: c.T0, T: c.T},
		Pi: core.PlusProof{C: c.C, Z: c.Z, F: c.F, Lanes: core.LanesProof{
			TN: i.TN, W: i.W, Gamma: i.Gamma, H: i.H, V: i.V,
			VPrime: i.VPrime, C: i.C, Z: i.Z,
		}},
	}
	copy(r.Pi.Lanes.Alpha[:4], i.Alpha[:])
	if !core.ValidReference((*core.PublicParams)(pp), r) {
		return nil, errCoefficients
	}
	return (*lav.Proof)(core.Wrap(r)), nil
}

var errCoefficients = errors.New("cref: invalid reference coefficients or setup")
