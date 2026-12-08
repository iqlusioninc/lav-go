package core

// ValidReference checks the coefficient representation before any arithmetic
// or packed serialization of caller-supplied C data.
func ValidReference(pp *PublicParams, proof *RoundProof) bool {
	if pp == nil || pp.data == nil || proof == nil {
		return false
	}
	pi := &proof.Pi
	for _, x := range pi.C {
		if x < -16 || x == 0 || x > 16 {
			return false
		}
	}
	// Bound signed values by comparisons before any negation or arithmetic.
	// In particular, MinInt64 has no representable signed absolute value.
	bounded := func(p *Poly, bound int64) bool {
		for _, x := range p {
			if x < -bound || x > bound {
				return false
			}
		}
		return true
	}
	for j := range pi.Z {
		if !bounded(&pi.Z[j], phiEtaBound) {
			return false
		}
	}
	if !bounded(&pi.F, phiEtaMBound) {
		return false
	}
	i := &pi.Lanes
	residues := func(xs []int64) bool {
		for _, x := range xs {
			if x < 0 || x >= QHat {
				return false
			}
		}
		return true
	}
	for _, polys := range [][]Hat{proof.T.T0[:], proof.T.T[:], i.TN[:], i.W[:], i.Alpha[:4]} {
		for j := range polys {
			if !residues(polys[j][:]) {
				return false
			}
		}
	}
	if !residues(i.Gamma[:]) || !residues(i.H[:]) || !residues(i.V[:]) || !residues(i.VPrime[:]) {
		return false
	}
	// The reference sampler chooses 11 signed positions in each of four
	// interleaved columns. Check the allowed coefficients and their weight.
	var weights [4]int
	for j, x := range i.C {
		if x != 0 {
			if x != -1 && x != 1 {
				return false
			}
			weights[j%4]++
		}
	}
	if weights != [4]int{11, 11, 11, 11} || responseNorm2(i.Z[:]) >= lanesNormBound {
		return false
	}
	return i.W == referenceMask(proof, &pp.data.lanes)
}
