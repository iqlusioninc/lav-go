// Canonical MSB-first Lav128Packed and Lav128Compact v1 encodings.
// Each parser walks fixed-size fields and stops unary runs at their bound.
package core

import (
	"bytes"
	"errors"
)

const compactMagic = "LaVC\x01"

var errProofEncoding = errors.New("lav: invalid proof encoding")

// RestoreW reconstructs the reference NTT masks omitted from the packed proof.
func RestoreW(p *RoundProof, params *lanesParams) {
	p.Pi.Lanes.W = referenceMask(p, params)
}

func referenceMask(p *RoundProof, params *lanesParams) (w [7]Hat) {
	inner := &p.Pi.Lanes
	var z [22]Hat
	for i := range z {
		z[i] = shortNTT(&inner.Z[i])
	}
	c := shortNTT(&inner.C)
	for i := range inner.W {
		bz := hatB0(&params.B0[i], &z, i)
		ct := hatMul(&c, &p.T.T0[i])
		w[i] = hatSub(&bz, &ct)
	}
	return w
}

// EncodeProof accepts only core-generated or successfully decoded proofs.
func EncodeProof(proof *RoundProof, compact bool) []byte {
	wire := bitWire{data: make([]byte, 0, 17000)}
	if compact {
		wire.data = append(wire.data, compactMagic...)
		wire.data = append(wire.data, proof.Pi.Lanes.Seed[:]...)
		wire.pos = 8 * len(wire.data)
	}
	wire.proof(proof, compact)
	return wire.data
}

// DecodeProof checks coefficient ranges, exact consumption and zero padding.
// Packed reference proofs additionally require RestoreW with the original setup.
func DecodeProof(data []byte, compact bool) (*RoundProof, error) {
	proof := new(RoundProof)
	if compact {
		if len(data) < len(compactMagic)+32 || !bytes.HasPrefix(data, []byte(compactMagic)) {
			return nil, errProofEncoding
		}
		copy(proof.Pi.Lanes.Seed[:], data[len(compactMagic):])
		data = data[len(compactMagic)+32:]
	}
	wire := bitWire{data: data, reading: true}
	wire.proof(proof, compact)
	if wire.bad || (wire.pos+7)/8 != len(data) || wire.bits(0, (-wire.pos)&7) != 0 {
		return nil, errProofEncoding
	}
	return proof, nil
}

type bitWire struct {
	data    []byte
	pos     int
	reading bool
	bad     bool
}

func (w *bitWire) bits(value uint32, width int) uint32 {
	if w.bad {
		return 0
	}
	var out uint32
	for i := width - 1; i >= 0; i-- {
		at := w.pos / 8
		shift := 7 - uint(w.pos%8)
		if w.reading {
			if at >= len(w.data) {
				w.bad = true
				return 0
			}
			out = out<<1 | uint32((w.data[at]>>shift)&1)
		} else {
			if w.pos%8 == 0 {
				w.data = append(w.data, 0)
			}
			w.data[at] |= byte((value>>uint(i))&1) << shift
		}
		w.pos++
	}
	return out
}

func (w *bitWire) truncated(value uint32, width int, short uint32) uint32 {
	if w.reading {
		prefix := w.bits(0, width)
		if prefix < short {
			return prefix
		}
		return 2*prefix + w.bits(0, 1) - short
	}
	if value < short {
		w.bits(value, width)
	} else {
		w.bits(value+short, width+1)
	}
	return 0
}

func (w *bitWire) rice(value uint32, k int, bound uint32) uint32 {
	x := w.bits(value, k)
	if w.reading {
		for !w.bad && x <= bound {
			if w.bits(0, 1) == 1 {
				return x
			}
			x += 1 << uint(k)
		}
		w.bad = true
		return 0
	}
	for i := value >> uint(k); i > 0; i-- {
		w.bits(0, 1)
	}
	w.bits(1, 1)
	return 0
}

type coefficientCode int

const (
	challengeCode coefficientCode = iota
	residueCode
	ternaryCode
	topCode
	outerZCode
	outerFCode
	innerZCode
)

func (w *bitWire) coefficient(code coefficientCode, x int64) int64 {
	sign := uint32(uint64(x) >> 63)
	switch code {
	case challengeCode:
		mag := x
		if x < 0 {
			mag = -x
		}
		word := w.bits(sign<<4|uint32(mag-1)&15, 5)
		value := int64(word&15) + 1
		if word&16 != 0 {
			value = -value
		}
		return value
	case residueCode:
		return int64(w.truncated(uint32(x), 26, (1<<27)-QHat))
	case topCode:
		return int64(w.truncated(uint32(x/compactStep), 13, 8191)) * compactStep
	case ternaryCode:
		word := w.bits(uint32(x+1), 2)
		if word == 3 {
			w.bad = true
		}
		return int64(word) - 1
	default:
		var k int
		var bound uint32
		switch code {
		case outerZCode:
			k, bound = 17, phiEtaBound
		case outerFCode:
			k, bound = 19, phiEtaMBound
		case innerZCode:
			k, bound = 7, 32768
		default:
			panic("unknown coefficient code")
		}
		if x < 0 {
			x = -x
		}
		s := w.bits(sign, 1)
		mag := int64(w.rice(uint32(x), k, bound))
		if s == 1 {
			if mag == 0 {
				w.bad = true
			}
			return -mag
		}
		return mag
	}
}

// A shared field walk keeps the encoder and decoder in lockstep. Only the
// decoder writes to the proof, so encoding a shared proof is safe.
func wireCoefficients[T ~int16 | ~int64](w *bitWire, code coefficientCode, coeffs []T) {
	for i, x := range coeffs {
		if w.bad {
			return
		}
		value := w.coefficient(code, int64(x))
		if w.reading {
			if int64(T(value)) != value {
				w.bad = true
				return
			}
			coeffs[i] = T(value)
		}
	}
}

func (w *bitWire) hats(polys []Hat) {
	for i := range polys {
		wireCoefficients(w, residueCode, polys[i][:])
	}
}

func (w *bitWire) hints(h *Hints) {
	if w.reading {
		count := int(w.bits(0, 8))
		if count > maxHints {
			w.bad = true
			return
		}
		next := 0
		for i := 0; i < count; i++ {
			if next >= compactCoordinates {
				w.bad = true
				return
			}
			gap := int(w.rice(0, 3, uint32(compactCoordinates-1-next)))
			if w.bad {
				return
			}
			at := next + gap
			h[at/8] |= 1 << uint(at%8)
			next = at + 1
		}
		return
	}
	w.bits(uint32(hintWeight(h)), 8)
	next := 0
	for at := 0; at < compactCoordinates; at++ {
		if h[at/8]&(1<<uint(at%8)) != 0 {
			w.rice(uint32(at-next), 3, uint32(compactCoordinates-1-next))
			next = at + 1
		}
	}
}

func (w *bitWire) proof(p *RoundProof, compact bool) {
	wireCoefficients(w, challengeCode, p.Pi.C[:])
	for i := range p.Pi.Z {
		wireCoefficients(w, outerZCode, p.Pi.Z[i][:])
	}
	wireCoefficients(w, outerFCode, p.Pi.F[:])
	if compact {
		for i := range p.T.T0 {
			if w.bad {
				return
			}
			var coeffs Hat
			if !w.reading {
				coeffs = p.T.T0[i]
				hatINTT(&coeffs)
			}
			wireCoefficients(w, topCode, coeffs[:])
			if w.reading && !w.bad {
				hatNTT(&coeffs)
				p.T.T0[i] = coeffs
			}
		}
	} else {
		w.hats(p.T.T0[:])
	}
	w.hats(p.T.T[:])
	inner := &p.Pi.Lanes
	w.hats(inner.TN[:])
	if !compact {
		w.hats(inner.Alpha[:4])
		wireCoefficients(w, residueCode, inner.Gamma[:])
	}
	wireCoefficients(w, residueCode, inner.H[:])
	if compact {
		for i := 7; i < len(inner.Z); i++ {
			wireCoefficients(w, innerZCode, inner.Z[i][:])
		}
		w.hints(&inner.Hints)
	} else {
		wireCoefficients(w, residueCode, inner.V[:])
		wireCoefficients(w, residueCode, inner.VPrime[:])
		wireCoefficients(w, ternaryCode, inner.C[:])
		for i := range inner.Z {
			wireCoefficients(w, innerZCode, inner.Z[i][:])
		}
	}
}
