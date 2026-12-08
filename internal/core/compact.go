// The compact protocol is the RustCrypto Lav128Compact v1 experiment.
// Its transcript and commitment parameters have no established security level.
package core

import (
	"crypto/sha3"
	"crypto/subtle"
	"encoding/binary"
	"math/bits"
)

const compactDomain = "RustCrypto/LaV/Lav128Compact/v1/"
const compactOuterDomain = compactDomain + "outer\x00"

func compactHash(label string, initial [32]byte) *sha3.SHAKE {
	h := sha3.NewSHAKE256()
	h.Write([]byte(compactDomain + label + "\x00"))
	h.Write(initial[:])
	return h
}

func outerPolyHash(h *sha3.SHAKE, poly *Poly) {
	var block [32 * 8]byte
	for i, x := range poly {
		binary.LittleEndian.PutUint64(block[8*i:], uint64(x))
	}
	h.Write(block[:])
}

func innerPolyHash(h *sha3.SHAKE, poly *Hat) {
	var block [128 * 4]byte
	for i, x := range poly {
		binary.LittleEndian.PutUint32(block[4*i:], uint32(x))
	}
	h.Write(block[:])
}

func compactDigest(h *sha3.SHAKE) (out [32]byte) {
	h.Read(out[:])
	return out
}

func compactStatement(setup [32]byte, key []Poly, value Poly, msg []byte) [32]byte {
	h := compactHash("statement", setup)
	for i := range key {
		outerPolyHash(h, &key[i])
	}
	outerPolyHash(h, &value)
	h.Write(msg)
	return compactDigest(h)
}

func compactCoins(seed, statement [32]byte) [32]byte {
	h := compactHash("coins", seed)
	h.Write(statement[:])
	return compactDigest(h)
}

func compactInnerStatement(outer [32]byte, z []Poly, f Poly) [32]byte {
	h := compactHash("inner", outer)
	for i := range z {
		outerPolyHash(h, &z[i])
	}
	outerPolyHash(h, &f)
	return compactDigest(h)
}

func compactFirstRound(base [32]byte, tn0 Hat, high [7]Hat, alpha []Hat, gamma []int64) [32]byte {
	h := compactHash("round1", base)
	innerPolyHash(h, &tn0)
	for i := range high {
		innerPolyHash(h, &high[i])
	}
	seed := compactDigest(h)
	sampleHatPolys(alpha, newPRG(seed, 0))
	sampleHat(gamma, newPRG(seed, 1))
	return seed
}

func compactLastRound(first [32]byte, tn [3]Hat, h, v, vPrime Hat) [32]byte {
	state := compactHash("round2", first)
	for _, p := range []*Hat{&tn[1], &tn[2], &h, &v, &vPrime} {
		innerPolyHash(state, p)
	}
	return compactDigest(state)
}

func compactChallenge(seed [32]byte) (c Short) {
	sampleChallenge(&c, newPRG(seed, 2))
	return c
}

const (
	compactStep        = 1 << 13
	compactWidth       = (QHat - 1) / 508
	compactGamma       = compactWidth / 2
	compactDelta       = 192
	compactCoordinates = 7 * 128
	maxHints           = 128
)

type Hints = [compactCoordinates / 8]byte

func hintWeight(h *Hints) (weight int) {
	for _, b := range h {
		weight += bits.OnesCount8(b)
	}
	return
}

// compactDecompose uses a cyclic high part. The last half-bin maps to zero.
func compactDecompose(x int64) (high, low int64) {
	x = hatReduceCoeff(x)
	// The canonical residue plus half a bin fits in 27 bits, including
	// on 32-bit systems where a 64-bit quotient uses a runtime helper.
	high = int64(uint32(x+compactGamma-1) / uint32(compactWidth))
	wrap := subtle.ConstantTimeEq(int32(high), (QHat-1)/compactWidth)
	low = x - high*compactWidth - int64(wrap)
	return int64(subtle.ConstantTimeSelect(wrap, 0, int(high))), low
}

func useHint(x int64, hint bool) int64 {
	high, low := compactDecompose(x)
	if !hint {
		return high
	}
	if low > 0 {
		return (high + 1) % 508
	}
	return (high + 507) % 508
}

func splitCommitment(top *[7]Hat) (low [7]Hat) {
	for i := range top {
		hatINTT(&top[i])
		for j, x := range top[i] {
			rounded := (x + compactStep/2 - 1) / compactStep * compactStep
			low[i][j] = hatReduceCoeff(x - rounded)
			top[i][j] = rounded
		}
		hatNTT(&top[i])
		hatNTT(&low[i])
	}
	return low
}

func highMask(w Hat) Hat {
	hatINTT(&w)
	for i, x := range w {
		w[i], _ = compactDecompose(x)
	}
	return w
}

// All inputs here are centered ring elements or signed 16-bit responses.
// Their absolute values fit the nonnegative int32 range required by subtle.
func compactAbs(x int64) int {
	mask := x >> 63
	return int((x ^ mask) - mask)
}

func makeHints(pi *LanesProof, low *[7]Hat) (Hints, bool) {
	var hints Hints
	c := shortNTT(&pi.C)
	valid := 1
	for i := range low {
		w := pi.W[i]
		hatINTT(&w)
		e := hatMul(&c, &low[i])
		hatINTT(&e)
		for j, x := range w {
			cr := int64(pi.Z[i][j]) // omitted identity-block response
			hi, rem := compactDecompose(x - cr)
			maskHigh, _ := compactDecompose(x)
			err := e[j] - QHat*int64(subtle.ConstantTimeLessOrEq(QHat/2+1, int(e[j])))
			valid &= subtle.ConstantTimeLessOrEq(compactAbs(cr), compactDelta)
			valid &= subtle.ConstantTimeLessOrEq(compactAbs(rem), compactGamma-compactDelta-1)
			valid &= subtle.ConstantTimeEq(int32(maskHigh), int32(hi))
			valid &= subtle.ConstantTimeLessOrEq(compactAbs(err), compactGamma-1)
			publicHigh, _ := compactDecompose(x - cr + err)
			hint := 1 ^ subtle.ConstantTimeEq(int32(publicHigh), int32(hi))
			bit := i*128 + j
			hints[bit/8] |= byte(hint) << uint(bit%8)
		}
	}
	valid &= subtle.ConstantTimeLessOrEq(hintWeight(&hints), maxHints)
	return hints, valid == 1
}

func recoverMask(pp *lanesParams, top *[7]Hat, z *[22]Hat, c Hat, hints Hints) (high [7]Hat) {
	for i := range high {
		bz := hatB0(&pp.B0[i], z, i)
		ct := hatMul(&c, &top[i])
		p := hatSub(&bz, &ct)
		hatINTT(&p)
		for j, x := range p {
			bit := i*128 + j
			high[i][j] = useHint(x, hints[bit/8]&(1<<uint(bit%8)) != 0)
		}
	}
	return high
}
