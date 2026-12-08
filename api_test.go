package lav_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/iqlusioninc/lav-go"
	"github.com/iqlusioninc/lav-go/experimental/compact"
	"github.com/iqlusioninc/lav-go/experimental/packed"
)

func TestKeyAndOutputEncodings(t *testing.T) {
	params := lav.NewPublicParams([32]byte{1})
	sk := params.NewProvingKey([32]byte{2})
	vk := sk.VerifyingKey()
	recovered, err := params.VerifyingKeyFromCoefficients(vk.Coefficients())
	if err != nil || !bytes.Equal(vk.Bytes(), recovered.Bytes()) {
		t.Fatal("public key coefficient round trip", err)
	}
	encoded := recovered.Bytes()
	encoded[0] ^= 1
	if !bytes.Equal(vk.Bytes(), recovered.Bytes()) {
		t.Fatal("Bytes exposed mutable key material")
	}
	*recovered.PublicParams() = lav.PublicParams{}
	*sk.VerifyingKey() = lav.VerifyingKey{}
	if !bytes.Equal(sk.VerifyingKey().Bytes(), vk.Bytes()) {
		t.Fatal("replacing a public handle changed the proving key")
	}
	coeffs := [32]int64{0, 2281701376}
	out, err := lav.OutputFromCoefficients(coeffs)
	if err != nil || out.Coefficients() != coeffs {
		t.Fatal("output coefficient round trip", err)
	}
	for _, x := range []int64{-1, 2281701377} {
		coeffs[31] = x
		if _, err := lav.OutputFromCoefficients(coeffs); !errors.Is(err, lav.ErrInvalidEncoding) {
			t.Fatal("accepted output coefficient", x)
		}
		keyCoeffs := vk.Coefficients()
		keyCoeffs[47] = coeffs
		if _, err := params.VerifyingKeyFromCoefficients(keyCoeffs); !errors.Is(err, lav.ErrInvalidEncoding) {
			t.Fatal("accepted key coefficient", x)
		}
	}
	for _, key := range []any{sk, *sk} {
		if fmt.Sprint(key) != "lav.ProvingKey([REDACTED])" || fmt.Sprintf("%#v", key) != "lav.ProvingKey([REDACTED])" {
			t.Fatal("unexpected proving key formatting")
		}
	}
}

func TestEntropyFailures(t *testing.T) {
	short := func(n int) io.Reader { return bytes.NewReader(make([]byte, n)) }
	for _, n := range []int{0, 31, 32, 63} {
		if key, err := lav.GenerateKeyWithRand(short(n)); err == nil || key != nil {
			t.Fatal("accepted insufficient key entropy", n)
		}
	}
	params, err := lav.GeneratePublicParamsWithRand(short(32))
	if err != nil {
		t.Fatal(err)
	}
	key := params.NewProvingKey([32]byte{})
	if _, err := params.GenerateKeyWithRand(short(31)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("short shared-setup key seed", err)
	}
	if _, _, err := key.ProveWithRand(short(31), nil); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("short reference proof seed", err)
	}
	if _, _, err := packed.ProveWithRand(short(31), key, nil); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("short packed proof seed", err)
	}
	if _, _, err := compact.ProveWithRand(short(31), key, nil); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("short compact proof seed", err)
	}
	var uninitialized lav.ProvingKey
	if _, _, err := uninitialized.Prove(nil); err == nil {
		t.Fatal("accepted uninitialized key")
	}
	if uninitialized.VerifyingKey() != nil {
		t.Fatal("uninitialized verifying key")
	}
}

func TestConcurrentKeys(t *testing.T) {
	key, err := lav.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	vk := key.VerifyingKey()
	msg := []byte("one key, independent proof coins")
	for i := 0; i < 3; i++ {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			var seed [32]byte
			seed[0] = byte(i)
			v, p, err := key.ProveWithRand(bytes.NewReader(seed[:]), msg)
			if err != nil || !vk.Verify(msg, v, p) {
				t.Fatal("parallel reference proof", err)
			}
		})
	}
}
