package core

import (
	"encoding/hex"
	"os"
	"strconv"
	"strings"
	"testing"
)

// Secret coefficients are absent from the public Go API. Check them against
// the original C key-generation vectors independently of public-key equality.
func TestCSecretKeys(t *testing.T) {
	data, err := os.ReadFile("../../testdata/lav-kats.rsp")
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range strings.Split(strings.TrimSpace(string(data)), "\n\n") {
		fields := map[string]string{}
		for _, line := range strings.Split(record, "\n") {
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				t.Fatal("malformed C KAT")
			}
			fields[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
		t.Run(fields["count"], func(t *testing.T) {
			seed := func(name string) [32]byte {
				b, err := hex.DecodeString(fields[name])
				if err != nil || len(b) != 32 {
					t.Fatalf("malformed %s", name)
				}
				return [32]byte(b)
			}
			sk := NewPublicParams(seed("param_seed")).NewProvingKey(seed("key_seed"))
			want := strings.Fields(fields["sk.s"])
			if len(want) != len(sk.s)*len(sk.s[0]) {
				t.Fatal("wrong secret length")
			}
			for i := range sk.s {
				for j, x := range sk.s[i] {
					if strconv.FormatInt(x, 10) != want[i*len(sk.s[i])+j] {
						t.Fatalf("secret coefficient [%d][%d] differs from C", i, j)
					}
				}
			}
		})
	}
}
