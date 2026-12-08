# LaV interoperability fixtures

The canonical reference is [Raymond K. Zhao's C implementation at 6d8a10c](https://gitlab.com/raykzhao/lav/-/commit/6d8a10c51cbedddbc315409a2308d48d874519cd). The [KAT driver at 64574f8](https://github.com/tarcieri/lav/commit/64574f85c576679eb3216ca71079829b0ede2b11) adds the vector generator and leaves the cryptographic code at that revision.

Running the following commands in the pinned C checkout reproduces `lav-kats.rsp` on x86-64 with AES-NI, AVX2 and FMA.

```sh
make kat
./kat --full > lav-kats.rsp
sha256sum lav-kats.rsp
```

The SHA-256 digest is `2e592aca65891e0ead5f18b2c2b43e1f935bee2efff0f03a918fc53593791085`. The three cases cover identical keys and messages with different proof coins and an empty message under an independent setup. The C driver supplies coefficients in decimal. There is no published C proof wire format.

The packed and compact files are unmodified [RustCrypto fixtures at 7870496](https://github.com/RustCrypto/VRFs/tree/787049661489632d31cb959cc2818dca573b482c/lav-vrf/tests/data). Packed files encode the C proof coefficients. Compact proofs use RustCrypto's separate experimental transcript. All six use the same setup, key, message and evaluation seeds as the C records.

## Live C verification

The normal Go tests use the checked-in vectors. To additionally have the original C verifier check a newly generated Go proof and reject a changed message, compile the adapter with the pinned x86-64 C sources and run the optional test from the Go module root. The Go driver uses experimental/cref.Export with the public setup and encoded verifying key. The C adapter reads a test-only binary layout and calls lav_verify using only public data.

```sh
ref=/path/to/lav
cc -O2 -mavx2 -mfma -maes \
  -I"$ref/lav" -I"$ref/rounding" -I"$ref/lanes_plus" -I"$ref/lanes" -I"$ref/prg" \
  testdata/c_verify.c "$ref"/lav/*.c "$ref"/rounding/*.c \
  "$ref"/lanes_plus/*.c "$ref"/lanes/*.c "$ref"/prg/*.c -o /tmp/lav-c-verify
LAV_C_VERIFIER=/tmp/lav-c-verify go test -count=1 -run TestLiveCVerifier .
```
