# Live Rust interoperability

From the Go module root, build this test helper with Rust 1.87 or later on a CPU supported by the Rust prover. This uses the published `lav-vrf` 0.1.1 with both experimental profiles enabled.

```sh
interop_build=$(mktemp -d)
cargo build --locked --release --manifest-path testdata/rust-interop/Cargo.toml --target-dir "$interop_build"
LAV_RUST_INTEROP="$interop_build/release/lav-interop" go test -count=1 -run '^TestLiveRustInterop$' .
```

Go and Rust each generate an independent random setup, key, binary message, packed proof, and compact proof. They exchange public inputs and serialized proofs in a temporary directory. Each verifier parses its peer's public key and VRF output, accepts the two original proofs, and rejects both for a changed message. The regular Go tests use checked-in fixtures and run without Rust.
