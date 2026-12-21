# Parser benchmarks

Run from the repository root with stable Rust. This unpublished workspace
depends only on the local library.

```sh
cargo bench --locked --manifest-path bench/Cargo.toml
```

Each case checks the serialized origin or exact error before timing. The
harness doubles the iteration count until a warm-up batch takes at least
5 ms and reports the median of nine batches in nanoseconds per parse.
Input construction, formatting and verification are outside the timed loop.

The Referer size sweep uses total lengths of 64 B, 1 KiB and 64 KiB. Each
pair differs only in the final byte, a valid bracket or an incomplete escape.
Compare runs on the same machine and toolchain. Loop overhead can account
for a large part of the shortest timings.
