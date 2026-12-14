# Fuzzing http-origin

Run from the crate root with a nightly toolchain and cargo-fuzz installed.
The fuzz crate is a separate, unpublished workspace. Its dependencies do not
enter the library's build or tests.

```sh
mkdir -p fuzz/corpus/origin
cargo +nightly fuzz run origin fuzz/corpus/origin fuzz/seeds -- -runs=1000000 -max_len=4096
```

The first directory collects new cases. The second contains hand-written seeds.
For a quick check on parser changes, use `-runs=10000`. Before release, replace
`-runs=1000000` with `-max_total_time=1800` for a 30-minute run. Keep the corpus
between runs.

## GitHub Actions

[The fuzz workflow](../.github/workflows/fuzz.yml) replays every seed on pull
requests and pushes to `main`, then fuzzes for 60 seconds. Daily and manual
runs fuzz for 30 minutes, reuse the generated corpus and report library
coverage from the seeds alone. Download failing inputs from the run's
artifacts and replay them locally with the commands below.

The [test workflow](../.github/workflows/tests.yml) separately requires 100%
library line and branch coverage from the integration tests. It uses the
`grcov` profile in [Cargo configuration](../.cargo/config.toml).

## What the target checks

Each UTF-8 input is tested as a complete field, after a scheme, and after a
known authority. The target checks that both parsers agree on bare origins,
that dropping a Referer path and query preserves the origin, and that formatting
and reparsing produces a stable value. It compares accepted schemes, typed hosts,
effective ports and serialized origins with the `url` crate. The comparison skips
domains with `xn--` labels only when `url` reports an IDNA error. Rejections by
http-origin can be intentional even when `url` accepts the input.

Inputs of at least three bytes also generate valid HTTP and HTTPS origins,
including DNS names, IPv4 and IPv6. Both parsers must accept the generated
origins. Case changes, leading port zeros and explicit default ports preserve
equality. Changing just the scheme, host or effective port must break it.
The target also checks error messages and writes origins to both undersized
and exact-size buffers.

## Replaying failures

Replay and minimize failures with the artifact path printed by libFuzzer.

```sh
cargo +nightly fuzz run origin "$artifact"
cargo +nightly fuzz tmin origin "$artifact"
```

Check the minimized input against the documented subset and add a regression
test to `tests/parse.rs` for any confirmed bug.

## Library coverage

With the nightly `llvm-tools-preview` component installed, run the following
from the crate root on macOS or Linux. The second replay writes a separate
profile so earlier corpus runs cannot inflate the seed coverage.

```sh
cargo +nightly fuzz coverage origin fuzz/seeds
host=$(rustc +nightly -vV | sed -n 's/^host: //p')
llvm="$(rustc +nightly --print sysroot)/lib/rustlib/$host/bin"
bin="target/$host/coverage/$host/release/origin"
LLVM_PROFILE_FILE=target/seeds.profraw "$bin" fuzz/seeds/*
"$llvm/llvm-profdata" merge -sparse target/seeds.profraw -o target/seeds.profdata
"$llvm/llvm-cov" report "$bin" -instr-profile=target/seeds.profdata "$PWD/src/lib.rs"
```

Replace `report` with `show` for per-line counts. The report measures the
library alone. Full line coverage does not imply every input or branch was tested.
