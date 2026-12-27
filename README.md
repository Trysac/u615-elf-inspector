# elf-inspector

A safe Rust utility to inspect ELF files and report their security hardening.

`elf-inspector` lists sections, segments, symbols and dynamic entries of ELF files
and computes hardening features: RELRO, PIE, NX, stack canary, RPATH and RUNPATH.
It is written entirely in safe Rust and never invokes external tools.

All fixtures used in tests are synthetic; no compiled system binary is included
in the repository. An optional test marked `#[ignore]` reads `/bin/ls` on Linux
and verifies parsing does not panic. The project is open-source, MIT licensed.

## Example

```rust
use elf_inspector::{Elf, Policy};

let data = std::fs::read("binary").unwrap();
let elf = Elf::parse(&data).unwrap();
let hardening = elf.hardening();
let findings = Policy::strict().check(&hardening);
for finding in findings {
    println!("{}: {}", finding.code, finding.message);
}
```

## Installation

Add this to your `Cargo.toml`:

```toml
[dependencies]
trysac-elf-inspector = { git = "https://github.com/Trysac/u615-elf-inspector" }
```

The package is `trysac-elf-inspector` and the library is imported as `elf_inspector`. The package is not published yet; install from the repository.

## Command-line usage

```
trysac-elf-inspector <file> --format text|json --strict
```

Exit codes: `0` no findings, `1` findings present, `2` file cannot be read or parsed.

## How to verify

Run the test suite:

```
cargo test
```

Run the quality gates:

```
cargo run --locked --manifest-path scripts/check/Cargo.toml
```

This will format-check, lint, run tests with coverage (threshold 80%), and
perform static analysis.
