# Architecture

`elf-inspector` is a safe Rust library and CLI for inspecting ELF files.

## Design

The library parses ELF headers, section headers, program headers, symbol tables
and the dynamic section from a byte slice. All offsets and sizes are validated;
invalid data yields a typed [`ElfError`] rather than panicking. Iterators over
sections, segments, symbols and dynamic entries borrow names directly from the
input buffer, avoiding unnecessary allocations.

Hardening features are computed on demand via [`Elf::hardening`]. A [`Policy`]
checks a [`Hardening`] report and returns [`Finding`]s with machine-readable codes
ELF001–ELF006.

The CLI (`src/main.rs`) is a thin wrapper over `cli::run`. It reads a file,
parses it, optionally applies the strict policy, and prints results as text or
JSON. Exit codes encode success, findings, and read/parse errors.

## Safety

No `unsafe` code is used. All parsing reads are bounds-checked. The writer used
in tests (`tests/support/elf_writer.rs`) creates synthetic files only; the
repository contains no real binaries.

## Decisions

- Use a hand-written parser instead of an existing crate to keep dependencies
  minimal and control the safety invariants.
- Store the input buffer and expose iterators that borrow from it, enabling
  zero-copy name resolution.
