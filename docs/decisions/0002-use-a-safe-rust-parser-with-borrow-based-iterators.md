# Use a safe Rust parser with borrow-based iterators

Status: accepted (generated, pending human review)

## Context

The utility must inspect ELF files without invoking external tools and must never panic on arbitrary input.

## Decision

Implement a pure Rust parser that borrows file data and returns iterators yielding views with borrowed names. All offsets and sizes are validated, and errors are typed.

## Consequences

The library is safe by construction; no unsafe code. Iterators have lifetimes tied to the parsed ELF buffer. The CLI wraps the library and handles file I/O separately.
