//! # elf-inspector
//!
//! A safe Rust library to inspect ELF files.
//!
//! It parses 32- and 64-bit ELF files in either byte order and provides iterators
//! over sections, segments, symbols and dynamic entries that borrow names from
//! the input buffer. Hardening features (RELRO, PIE, NX, stack canary, RPATH and
//! RUNPATH) are computed and a strict policy can report findings.
//!
//! # Example
//!
//! ```rust,no_run
//! use elf_inspector::{Elf, Policy};
//!
//! let data = std::fs::read("binary").unwrap();
//! let elf = Elf::parse(&data).unwrap();
//! let hardening = elf.hardening();
//! let findings = Policy::strict().check(&hardening);
//! for finding in findings {
//!     println!("{}: {}", finding.code, finding.message);
//! }
//! ```

#![warn(missing_docs)]
#![forbid(unsafe_code)]

mod elf;
mod error;
mod hardening;
mod policy;

pub mod cli;

pub use elf::{DynamicEntry, Elf, Section, Segment, Symbol};
pub use error::ElfError;
pub use hardening::{Hardening, Nx, Pie, Relro};
pub use policy::{Finding, Policy};
