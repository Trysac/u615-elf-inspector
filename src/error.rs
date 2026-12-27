use std::fmt;

/// Errors that can occur while parsing an ELF file.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ElfError {
    /// The first four bytes are not the ELF magic number `7f 45 4c 46`.
    BadMagic,
    /// A referenced table or value lies outside the input buffer.
    OutOfBounds {
        /// What was being read when the out-of-bounds access was detected.
        what: &'static str,
        /// The byte offset that was outside the buffer.
        offset: usize,
    },
    /// Unsupported ELF class byte (not 1 for 32-bit or 2 for 64-bit).
    UnsupportedClass(u8),
    /// Unsupported byte order byte (not 1 for little-endian or 2 for big-endian).
    UnsupportedEndian(u8),
    /// The ELF header contains an invalid or inconsistent value.
    InvalidHeader(&'static str),
}

impl fmt::Display for ElfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMagic => f.write_str("bad ELF magic"),
            Self::OutOfBounds { what, offset } => {
                write!(f, "{what} out of bounds at offset {offset}")
            }
            Self::UnsupportedClass(class) => write!(f, "unsupported ELF class {class}"),
            Self::UnsupportedEndian(endian) => write!(f, "unsupported ELF byte order {endian}"),
            Self::InvalidHeader(reason) => write!(f, "invalid ELF header: {reason}"),
        }
    }
}

impl std::error::Error for ElfError {}
