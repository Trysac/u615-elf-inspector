use crate::elf::Elf;

// Reuse constants from elf.rs by importing them (they are private, so
// duplicate minimal needed ones here).
const PT_INTERP: u32 = 3;
const PT_GNU_RELRO: u32 = 0x6474_e552;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PF_X: u32 = 1;
const DT_BIND_NOW: i64 = 24;
const DT_RPATH: i64 = 15;
const DT_RUNPATH: i64 = 29;
const DT_FLAGS: i64 = 30;
const DT_FLAGS_1: i64 = 0x6fff_fffb;
const DF_BIND_NOW: u64 = 0x8;
const DF_1_NOW: u64 = 0x1;
const DF_1_PIE: u64 = 0x0800_0000;
const ET_DYN: u16 = 3;

/// RELRO status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relro {
    /// Full RELRO: `PT_GNU_RELRO` present and `BIND_NOW` set.
    Full,
    /// Partial RELRO: `PT_GNU_RELRO` present but `BIND_NOW` not set.
    Partial,
    /// No RELRO: `PT_GNU_RELRO` absent.
    None,
}

/// Position-independent executable status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pie {
    /// The file is a PIE executable (`ET_DYN` with `DF_1_PIE`).
    Yes,
    /// The file is a non-PIE executable (`ET_EXEC`).
    No,
    /// The file is a shared object (`ET_DYN` without `DF_1_PIE`).
    SharedObject,
}

/// Non-executable stack status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nx {
    /// The stack is non-executable.
    Enabled,
    /// The stack is executable.
    Disabled,
    /// There is no `PT_GNU_STACK` segment.
    Missing,
}

/// Hardening features of an ELF file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hardening<'a> {
    /// RELRO status.
    pub relro: Relro,
    /// PIE status.
    pub pie: Pie,
    /// NX (non-executable stack) status.
    pub nx: Nx,
    /// Whether the stack canary is present.
    pub canary: bool,
    /// Exact RPATH string if present.
    pub rpath: Option<&'a str>,
    /// Exact RUNPATH string if present.
    pub runpath: Option<&'a str>,
}

impl<'a> Hardening<'a> {
    pub(crate) fn from_elf(elf: &Elf<'a>) -> Self {
        let relro = Self::compute_relro(elf);
        let pie = Self::compute_pie(elf);
        let nx = Self::compute_nx(elf);
        let canary = Self::compute_canary(elf);
        let (rpath, runpath) = Self::compute_rpath_runpath(elf);
        Self {
            relro,
            pie,
            nx,
            canary,
            rpath,
            runpath,
        }
    }

    fn has_segment(elf: &Elf<'_>, p_type: u32) -> bool {
        elf.segments().any(|segment| segment.p_type == p_type)
    }

    fn dynamic_flags(elf: &Elf<'_>, tag: i64) -> Option<u64> {
        elf.dynamic()
            .find(|entry| entry.tag == tag)
            .map(|entry| entry.value)
    }

    fn compute_relro(elf: &Elf<'_>) -> Relro {
        let has_relro = Self::has_segment(elf, PT_GNU_RELRO);
        let base_flags = Self::dynamic_flags(elf, DT_FLAGS).unwrap_or(0);
        let extended_flags = Self::dynamic_flags(elf, DT_FLAGS_1).unwrap_or(0);
        let has_bind_now_entry = elf.dynamic().any(|entry| entry.tag == DT_BIND_NOW);
        let bind_now_enabled =
            base_flags & DF_BIND_NOW != 0 || extended_flags & DF_1_NOW != 0 || has_bind_now_entry;

        match (has_relro, bind_now_enabled) {
            (true, true) => Relro::Full,
            (true, false) => Relro::Partial,
            (false, _) => Relro::None,
        }
    }

    fn compute_pie(elf: &Elf<'_>) -> Pie {
        let file_type = elf.elf_type();
        if file_type == ET_DYN {
            let flags_1 = Self::dynamic_flags(elf, DT_FLAGS_1).unwrap_or(0);
            if flags_1 & DF_1_PIE != 0 || Self::has_segment(elf, PT_INTERP) {
                Pie::Yes
            } else {
                Pie::SharedObject
            }
        } else {
            Pie::No
        }
    }

    fn compute_nx(elf: &Elf<'_>) -> Nx {
        let gnu_stack = elf
            .segments()
            .find(|segment| segment.p_type == PT_GNU_STACK);
        match gnu_stack {
            Some(segment) => {
                if segment.p_flags & PF_X != 0 {
                    Nx::Disabled
                } else {
                    Nx::Enabled
                }
            }
            None => Nx::Missing,
        }
    }

    fn compute_canary(elf: &Elf<'_>) -> bool {
        elf.symbols()
            .any(|symbol| symbol.name == "__stack_chk_fail")
    }

    fn compute_rpath_runpath(elf: &Elf<'a>) -> (Option<&'a str>, Option<&'a str>) {
        let mut rpath = None;
        let mut runpath = None;
        for entry in elf.dynamic() {
            if entry.tag == DT_RPATH {
                rpath = entry.name;
            } else if entry.tag == DT_RUNPATH {
                runpath = entry.name;
            }
        }
        (rpath, runpath)
    }
}
