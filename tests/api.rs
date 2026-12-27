//! Tests of the public API, from outside the crate.

use proptest::prelude::*;

mod support;

use elf_inspector::{Elf, ElfError, Finding, Nx, Pie, Policy, Relro};
use support::{ElfWriter, ProgramHeaderSpec};

#[test]
fn parse_accepts_32_and_64_and_rejects_bad_magic() {
    let bytes = ElfWriter::new32().build();
    assert!(Elf::parse(&bytes).is_ok());

    let bytes = ElfWriter::new64().build();
    assert!(Elf::parse(&bytes).is_ok());

    let mut bad = bytes;
    bad[0] = 0x00;
    assert_eq!(Elf::parse(&bad).err(), Some(ElfError::BadMagic));
}

#[test]
fn parse_accepts_32_bit_big_endian() {
    let writer = ElfWriter::new32()
        .big_endian()
        .header_type(3) // ET_DYN
        .section(".rodata", b"data")
        .program_header(ProgramHeaderSpec {
            segment_type: 0x6474_e551,
            segment_flags: 0x6,
            file_offset: 0x40,
            virtual_address: 0x1000,
            physical_address: 0x1000,
            file_size: 8,
            mem_size: 16,
        })
        .dynamic_entry(29, 0) // DT_RUNPATH
        .dynamic_strtab(b"/opt/be32\0")
        .symbol("__stack_chk_fail", 0x2000, 12, 0x11, 0x0, 1);
    let bytes = writer.build();
    let elf = Elf::parse(&bytes).unwrap();

    // Header fields (e_type, table offsets) decoded as big-endian.
    let hardening = elf.hardening();
    assert_eq!(hardening.pie, Pie::SharedObject);
    assert_eq!(hardening.nx, Nx::Enabled);
    assert_eq!(hardening.runpath, Some("/opt/be32"));
    assert!(hardening.canary);

    let section = elf.sections().find(|s| s.name == ".rodata").unwrap();
    assert_eq!(section.sh_size, 4);

    let segment = elf.segments().find(|s| s.p_type == 0x6474_e551).unwrap();
    assert_eq!(segment.p_flags, 0x6);
    assert_eq!(segment.p_offset, 0x40);
    assert_eq!(segment.p_vaddr, 0x1000);
    assert_eq!(segment.p_filesz, 8);
    assert_eq!(segment.p_memsz, 16);

    let symbol = elf
        .symbols()
        .find(|s| s.name == "__stack_chk_fail")
        .unwrap();
    assert_eq!(symbol.value, 0x2000);
    assert_eq!(symbol.size, 12);
    assert_eq!(symbol.info, 0x11);
    assert_eq!(symbol.other, 0x0);
    assert_eq!(symbol.shndx, 1);

    let entry = elf.dynamic().find(|d| d.tag == 29).unwrap();
    assert_eq!(entry.name, Some("/opt/be32"));
}

#[test]
fn parse_accepts_64_bit_big_endian() {
    let writer = ElfWriter::new64()
        .big_endian()
        .header_type(3) // ET_DYN
        .section(".text", b"code")
        .program_header(ProgramHeaderSpec {
            segment_type: 0x6474_e551,
            segment_flags: 0x6,
            file_offset: 0x1_0000_0001,
            virtual_address: 0x7fff_0000_1000,
            physical_address: 0x7fff_0000_2000,
            file_size: 0x1234,
            mem_size: 0x5678,
        })
        .dynamic_entry(15, 0) // DT_RPATH
        .dynamic_strtab(b"/opt/be64\0")
        .symbol("__stack_chk_fail", 0x1_0000_0002, 0x40, 0x12, 0x1, 2);
    let bytes = writer.build();
    let elf = Elf::parse(&bytes).unwrap();

    // Header fields (e_type, table offsets) decoded as big-endian.
    let hardening = elf.hardening();
    assert_eq!(hardening.pie, Pie::SharedObject);
    assert_eq!(hardening.nx, Nx::Enabled);
    assert_eq!(hardening.rpath, Some("/opt/be64"));
    assert!(hardening.canary);

    let section = elf.sections().find(|s| s.name == ".text").unwrap();
    assert_eq!(section.sh_size, 4);

    let segment = elf.segments().find(|s| s.p_type == 0x6474_e551).unwrap();
    assert_eq!(segment.p_flags, 0x6);
    assert_eq!(segment.p_offset, 0x1_0000_0001);
    assert_eq!(segment.p_vaddr, 0x7fff_0000_1000);
    assert_eq!(segment.p_paddr, 0x7fff_0000_2000);
    assert_eq!(segment.p_filesz, 0x1234);
    assert_eq!(segment.p_memsz, 0x5678);

    let symbol = elf
        .symbols()
        .find(|s| s.name == "__stack_chk_fail")
        .unwrap();
    assert_eq!(symbol.value, 0x1_0000_0002);
    assert_eq!(symbol.size, 0x40);
    assert_eq!(symbol.info, 0x12);
    assert_eq!(symbol.other, 0x1);
    assert_eq!(symbol.shndx, 2);

    let entry = elf.dynamic().find(|d| d.tag == 15).unwrap();
    assert_eq!(entry.name, Some("/opt/be64"));
}

#[test]
#[ignore = "reads /bin/ls on Linux"]
fn parses_bin_ls_without_panicking() {
    let data = std::fs::read("/bin/ls").expect("/bin/ls should be readable on Linux");
    let _ = Elf::parse(&data);
}

#[test]
fn magic_bytes_are_7f_45_4c_46() {
    let bytes = ElfWriter::new64().build();
    assert_eq!(
        &bytes[..4],
        &[0x7f, 0x45, 0x4c, 0x46],
        "ELF magic is 7f 45 4c 46"
    );
}

#[test]
fn iterators_borrow_names_from_the_input() {
    let writer = ElfWriter::new64().section(".text", b"code");
    let data = writer.build();
    let elf = Elf::parse(&data).unwrap();

    // Sections borrow names from the input buffer.
    let text_section = elf.sections().find(|s| s.name == ".text").unwrap();
    assert_eq!(text_section.name, ".text");

    // The name points into the original data (lifetime is tied to `data`).
    let name_ptr = text_section.name.as_ptr();
    assert!(data.as_ptr_range().contains(&name_ptr));
}

#[test]
fn offsets_checked_out_of_bounds() {
    // Create a valid ELF and then corrupt an offset.
    let writer = ElfWriter::new32();
    let mut data = writer.build();
    // Corrupt e_shoff to point beyond the file.
    let shoff_offset = match writer.class() {
        support::ElfClass::ThirtyTwo => 32,
        support::ElfClass::SixtyFour => 40,
    };
    data[shoff_offset] = 0xff;
    data[shoff_offset + 1] = 0xff;
    data[shoff_offset + 2] = 0xff;
    data[shoff_offset + 3] = 0x7f;
    let result = Elf::parse(&data);
    assert!(matches!(
        result,
        Err(ElfError::OutOfBounds {
            what: "section header table",
            ..
        })
    ));

    // Arbitrary bytes never panic.
    proptest!(ProptestConfig::with_cases(100), |(bytes in prop::collection::vec(any::<u8>(), 0..1024))| {
        let _ = Elf::parse(&bytes);
    });
}

#[test]
fn out_of_bounds_error_reports_what_and_offset() {
    // A table outside the file yields `ElfError::OutOfBounds { what, offset }`.
    let mut bytes = ElfWriter::new64().build();
    bytes[40..48].copy_from_slice(&4096u64.to_le_bytes());
    let err = Elf::parse(&bytes).unwrap_err();
    let debug = format!("{err:?}");
    let ElfError::OutOfBounds { what, offset } = err else {
        panic!("expected ElfError::OutOfBounds {{ what, offset }}, got {debug}");
    };
    assert_eq!(what, "section header table");
    assert_eq!(offset, 4096);
}

#[test]
fn hardening_relro_full_partial_none() {
    // Full RELRO: GNU_RELRO + BIND_NOW.
    let writer = ElfWriter::new64()
        .program_header(ProgramHeaderSpec {
            segment_type: 0x6474_e552,
            segment_flags: 0,
            file_offset: 0,
            virtual_address: 0,
            physical_address: 0,
            file_size: 0,
            mem_size: 0,
        }) // PT_GNU_RELRO
        .dynamic_entry(24, 1); // DT_BIND_NOW != 0
    let data = writer.build();
    let elf = Elf::parse(&data).unwrap();
    assert_eq!(elf.hardening().relro, Relro::Full);

    // Partial: GNU_RELRO only.
    let writer = ElfWriter::new64().program_header(ProgramHeaderSpec {
        segment_type: 0x6474_e552,
        segment_flags: 0,
        file_offset: 0,
        virtual_address: 0,
        physical_address: 0,
        file_size: 0,
        mem_size: 0,
    });
    let data = writer.build();
    let elf = Elf::parse(&data).unwrap();
    assert_eq!(elf.hardening().relro, Relro::Partial);

    // None: no GNU_RELRO.
    let writer = ElfWriter::new64();
    let data = writer.build();
    let elf = Elf::parse(&data).unwrap();
    assert_eq!(elf.hardening().relro, Relro::None);
}

#[test]
fn hardening_pie_yes_no_sharedobject() {
    // PIE: ET_DYN + DF_1_PIE.
    let writer = ElfWriter::new64()
        .header_type(3) // ET_DYN
        .dynamic_entry(0x6fff_fffb, 0x0800_0000); // DT_FLAGS_1 with DF_1_PIE
    let data = writer.build();
    let elf = Elf::parse(&data).unwrap();
    assert_eq!(elf.hardening().pie, Pie::Yes);

    // Shared object: ET_DYN without DF_1_PIE.
    let writer = ElfWriter::new64().header_type(3);
    let data = writer.build();
    let elf = Elf::parse(&data).unwrap();
    assert_eq!(elf.hardening().pie, Pie::SharedObject);

    // Non-PIE: ET_EXEC (2).
    let writer = ElfWriter::new64().header_type(2);
    let data = writer.build();
    let elf = Elf::parse(&data).unwrap();
    assert_eq!(elf.hardening().pie, Pie::No);
}

#[test]
fn hardening_pie_uses_pt_interp_fallback() {
    // ET_DYN with PT_INTERP and no DF_1_PIE is a PIE.
    let writer = ElfWriter::new64()
        .header_type(3)
        .program_header(ProgramHeaderSpec {
            segment_type: 3,
            segment_flags: 0,
            file_offset: 0,
            virtual_address: 0,
            physical_address: 0,
            file_size: 0,
            mem_size: 0,
        }); // PT_INTERP
    let data = writer.build();
    let elf = Elf::parse(&data).unwrap();
    assert_eq!(elf.hardening().pie, Pie::Yes, "PT_INTERP fallback");
}

#[test]
fn hardening_nx_enabled_disabled_missing() {
    // Enabled: PT_GNU_STACK without PF_X.
    let writer = ElfWriter::new64().program_header(ProgramHeaderSpec {
        segment_type: 0x6474_e551,
        segment_flags: 0x6,
        file_offset: 0,
        virtual_address: 0,
        physical_address: 0,
        file_size: 0,
        mem_size: 0,
    }); // flags=6 (RW)
    let data = writer.build();
    let elf = Elf::parse(&data).unwrap();
    assert_eq!(elf.hardening().nx, Nx::Enabled);

    // Disabled: PT_GNU_STACK with PF_X.
    let writer = ElfWriter::new64().program_header(ProgramHeaderSpec {
        segment_type: 0x6474_e551,
        segment_flags: 0x7,
        file_offset: 0,
        virtual_address: 0,
        physical_address: 0,
        file_size: 0,
        mem_size: 0,
    }); // flags=7 (RWX)
    let data = writer.build();
    let elf = Elf::parse(&data).unwrap();
    assert_eq!(elf.hardening().nx, Nx::Disabled);

    // Missing: no PT_GNU_STACK.
    let writer = ElfWriter::new64();
    let data = writer.build();
    let elf = Elf::parse(&data).unwrap();
    assert_eq!(elf.hardening().nx, Nx::Missing);
}

#[test]
fn hardening_canary_rpath_runpath() {
    // Canary present via symbol.
    let writer = ElfWriter::new64().symbol("__stack_chk_fail", 0, 0, 0, 0, 0);
    let data = writer.build();
    let elf = Elf::parse(&data).unwrap();
    assert!(elf.hardening().canary);

    // RPATH and RUNPATH exact strings.
    let writer = ElfWriter::new64()
        .dynamic_entry(15, 0) // DT_RPATH, offset 0 in strtab
        .dynamic_entry(29, 6) // DT_RUNPATH, offset 6
        .dynamic_strtab(b"/lib/\0/usr/lib\0");
    let data = writer.build();
    let elf = Elf::parse(&data).unwrap();
    let hardening = elf.hardening();
    assert_eq!(hardening.rpath, Some("/lib/"));
    assert_eq!(hardening.runpath, Some("/usr/lib"));
}

#[test]
fn policy_strict_returns_one_finding_per_rule_codes_elf001_to_elf006() {
    // Build a hardening report that violates all six rules.
    let hardening = elf_inspector::Hardening {
        relro: Relro::None,
        pie: Pie::No,
        nx: Nx::Missing,
        canary: false,
        rpath: Some("/bad"),
        runpath: Some("/bad2"),
    };
    let findings: Vec<Finding> = Policy::strict().check(&hardening);
    assert_eq!(findings.len(), 6);
    let codes: Vec<_> = findings.iter().map(|f| f.code).collect();
    assert_eq!(
        codes,
        vec!["ELF001", "ELF002", "ELF003", "ELF004", "ELF005", "ELF006"]
    );
}

proptest! {
    #[test]
    fn random_sections_read_back_same_names_and_sizes(
        sections in prop::collection::vec(
            ("[a-zA-Z][a-zA-Z0-9_.-]*", prop::collection::vec(any::<u8>(), 0..16)),
            0..8
        )
    ) {
        let mut writer = ElfWriter::new64();
        for (name, data) in &sections {
            writer = writer.section(name, data);
        }
        let bytes = writer.build();
        let elf = Elf::parse(&bytes).unwrap();
        let got: Vec<_> = elf
            .sections()
            .map(|s| {
                (
                    s.name.to_string(),
                    usize::try_from(s.sh_size).unwrap_or(usize::MAX),
                )
            })
            .collect();
        // Filter out the shstrtab section (added by the writer) to compare
        // only user-specified sections.
        let user_got: Vec<_> = got
            .into_iter()
            .filter(|(name, _)| name != ".shstrtab")
            .collect();
        let user_expected: Vec<_> = sections
            .iter()
            .map(|(name, data)| (name.clone(), data.len()))
            .collect();
        prop_assert_eq!(user_got, user_expected);
    }
}
