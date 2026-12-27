//! A minimal ELF writer for test fixtures.

/// ELF class for generated files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfClass {
    /// 32-bit ELF.
    ThirtyTwo,
    /// 64-bit ELF.
    SixtyFour,
}

/// Byte order for generated files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfEndian {
    /// Little-endian.
    Little,
    /// Big-endian.
    Big,
}

/// A builder that produces synthetic ELF files for tests.
pub struct ElfWriter {
    class: ElfClass,
    endian: ElfEndian,
    header_type: u16,
    sections: Vec<(String, Vec<u8>)>,
    program_headers: Vec<ProgramHeaderSpec>,
    dynamic_entries: Vec<(i64, u64)>,
    dynamic_strtab: Option<Vec<u8>>,
    symbols: Vec<SymbolSpec>,
}

struct ProgramHeaderSpec {
    segment_type: u32,
    segment_flags: u32,
    file_offset: u64,
    virtual_address: u64,
    physical_address: u64,
    file_size: u64,
    mem_size: u64,
}

struct SymbolSpec {
    name: String,
    value: u64,
    size: u64,
    info: u8,
    other: u8,
    shndx: u16,
}

struct SectionSpec {
    name: String,
    sh_type: u32,
    data: Vec<u8>,
    sh_link: u32,
    sh_entsize: u64,
}

struct Layout {
    is_64: bool,
    header_size: usize,
    program_header_size: usize,
    section_header_size: usize,
    program_count: usize,
    program_table_offset: usize,
    section_table_offset: usize,
    offsets: Vec<usize>,
}

const SHT_PROGBITS: u32 = 1;
const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHT_DYNAMIC: u32 = 6;

impl ElfWriter {
    /// Create a new writer for a 32-bit little-endian ELF.
    #[must_use]
    pub fn new32() -> Self {
        Self {
            class: ElfClass::ThirtyTwo,
            endian: ElfEndian::Little,
            header_type: 2, // ET_EXEC
            sections: Vec::new(),
            program_headers: Vec::new(),
            dynamic_entries: Vec::new(),
            dynamic_strtab: None,
            symbols: Vec::new(),
        }
    }

    /// Create a new writer for a 64-bit little-endian ELF.
    #[must_use]
    pub fn new64() -> Self {
        Self {
            class: ElfClass::SixtyFour,
            endian: ElfEndian::Little,
            header_type: 2,
            sections: Vec::new(),
            program_headers: Vec::new(),
            dynamic_entries: Vec::new(),
            dynamic_strtab: None,
            symbols: Vec::new(),
        }
    }

    /// Choose the byte order of the generated ELF.
    #[must_use]
    pub fn endian(mut self, endian: ElfEndian) -> Self {
        self.endian = endian;
        self
    }

    /// Generate a big-endian ELF.
    #[must_use]
    pub fn big_endian(self) -> Self {
        self.endian(ElfEndian::Big)
    }

    /// Add a section with the given name and data.
    #[must_use]
    pub fn section(mut self, name: &str, data: &[u8]) -> Self {
        self.sections.push((name.to_string(), data.to_vec()));
        self
    }

    /// Set the ELF header `e_type` field.
    #[must_use]
    pub fn header_type(mut self, e_type: u16) -> Self {
        self.header_type = e_type;
        self
    }

    /// Add a program header entry.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn program_header(
        mut self,
        segment_type: u32,
        segment_flags: u32,
        file_offset: u64,
        virtual_address: u64,
        physical_address: u64,
        file_size: u64,
        mem_size: u64,
    ) -> Self {
        self.program_headers.push(ProgramHeaderSpec {
            segment_type,
            segment_flags,
            file_offset,
            virtual_address,
            physical_address,
            file_size,
            mem_size,
        });
        self
    }

    /// Add a dynamic entry (tag, value).
    #[must_use]
    pub fn dynamic_entry(mut self, tag: i64, value: u64) -> Self {
        self.dynamic_entries.push((tag, value));
        self
    }

    /// Set the dynamic string table data.
    #[must_use]
    pub fn dynamic_strtab(mut self, data: &[u8]) -> Self {
        self.dynamic_strtab = Some(data.to_vec());
        self
    }

    /// Add a symbol.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn symbol(
        mut self,
        name: &str,
        value: u64,
        size: u64,
        info: u8,
        other: u8,
        shndx: u16,
    ) -> Self {
        self.symbols.push(SymbolSpec {
            name: name.to_string(),
            value,
            size,
            info,
            other,
            shndx,
        });
        self
    }

    /// Return the class of the generated ELF.
    #[must_use]
    pub fn class(&self) -> ElfClass {
        self.class
    }

    fn append_symbol_sections(&self, built: &mut Vec<SectionSpec>, is_64: bool) {
        if self.symbols.is_empty() {
            return;
        }
        let endian = self.endian;
        let symbol_ent_size: u64 = if is_64 { 24 } else { 16 };
        let mut strtab: Vec<u8> = Vec::new();
        let mut name_offsets: Vec<u32> = Vec::new();
        for spec in &self.symbols {
            name_offsets.push(u32::try_from(strtab.len()).unwrap_or(u32::MAX));
            strtab.extend_from_slice(spec.name.as_bytes());
            strtab.push(0);
        }
        let symbol_strtab_index = u32::try_from(built.len()).unwrap_or(u32::MAX);
        built.push(SectionSpec {
            name: ".strtab".to_string(),
            sh_type: SHT_STRTAB,
            data: strtab,
            sh_link: 0,
            sh_entsize: 0,
        });

        let mut symtab: Vec<u8> = Vec::new();
        for (i, spec) in self.symbols.iter().enumerate() {
            push_u32(&mut symtab, name_offsets[i], endian);
            if is_64 {
                symtab.push(spec.info);
                symtab.push(spec.other);
                push_u16(&mut symtab, spec.shndx, endian);
                push_u64(&mut symtab, spec.value, endian);
                push_u64(&mut symtab, spec.size, endian);
            } else {
                push_u32(
                    &mut symtab,
                    u32::try_from(spec.value).unwrap_or(u32::MAX),
                    endian,
                );
                push_u32(
                    &mut symtab,
                    u32::try_from(spec.size).unwrap_or(u32::MAX),
                    endian,
                );
                symtab.push(spec.info);
                symtab.push(spec.other);
                push_u16(&mut symtab, spec.shndx, endian);
            }
        }
        built.push(SectionSpec {
            name: ".symtab".to_string(),
            sh_type: SHT_SYMTAB,
            data: symtab,
            sh_link: symbol_strtab_index,
            sh_entsize: symbol_ent_size,
        });
    }

    fn append_dynamic_sections(&self, built: &mut Vec<SectionSpec>, is_64: bool) {
        if self.dynamic_entries.is_empty() && self.dynamic_strtab.is_none() {
            return;
        }
        let endian = self.endian;
        let dynamic_ent_size: u64 = if is_64 { 16 } else { 8 };
        let mut dynstr = self.dynamic_strtab.clone().unwrap_or_default();
        if dynstr.is_empty() {
            dynstr.push(0);
        }
        let dynamic_strtab_index = u32::try_from(built.len()).unwrap_or(u32::MAX);
        built.push(SectionSpec {
            name: ".dynstr".to_string(),
            sh_type: SHT_STRTAB,
            data: dynstr,
            sh_link: 0,
            sh_entsize: 0,
        });

        let mut dynamic: Vec<u8> = Vec::new();
        for (tag, value) in &self.dynamic_entries {
            if is_64 {
                push_u64(&mut dynamic, tag.cast_unsigned(), endian);
                push_u64(&mut dynamic, *value, endian);
            } else {
                let tag_u32 = u32::try_from(tag.cast_unsigned()).unwrap_or(u32::MAX);
                push_u32(&mut dynamic, tag_u32, endian);
                push_u32(
                    &mut dynamic,
                    u32::try_from(*value).unwrap_or(u32::MAX),
                    endian,
                );
            }
        }
        // DT_NULL terminator.
        if is_64 {
            push_u64(&mut dynamic, 0, endian);
            push_u64(&mut dynamic, 0, endian);
        } else {
            push_u32(&mut dynamic, 0, endian);
            push_u32(&mut dynamic, 0, endian);
        }
        built.push(SectionSpec {
            name: ".dynamic".to_string(),
            sh_type: SHT_DYNAMIC,
            data: dynamic,
            sh_link: dynamic_strtab_index,
            sh_entsize: dynamic_ent_size,
        });
    }

    fn build_sections(&self, is_64: bool) -> (Vec<SectionSpec>, Vec<u32>) {
        let mut built: Vec<SectionSpec> = Vec::new();
        for (name, data) in &self.sections {
            built.push(SectionSpec {
                name: name.clone(),
                sh_type: SHT_PROGBITS,
                data: data.clone(),
                sh_link: 0,
                sh_entsize: 0,
            });
        }
        self.append_symbol_sections(&mut built, is_64);
        self.append_dynamic_sections(&mut built, is_64);

        let shstrtab_index = built.len();
        built.push(SectionSpec {
            name: ".shstrtab".to_string(),
            sh_type: SHT_STRTAB,
            data: Vec::new(),
            sh_link: 0,
            sh_entsize: 0,
        });

        let mut shstrtab: Vec<u8> = Vec::new();
        let mut name_offsets: Vec<u32> = Vec::new();
        for spec in &built {
            name_offsets.push(u32::try_from(shstrtab.len()).unwrap_or(u32::MAX));
            shstrtab.extend_from_slice(spec.name.as_bytes());
            shstrtab.push(0);
        }
        built[shstrtab_index].data = shstrtab;
        (built, name_offsets)
    }

    /// Build the ELF file as bytes.
    #[must_use]
    pub fn build(&self) -> Vec<u8> {
        let is_64 = self.class == ElfClass::SixtyFour;
        let (built, name_offsets) = self.build_sections(is_64);
        let header_size: usize = if is_64 { 64 } else { 52 };
        let program_header_size: usize = if is_64 { 56 } else { 32 };
        let section_header_size: usize = if is_64 { 64 } else { 40 };
        let program_count = self.program_headers.len();
        let program_table_offset = if program_count == 0 { 0 } else { header_size };
        let data_start = header_size + program_header_size * program_count;

        let mut offsets: Vec<usize> = Vec::with_capacity(built.len());
        let mut cursor = data_start;
        for spec in &built {
            offsets.push(cursor);
            cursor += spec.data.len();
        }
        let layout = Layout {
            is_64,
            header_size,
            program_header_size,
            section_header_size,
            program_count,
            program_table_offset,
            section_table_offset: cursor,
            offsets,
        };

        let mut bytes: Vec<u8> = Vec::new();
        write_elf_header(
            &mut bytes,
            self.header_type,
            self.endian,
            &layout,
            built.len(),
        );
        write_program_headers(&mut bytes, &self.program_headers, is_64, self.endian);
        for spec in &built {
            bytes.extend_from_slice(&spec.data);
        }
        write_section_headers(&mut bytes, &built, &name_offsets, &layout, self.endian);
        bytes
    }
}

fn write_elf_header(
    out: &mut Vec<u8>,
    header_type: u16,
    endian: ElfEndian,
    layout: &Layout,
    section_count: usize,
) {
    out.extend_from_slice(&[0x7f, b'E', b'L', b'F']);
    out.push(if layout.is_64 { 2 } else { 1 });
    out.push(match endian {
        ElfEndian::Little => 1,
        ElfEndian::Big => 2,
    });
    out.push(1); // version
    out.extend_from_slice(&[0; 9]);

    push_u16(out, header_type, endian);
    push_u16(out, 0, endian); // e_machine
    push_u32(out, 1, endian); // e_version
    if layout.is_64 {
        push_u64(out, 0, endian); // e_entry
        push_u64(
            out,
            u64::try_from(layout.program_table_offset).unwrap_or(u64::MAX),
            endian,
        );
        push_u64(
            out,
            u64::try_from(layout.section_table_offset).unwrap_or(u64::MAX),
            endian,
        );
    } else {
        push_u32(out, 0, endian);
        push_u32(
            out,
            u32::try_from(layout.program_table_offset).unwrap_or(u32::MAX),
            endian,
        );
        push_u32(
            out,
            u32::try_from(layout.section_table_offset).unwrap_or(u32::MAX),
            endian,
        );
    }
    push_u32(out, 0, endian); // e_flags
    push_u16(
        out,
        u16::try_from(layout.header_size).unwrap_or(u16::MAX),
        endian,
    );
    push_u16(
        out,
        u16::try_from(layout.program_header_size).unwrap_or(u16::MAX),
        endian,
    );
    push_u16(
        out,
        u16::try_from(layout.program_count).unwrap_or(u16::MAX),
        endian,
    );
    push_u16(
        out,
        u16::try_from(layout.section_header_size).unwrap_or(u16::MAX),
        endian,
    );
    push_u16(
        out,
        u16::try_from(section_count).unwrap_or(u16::MAX),
        endian,
    );
    let shstrtab_index = section_count.saturating_sub(1);
    push_u16(
        out,
        u16::try_from(shstrtab_index).unwrap_or(u16::MAX),
        endian,
    );
}

fn write_program_headers(
    out: &mut Vec<u8>,
    headers: &[ProgramHeaderSpec],
    is_64: bool,
    endian: ElfEndian,
) {
    for ph in headers {
        if is_64 {
            push_u32(out, ph.segment_type, endian);
            push_u32(out, ph.segment_flags, endian);
            push_u64(out, ph.file_offset, endian);
            push_u64(out, ph.virtual_address, endian);
            push_u64(out, ph.physical_address, endian);
            push_u64(out, ph.file_size, endian);
            push_u64(out, ph.mem_size, endian);
            push_u64(out, 0, endian);
        } else {
            push_u32(out, ph.segment_type, endian);
            push_u32(
                out,
                u32::try_from(ph.file_offset).unwrap_or(u32::MAX),
                endian,
            );
            push_u32(
                out,
                u32::try_from(ph.virtual_address).unwrap_or(u32::MAX),
                endian,
            );
            push_u32(
                out,
                u32::try_from(ph.physical_address).unwrap_or(u32::MAX),
                endian,
            );
            push_u32(out, u32::try_from(ph.file_size).unwrap_or(u32::MAX), endian);
            push_u32(out, u32::try_from(ph.mem_size).unwrap_or(u32::MAX), endian);
            push_u32(out, ph.segment_flags, endian);
            push_u32(out, 0, endian);
        }
    }
}

fn write_section_headers(
    out: &mut Vec<u8>,
    built: &[SectionSpec],
    name_offsets: &[u32],
    layout: &Layout,
    endian: ElfEndian,
) {
    for (i, spec) in built.iter().enumerate() {
        push_u32(out, name_offsets[i], endian);
        push_u32(out, spec.sh_type, endian);
        if layout.is_64 {
            push_u64(out, 0, endian); // sh_flags
            push_u64(out, 0, endian); // sh_addr
            push_u64(
                out,
                u64::try_from(layout.offsets[i]).unwrap_or(u64::MAX),
                endian,
            );
            push_u64(
                out,
                u64::try_from(spec.data.len()).unwrap_or(u64::MAX),
                endian,
            );
            push_u32(out, spec.sh_link, endian);
            push_u32(out, 0, endian); // sh_info
            push_u64(out, 1, endian); // sh_addralign
            push_u64(out, spec.sh_entsize, endian);
        } else {
            push_u32(out, 0, endian);
            push_u32(out, 0, endian);
            push_u32(
                out,
                u32::try_from(layout.offsets[i]).unwrap_or(u32::MAX),
                endian,
            );
            push_u32(
                out,
                u32::try_from(spec.data.len()).unwrap_or(u32::MAX),
                endian,
            );
            push_u32(out, spec.sh_link, endian);
            push_u32(out, 0, endian);
            push_u32(out, 1, endian);
            push_u32(
                out,
                u32::try_from(spec.sh_entsize).unwrap_or(u32::MAX),
                endian,
            );
        }
    }
}

fn push_u16(out: &mut Vec<u8>, value: u16, endian: ElfEndian) {
    match endian {
        ElfEndian::Little => out.extend_from_slice(&value.to_le_bytes()),
        ElfEndian::Big => out.extend_from_slice(&value.to_be_bytes()),
    }
}

fn push_u32(out: &mut Vec<u8>, value: u32, endian: ElfEndian) {
    match endian {
        ElfEndian::Little => out.extend_from_slice(&value.to_le_bytes()),
        ElfEndian::Big => out.extend_from_slice(&value.to_be_bytes()),
    }
}

fn push_u64(out: &mut Vec<u8>, value: u64, endian: ElfEndian) {
    match endian {
        ElfEndian::Little => out.extend_from_slice(&value.to_le_bytes()),
        ElfEndian::Big => out.extend_from_slice(&value.to_be_bytes()),
    }
}
