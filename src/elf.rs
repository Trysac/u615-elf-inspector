use crate::error::ElfError;

// ELF constants needed for parsing and hardening.
const EI_NIDENT: usize = 16;
const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];

const SHT_SYMTAB: u32 = 2;
const SHT_DYNAMIC: u32 = 6;
const SHT_DYNSYM: u32 = 11;

const DT_NULL: i64 = 0;
const DT_NEEDED: i64 = 1;
const DT_STRTAB: i64 = 5;
const DT_SONAME: i64 = 14;
const DT_RPATH: i64 = 15;
const DT_RUNPATH: i64 = 29;

fn file_len(data: &[u8]) -> u64 {
    u64::try_from(data.len()).unwrap_or(u64::MAX)
}

fn to_usize(value: u64) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

fn u32_to_usize(value: u32) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

/// Internal representation of endianness.
#[derive(Debug, Clone, Copy)]
enum Endian {
    Little,
    Big,
}

/// Internal representation of ELF class.
#[derive(Debug, Clone, Copy)]
enum Class {
    ThirtyTwo,
    SixtyFour,
}

/// Header of an ELF file.
#[derive(Debug, Clone, Copy)]
struct ElfHeader {
    kind: u16,
    phoff: u64,
    shoff: u64,
    phentsize: u16,
    phnum: u16,
    shentsize: u16,
    shnum: u16,
    shstrndx: u16,
}

/// Section header entry (internal).
#[derive(Debug, Clone, Copy)]
struct SectionHeaderRaw {
    name: u32,
    kind: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
    info: u32,
    addralign: u64,
    entsize: u64,
}

/// Program header entry (internal).
#[derive(Debug, Clone, Copy)]
struct ProgramHeaderRaw {
    kind: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    paddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
}

/// Symbol table entry (internal).
#[derive(Debug, Clone, Copy)]
struct SymbolEntryRaw {
    name: u32,
    value: u64,
    size: u64,
    info: u8,
    other: u8,
    shndx: u16,
}

/// Information about a symbol table section (internal).
#[derive(Debug, Clone)]
struct SymbolTableInfo {
    entries: Vec<SymbolEntryRaw>,
    strtab_offset: u64,
    strtab_size: u64,
}

/// Dynamic entry (internal).
#[derive(Debug, Clone, Copy)]
struct DynamicEntryRaw {
    tag: i64,
    value: u64,
}

/// A section of an ELF file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section<'a> {
    /// The section name, borrowed from the input.
    pub name: &'a str,
    /// Section type (`SHT_*`).
    pub sh_type: u32,
    /// Section flags (`SHF_*`).
    pub sh_flags: u64,
    /// Virtual address.
    pub sh_addr: u64,
    /// File offset of the section data.
    pub sh_offset: u64,
    /// Size in bytes.
    pub sh_size: u64,
    /// Link to another section.
    pub sh_link: u32,
    /// Extra information.
    pub sh_info: u32,
    /// Address alignment constraint.
    pub sh_addralign: u64,
    /// Entry size if the section holds a table.
    pub sh_entsize: u64,
}

/// A segment (program header) of an ELF file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    /// Segment type (`PT_*`).
    pub p_type: u32,
    /// Segment flags (`PF_*`).
    pub p_flags: u32,
    /// File offset of the segment data.
    pub p_offset: u64,
    /// Virtual address.
    pub p_vaddr: u64,
    /// Physical address.
    pub p_paddr: u64,
    /// Size in the file.
    pub p_filesz: u64,
    /// Size in memory.
    pub p_memsz: u64,
    /// Alignment constraint.
    pub p_align: u64,
}

/// A symbol from a symbol table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Symbol<'a> {
    /// Symbol name, borrowed from the input.
    pub name: &'a str,
    /// Symbol value (address).
    pub value: u64,
    /// Symbol size.
    pub size: u64,
    /// Symbol info (bind and type).
    pub info: u8,
    /// Symbol visibility and other attributes.
    pub other: u8,
    /// Section index the symbol is defined in.
    pub shndx: u16,
}

/// An entry from the dynamic section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicEntry<'a> {
    /// Dynamic tag (`DT_*`).
    pub tag: i64,
    /// Value of the entry.
    pub value: u64,
    /// Resolved name if this tag points to a string.
    pub name: Option<&'a str>,
}

/// A parsed ELF file.
///
/// The struct borrows the input buffer, so all iterators returned by its
/// methods borrow names directly from that buffer.
#[derive(Debug, Clone)]
pub struct Elf<'a> {
    data: &'a [u8],
    header: ElfHeader,
    sections: Vec<SectionHeaderRaw>,
    segments: Vec<ProgramHeaderRaw>,
    symbol_tables: Vec<SymbolTableInfo>,
    dynamic_entries: Vec<DynamicEntryRaw>,
    dynamic_strtab_offset: u64,
    dynamic_strtab_size: u64,
}

impl<'a> Elf<'a> {
    /// Parse an ELF file from the given byte slice.
    ///
    /// # Errors
    ///
    /// Returns [`ElfError`] if the data is not a valid ELF file, if any
    /// referenced table or value lies outside the buffer, or if the header
    /// contains unsupported values.
    pub fn parse(data: &'a [u8]) -> Result<Self, ElfError> {
        if data.len() < EI_NIDENT {
            return Err(ElfError::OutOfBounds {
                what: "ELF identification",
                offset: 0,
            });
        }
        if data[0..4] != ELF_MAGIC {
            return Err(ElfError::BadMagic);
        }

        let class = match data[4] {
            1 => Class::ThirtyTwo,
            2 => Class::SixtyFour,
            other => return Err(ElfError::UnsupportedClass(other)),
        };
        let endian = match data[5] {
            1 => Endian::Little,
            2 => Endian::Big,
            other => return Err(ElfError::UnsupportedEndian(other)),
        };

        let header = parse_header(data, class, endian)?;

        // Parse section headers.
        let mut sections = Vec::new();
        if header.shoff != 0 && header.shnum > 0 {
            let table_end = header
                .shoff
                .checked_add(u64::from(header.shentsize) * u64::from(header.shnum))
                .ok_or(ElfError::InvalidHeader("section header table overflows"))?;
            if table_end > file_len(data) {
                return Err(ElfError::OutOfBounds {
                    what: "section header table",
                    offset: to_usize(header.shoff),
                });
            }
            for i in 0..header.shnum {
                let off = header.shoff + u64::from(i) * u64::from(header.shentsize);
                sections.push(parse_section_header(data, off, class, endian)?);
            }
        }

        // Parse program headers.
        let mut segments = Vec::new();
        if header.phoff != 0 && header.phnum > 0 {
            let table_end = header
                .phoff
                .checked_add(u64::from(header.phentsize) * u64::from(header.phnum))
                .ok_or(ElfError::InvalidHeader("program header table overflows"))?;
            if table_end > file_len(data) {
                return Err(ElfError::OutOfBounds {
                    what: "program header table",
                    offset: to_usize(header.phoff),
                });
            }
            for i in 0..header.phnum {
                let off = header.phoff + u64::from(i) * u64::from(header.phentsize);
                segments.push(parse_program_header(data, off, class, endian)?);
            }
        }

        // Parse symbol tables.
        let symbol_tables = parse_symbol_tables(data, &sections, class, endian)?;

        // Parse dynamic section.
        let mut dynamic_entries = Vec::new();
        let mut dynamic_strtab_offset = 0;
        let mut dynamic_strtab_size = 0;
        if let Some(dynamic_section) = sections.iter().find(|section| section.kind == SHT_DYNAMIC) {
            let strtab_section =
                sections
                    .get(u32_to_usize(dynamic_section.link))
                    .ok_or(ElfError::InvalidHeader(
                        "dynamic section linked string table missing",
                    ))?;
            dynamic_strtab_offset = strtab_section.offset;
            dynamic_strtab_size = strtab_section.size;
            dynamic_entries = parse_dynamic_section(data, dynamic_section, class, endian)?;
        }

        Ok(Self {
            data,
            header,
            sections,
            segments,
            symbol_tables,
            dynamic_entries,
            dynamic_strtab_offset,
            dynamic_strtab_size,
        })
    }

    /// Return an iterator over the sections of this ELF file.
    #[must_use]
    pub fn sections(&self) -> SectionsIter<'a, '_> {
        SectionsIter {
            elf: self,
            index: 0,
        }
    }

    /// Return an iterator over the segments of this ELF file.
    #[must_use]
    pub fn segments(&self) -> SegmentsIter<'a, '_> {
        SegmentsIter {
            elf: self,
            index: 0,
        }
    }

    /// Return an iterator over all symbols from all symbol tables.
    #[must_use]
    pub fn symbols(&self) -> SymbolsIter<'a, '_> {
        SymbolsIter {
            elf: self,
            table_index: 0,
            entry_index: 0,
        }
    }

    /// Return an iterator over the entries of the dynamic section.
    #[must_use]
    pub fn dynamic(&self) -> DynamicIter<'a, '_> {
        DynamicIter {
            elf: self,
            index: 0,
        }
    }

    /// Compute hardening features for this ELF file.
    #[must_use]
    pub fn hardening(&self) -> crate::hardening::Hardening<'a> {
        crate::hardening::Hardening::from_elf(self)
    }

    /// Return the ELF type (`e_type`) field (internal use).
    pub(crate) fn elf_type(&self) -> u16 {
        self.header.kind
    }

    /// Return the dynamic string table offset and size (internal use).
    pub(crate) fn dynamic_strtab(&self) -> (u64, u64) {
        (self.dynamic_strtab_offset, self.dynamic_strtab_size)
    }

    /// Resolve a section name from the shstrtab (internal use).
    fn resolve_section_name(&self, section: &SectionHeaderRaw) -> Option<&'a str> {
        let shstrtab_index = usize::from(self.header.shstrndx);
        if shstrtab_index >= self.sections.len() {
            return None;
        }
        let shstrtab = &self.sections[shstrtab_index];
        self.read_string(shstrtab.offset, shstrtab.size, u64::from(section.name))
    }

    /// Read a NUL-terminated string from the given section data (internal use).
    pub(crate) fn read_string(
        &self,
        section_offset: u64,
        section_size: u64,
        string_offset: u64,
    ) -> Option<&'a str> {
        if string_offset >= section_size {
            return None;
        }
        let start = section_offset.checked_add(string_offset)?;
        let max_end = section_offset
            .checked_add(section_size)?
            .min(file_len(self.data));
        if start >= max_end {
            return None;
        }
        let mut end = start;
        while end < max_end && self.data.get(to_usize(end)).copied() != Some(0) {
            end += 1;
        }
        if end == max_end {
            // Unterminated string; return empty.
            return Some("");
        }
        let bytes = self.data.get(to_usize(start)..to_usize(end))?;
        std::str::from_utf8(bytes).ok()
    }
}

/// Iterator over sections.
pub struct SectionsIter<'a, 'e> {
    elf: &'e Elf<'a>,
    index: usize,
}

impl<'a> Iterator for SectionsIter<'a, '_> {
    type Item = Section<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.index >= self.elf.sections.len() {
            return None;
        }
        let raw = &self.elf.sections[self.index];
        self.index += 1;
        let name = self.elf.resolve_section_name(raw).unwrap_or("");
        Some(Section {
            name,
            sh_type: raw.kind,
            sh_flags: raw.flags,
            sh_addr: raw.addr,
            sh_offset: raw.offset,
            sh_size: raw.size,
            sh_link: raw.link,
            sh_info: raw.info,
            sh_addralign: raw.addralign,
            sh_entsize: raw.entsize,
        })
    }
}

/// Iterator over segments.
pub struct SegmentsIter<'a, 'e> {
    elf: &'e Elf<'a>,
    index: usize,
}

impl Iterator for SegmentsIter<'_, '_> {
    type Item = Segment;

    fn next(&mut self) -> Option<Self::Item> {
        if self.index >= self.elf.segments.len() {
            return None;
        }
        let raw = &self.elf.segments[self.index];
        self.index += 1;
        Some(Segment {
            p_type: raw.kind,
            p_flags: raw.flags,
            p_offset: raw.offset,
            p_vaddr: raw.vaddr,
            p_paddr: raw.paddr,
            p_filesz: raw.filesz,
            p_memsz: raw.memsz,
            p_align: raw.align,
        })
    }
}

/// Iterator over symbols.
pub struct SymbolsIter<'a, 'e> {
    elf: &'e Elf<'a>,
    table_index: usize,
    entry_index: usize,
}

impl<'a> Iterator for SymbolsIter<'a, '_> {
    type Item = Symbol<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.table_index >= self.elf.symbol_tables.len() {
                return None;
            }
            let table = &self.elf.symbol_tables[self.table_index];
            if self.entry_index >= table.entries.len() {
                self.table_index += 1;
                self.entry_index = 0;
                continue;
            }
            let entry = &table.entries[self.entry_index];
            self.entry_index += 1;
            let name = self
                .elf
                .read_string(
                    table.strtab_offset,
                    table.strtab_size,
                    u64::from(entry.name),
                )
                .unwrap_or("");
            return Some(Symbol {
                name,
                value: entry.value,
                size: entry.size,
                info: entry.info,
                other: entry.other,
                shndx: entry.shndx,
            });
        }
    }
}

/// Iterator over dynamic entries.
pub struct DynamicIter<'a, 'e> {
    elf: &'e Elf<'a>,
    index: usize,
}

impl<'a> Iterator for DynamicIter<'a, '_> {
    type Item = DynamicEntry<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.index >= self.elf.dynamic_entries.len() {
            return None;
        }
        let raw = &self.elf.dynamic_entries[self.index];
        self.index += 1;
        let name = if is_string_tag(raw.tag) {
            let (off, size) = self.elf.dynamic_strtab();
            self.elf.read_string(off, size, raw.value)
        } else {
            None
        };
        Some(DynamicEntry {
            tag: raw.tag,
            value: raw.value,
            name,
        })
    }
}

fn is_string_tag(tag: i64) -> bool {
    matches!(
        tag,
        DT_NEEDED | DT_SONAME | DT_RPATH | DT_RUNPATH | DT_STRTAB
    )
}

fn parse_header(data: &[u8], class: Class, endian: Endian) -> Result<ElfHeader, ElfError> {
    let mut off = EI_NIDENT;
    let kind = read_u16(data, off, endian, "ELF header")?;
    off += 2;
    let _machine = read_u16(data, off, endian, "ELF header")?;
    off += 2;
    let version = read_u32(data, off, endian, "ELF header")?;
    off += 4;

    let (program_offset, section_offset) = match class {
        Class::ThirtyTwo => {
            let _entry = read_u32(data, off, endian, "ELF header")?;
            off += 4;
            let program_offset = u64::from(read_u32(data, off, endian, "ELF header")?);
            off += 4;
            let section_offset = u64::from(read_u32(data, off, endian, "ELF header")?);
            off += 4;
            (program_offset, section_offset)
        }
        Class::SixtyFour => {
            let _entry = read_u64(data, off, endian, "ELF header")?;
            off += 8;
            let program_offset = read_u64(data, off, endian, "ELF header")?;
            off += 8;
            let section_offset = read_u64(data, off, endian, "ELF header")?;
            off += 8;
            (program_offset, section_offset)
        }
    };

    let _flags = read_u32(data, off, endian, "ELF header")?;
    off += 4;
    let ehsize = read_u16(data, off, endian, "ELF header")?;
    off += 2;
    let prog_ent_size = read_u16(data, off, endian, "ELF header")?;
    off += 2;
    let prog_count = read_u16(data, off, endian, "ELF header")?;
    off += 2;
    let sec_ent_size = read_u16(data, off, endian, "ELF header")?;
    off += 2;
    let sec_count = read_u16(data, off, endian, "ELF header")?;
    off += 2;
    let strtab_index = read_u16(data, off, endian, "ELF header")?;

    // Basic sanity checks.
    if ehsize == 0 {
        return Err(ElfError::InvalidHeader("e_ehsize is zero"));
    }
    if version != 1 {
        return Err(ElfError::InvalidHeader("unsupported ELF version"));
    }

    Ok(ElfHeader {
        kind,
        phoff: program_offset,
        shoff: section_offset,
        phentsize: prog_ent_size,
        phnum: prog_count,
        shentsize: sec_ent_size,
        shnum: sec_count,
        shstrndx: strtab_index,
    })
}

fn parse_section_header(
    data: &[u8],
    offset: u64,
    class: Class,
    endian: Endian,
) -> Result<SectionHeaderRaw, ElfError> {
    let off = to_usize(offset);
    let sh_name = read_u32(data, off, endian, "section header")?;
    let sh_type = read_u32(data, off + 4, endian, "section header")?;
    let mut pos = off + 8;

    let (sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize) =
        match class {
            Class::ThirtyTwo => {
                let flags = u64::from(read_u32(data, pos, endian, "section header")?);
                pos += 4;
                let addr = u64::from(read_u32(data, pos, endian, "section header")?);
                pos += 4;
                let section_offset = u64::from(read_u32(data, pos, endian, "section header")?);
                pos += 4;
                let size = u64::from(read_u32(data, pos, endian, "section header")?);
                pos += 4;
                let link = read_u32(data, pos, endian, "section header")?;
                pos += 4;
                let info = read_u32(data, pos, endian, "section header")?;
                pos += 4;
                let addralign = u64::from(read_u32(data, pos, endian, "section header")?);
                pos += 4;
                let entsize = u64::from(read_u32(data, pos, endian, "section header")?);
                (
                    flags,
                    addr,
                    section_offset,
                    size,
                    link,
                    info,
                    addralign,
                    entsize,
                )
            }
            Class::SixtyFour => {
                let flags = read_u64(data, pos, endian, "section header")?;
                pos += 8;
                let addr = read_u64(data, pos, endian, "section header")?;
                pos += 8;
                let section_offset = read_u64(data, pos, endian, "section header")?;
                pos += 8;
                let size = read_u64(data, pos, endian, "section header")?;
                pos += 8;
                let link = read_u32(data, pos, endian, "section header")?;
                pos += 4;
                let info = read_u32(data, pos, endian, "section header")?;
                pos += 4;
                let addralign = read_u64(data, pos, endian, "section header")?;
                pos += 8;
                let entsize = read_u64(data, pos, endian, "section header")?;
                (
                    flags,
                    addr,
                    section_offset,
                    size,
                    link,
                    info,
                    addralign,
                    entsize,
                )
            }
        };

    Ok(SectionHeaderRaw {
        name: sh_name,
        kind: sh_type,
        flags: sh_flags,
        addr: sh_addr,
        offset: sh_offset,
        size: sh_size,
        link: sh_link,
        info: sh_info,
        addralign: sh_addralign,
        entsize: sh_entsize,
    })
}

fn parse_program_header(
    data: &[u8],
    header_offset: u64,
    class: Class,
    endian: Endian,
) -> Result<ProgramHeaderRaw, ElfError> {
    let off = to_usize(header_offset);
    let p_type = read_u32(data, off, endian, "program header")?;
    let mut pos = off + 4;

    let (file_offset, virt_addr, phys_addr, file_size, mem_size, flags, align) = match class {
        Class::ThirtyTwo => {
            let file_offset = u64::from(read_u32(data, pos, endian, "program header")?);
            pos += 4;
            let virt_addr = u64::from(read_u32(data, pos, endian, "program header")?);
            pos += 4;
            let phys_addr = u64::from(read_u32(data, pos, endian, "program header")?);
            pos += 4;
            let file_size = u64::from(read_u32(data, pos, endian, "program header")?);
            pos += 4;
            let mem_size = u64::from(read_u32(data, pos, endian, "program header")?);
            pos += 4;
            let flags = read_u32(data, pos, endian, "program header")?;
            pos += 4;
            let align = u64::from(read_u32(data, pos, endian, "program header")?);
            (
                file_offset,
                virt_addr,
                phys_addr,
                file_size,
                mem_size,
                flags,
                align,
            )
        }
        Class::SixtyFour => {
            let flags = read_u32(data, pos, endian, "program header")?;
            pos += 4;
            let file_offset = read_u64(data, pos, endian, "program header")?;
            pos += 8;
            let virt_addr = read_u64(data, pos, endian, "program header")?;
            pos += 8;
            let phys_addr = read_u64(data, pos, endian, "program header")?;
            pos += 8;
            let file_size = read_u64(data, pos, endian, "program header")?;
            pos += 8;
            let mem_size = read_u64(data, pos, endian, "program header")?;
            pos += 8;
            let align = read_u64(data, pos, endian, "program header")?;
            (
                file_offset,
                virt_addr,
                phys_addr,
                file_size,
                mem_size,
                flags,
                align,
            )
        }
    };

    Ok(ProgramHeaderRaw {
        kind: p_type,
        flags,
        offset: file_offset,
        vaddr: virt_addr,
        paddr: phys_addr,
        filesz: file_size,
        memsz: mem_size,
        align,
    })
}

fn symbol_entry_size(class: Class) -> u64 {
    match class {
        Class::ThirtyTwo => 16,
        Class::SixtyFour => 24,
    }
}

fn parse_symbol_tables(
    data: &[u8],
    sections: &[SectionHeaderRaw],
    class: Class,
    endian: Endian,
) -> Result<Vec<SymbolTableInfo>, ElfError> {
    let mut symbol_tables = Vec::new();
    let symbol_entsize = symbol_entry_size(class);
    let max_total_symbols = file_len(data) / symbol_entsize;
    let mut total_symbols: u64 = 0;
    for section in sections {
        if section.kind != SHT_SYMTAB && section.kind != SHT_DYNSYM {
            continue;
        }
        let strtab_section =
            sections
                .get(u32_to_usize(section.link))
                .ok_or(ElfError::InvalidHeader(
                    "symbol table linked string table missing",
                ))?;
        let count = section.size / symbol_entsize;
        total_symbols = total_symbols
            .checked_add(count)
            .ok_or(ElfError::InvalidHeader("symbol table count overflows"))?;
        if total_symbols > max_total_symbols {
            return Err(ElfError::InvalidHeader(
                "total symbol table entries exceed file size",
            ));
        }
        let entries = parse_symbol_table(data, section, class, endian)?;
        symbol_tables.push(SymbolTableInfo {
            entries,
            strtab_offset: strtab_section.offset,
            strtab_size: strtab_section.size,
        });
    }
    Ok(symbol_tables)
}

fn parse_symbol_table(
    data: &[u8],
    section: &SectionHeaderRaw,
    class: Class,
    endian: Endian,
) -> Result<Vec<SymbolEntryRaw>, ElfError> {
    let entsize = symbol_entry_size(class);
    let count = section.size / entsize;
    let total_bytes = count
        .checked_mul(entsize)
        .ok_or(ElfError::InvalidHeader("symbol table overflows"))?;
    let end_offset = section
        .offset
        .checked_add(total_bytes)
        .ok_or(ElfError::InvalidHeader("symbol table overflows"))?;
    if end_offset > file_len(data) {
        return Err(ElfError::OutOfBounds {
            what: "symbol table",
            offset: to_usize(section.offset),
        });
    }
    let mut entries = Vec::with_capacity(to_usize(count));
    for i in 0..count {
        let off = section.offset + i * entsize;
        let off = to_usize(off);
        let st_name = read_u32(data, off, endian, "symbol table")?;
        let mut pos = off + 4;
        let (st_value, st_size, st_info, st_other, st_shndx) = match class {
            Class::ThirtyTwo => {
                let value = u64::from(read_u32(data, pos, endian, "symbol table")?);
                pos += 4;
                let size = u64::from(read_u32(data, pos, endian, "symbol table")?);
                pos += 4;
                let info = data[pos];
                let other = data[pos + 1];
                let shndx = read_u16(data, pos + 2, endian, "symbol table")?;
                (value, size, info, other, shndx)
            }
            Class::SixtyFour => {
                let info = data[pos];
                let other = data[pos + 1];
                let shndx = read_u16(data, pos + 2, endian, "symbol table")?;
                pos += 4;
                let value = read_u64(data, pos, endian, "symbol table")?;
                pos += 8;
                let size = read_u64(data, pos, endian, "symbol table")?;
                (value, size, info, other, shndx)
            }
        };
        entries.push(SymbolEntryRaw {
            name: st_name,
            value: st_value,
            size: st_size,
            info: st_info,
            other: st_other,
            shndx: st_shndx,
        });
    }
    Ok(entries)
}

fn parse_dynamic_section(
    data: &[u8],
    section: &SectionHeaderRaw,
    class: Class,
    endian: Endian,
) -> Result<Vec<DynamicEntryRaw>, ElfError> {
    let entsize: u64 = match class {
        Class::ThirtyTwo => 8,
        Class::SixtyFour => 16,
    };
    let count = section.size / entsize;
    let total_bytes = count
        .checked_mul(entsize)
        .ok_or(ElfError::InvalidHeader("dynamic section overflows"))?;
    let end_offset = section
        .offset
        .checked_add(total_bytes)
        .ok_or(ElfError::InvalidHeader("dynamic section overflows"))?;
    if end_offset > file_len(data) {
        return Err(ElfError::OutOfBounds {
            what: "dynamic section",
            offset: to_usize(section.offset),
        });
    }
    let mut entries = Vec::with_capacity(to_usize(count));
    for i in 0..count {
        let off = section.offset + i * entsize;
        let pos = to_usize(off);
        let (tag, value) = match class {
            Class::ThirtyTwo => {
                let tag = i64::from(read_u32(data, pos, endian, "dynamic section")?.cast_signed());
                let val = u64::from(read_u32(data, pos + 4, endian, "dynamic section")?);
                (tag, val)
            }
            Class::SixtyFour => {
                let tag = read_u64(data, pos, endian, "dynamic section")?.cast_signed();
                let val = read_u64(data, pos + 8, endian, "dynamic section")?;
                (tag, val)
            }
        };
        entries.push(DynamicEntryRaw { tag, value });
        if tag == DT_NULL {
            break;
        }
    }
    Ok(entries)
}

fn read_u16(
    data: &[u8],
    offset: usize,
    endian: Endian,
    what: &'static str,
) -> Result<u16, ElfError> {
    let end = offset
        .checked_add(2)
        .ok_or(ElfError::OutOfBounds { what, offset })?;
    if end > data.len() {
        return Err(ElfError::OutOfBounds { what, offset });
    }
    let bytes = [data[offset], data[offset + 1]];
    Ok(match endian {
        Endian::Little => u16::from_le_bytes(bytes),
        Endian::Big => u16::from_be_bytes(bytes),
    })
}

fn read_u32(
    data: &[u8],
    offset: usize,
    endian: Endian,
    what: &'static str,
) -> Result<u32, ElfError> {
    let end = offset
        .checked_add(4)
        .ok_or(ElfError::OutOfBounds { what, offset })?;
    if end > data.len() {
        return Err(ElfError::OutOfBounds { what, offset });
    }
    let bytes = [
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ];
    Ok(match endian {
        Endian::Little => u32::from_le_bytes(bytes),
        Endian::Big => u32::from_be_bytes(bytes),
    })
}

fn read_u64(
    data: &[u8],
    offset: usize,
    endian: Endian,
    what: &'static str,
) -> Result<u64, ElfError> {
    let end = offset
        .checked_add(8)
        .ok_or(ElfError::OutOfBounds { what, offset })?;
    if end > data.len() {
        return Err(ElfError::OutOfBounds { what, offset });
    }
    let bytes = [
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
        data[offset + 4],
        data[offset + 5],
        data[offset + 6],
        data[offset + 7],
    ];
    Ok(match endian {
        Endian::Little => u64::from_le_bytes(bytes),
        Endian::Big => u64::from_be_bytes(bytes),
    })
}
