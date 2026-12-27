//! CLI integration tests: launch the built binary.

mod support;

use std::process::Command;

use elf_inspector::Elf;
use support::{ElfClass, ElfWriter, ProgramHeaderSpec};

#[test]
fn elf_writer_builder_methods_produce_parseable_files() {
    let writer = ElfWriter::new32()
        .big_endian()
        .header_type(3)
        .section(".text", b"code")
        .program_header(ProgramHeaderSpec {
            segment_type: 1,
            segment_flags: 5,
            file_offset: 0,
            virtual_address: 0,
            physical_address: 0,
            file_size: 4,
            mem_size: 4,
        })
        .dynamic_entry(1, 0)
        .dynamic_strtab(b"\0")
        .symbol("main", 0, 0, 0, 0, 1);
    assert_eq!(writer.class(), ElfClass::ThirtyTwo);
    let bytes = writer.build();
    assert!(Elf::parse(&bytes).is_ok());

    let writer = ElfWriter::new64();
    assert_eq!(writer.class(), ElfClass::SixtyFour);
}

// The program `trysac-elf-inspector <file> --format text|json --strict` exits 0
// without findings, 1 with findings and 2 for a file it cannot read.
#[test]
fn cli_exit_codes_text_and_json() {
    let exe = env!("CARGO_BIN_EXE_trysac-elf-inspector");

    // Create a minimal valid ELF file using the test writer.
    let writer = ElfWriter::new64();
    let data = writer.build();
    let file_path = std::env::temp_dir().join("elf-inspector-test-valid");
    std::fs::write(&file_path, &data).unwrap();

    // No --strict: exit 0, text output.
    let output = Command::new(exe)
        .arg(&file_path)
        .arg("--format")
        .arg("text")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("RELRO:"));

    // --strict on a file with findings gives exit 1.
    let output = Command::new(exe)
        .arg(&file_path)
        .arg("--strict")
        .arg("--format")
        .arg("text")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("ELF001"));

    // JSON output.
    let output = Command::new(exe)
        .arg(&file_path)
        .arg("--format")
        .arg("json")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.starts_with('{'));
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert!(json["relro"].is_string());

    // File that cannot be read: exit 2.
    let output = Command::new(exe).arg("/nonexistent/file").output().unwrap();
    assert_eq!(output.status.code(), Some(2));

    // Clean up.
    std::fs::remove_file(&file_path).ok();
}

// The usage text names the installed binary, not the library crate.
#[test]
fn cli_help_names_installed_binary() {
    let exe = env!("CARGO_BIN_EXE_trysac-elf-inspector");
    let output = Command::new(exe).arg("--help").output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(text.contains("usage: trysac-elf-inspector <file>"));
}
