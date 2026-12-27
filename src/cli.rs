//! Command-line interface for `elf-inspector`.

use std::io::{Read, Write};

use crate::elf::Elf;
use crate::policy::Policy;

/// Run the `elf-inspector` command-line interface.
///
/// # Arguments
///
/// * `args` – the command-line arguments (including the program name as the
///   first element). Only `<file>`, `--format`, and `--strict` are recognized.
/// * `stdin` – standard input (unused).
/// * `stdout` – standard output for normal messages.
/// * `stderr` – standard error for error messages.
///
/// # Returns
///
/// Exit code: `0` if no findings (`--strict`) or successful, `1` if findings
/// exist, `2` if the file cannot be read or parsed, or on usage errors.
#[must_use]
pub fn run(
    args: Vec<String>,
    _stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let CliOptions {
        file,
        format,
        strict,
    } = match parse_args(args) {
        Ok(opts) => opts,
        Err(err) => {
            let _ = writeln!(stderr, "error: {err}");
            return 2;
        }
    };

    let data = match std::fs::read(&file) {
        Ok(bytes) => bytes,
        Err(err) => {
            let _ = writeln!(stderr, "error: cannot read {file}: {err}");
            return 2;
        }
    };

    let elf = match Elf::parse(&data) {
        Ok(elf) => elf,
        Err(err) => {
            let _ = writeln!(stderr, "error: {err}");
            return 2;
        }
    };

    let hardening = elf.hardening();
    let findings = if strict {
        Policy::strict().check(&hardening)
    } else {
        Vec::new()
    };

    match format {
        OutputFormat::Text => {
            let _ = writeln!(stdout, "RELRO: {:?}", hardening.relro);
            let _ = writeln!(stdout, "PIE: {:?}", hardening.pie);
            let _ = writeln!(stdout, "NX: {:?}", hardening.nx);
            let _ = writeln!(stdout, "Canary: {}", hardening.canary);
            let _ = writeln!(stdout, "RPATH: {:?}", hardening.rpath);
            let _ = writeln!(stdout, "RUNPATH: {:?}", hardening.runpath);
            for finding in &findings {
                let _ = writeln!(stdout, "{}: {}", finding.code, finding.message);
            }
        }
        OutputFormat::Json => {
            let json = serde_json::json!({
                "relro": format!("{:?}", hardening.relro),
                "pie": format!("{:?}", hardening.pie),
                "nx": format!("{:?}", hardening.nx),
                "canary": hardening.canary,
                "rpath": hardening.rpath,
                "runpath": hardening.runpath,
                "findings": findings
                    .iter()
                    .map(|f| {
                        serde_json::json!({
                            "code": f.code,
                            "message": f.message,
                        })
                    })
                    .collect::<Vec<_>>(),
            });
            let _ = writeln!(stdout, "{json}");
        }
    }

    i32::from(!findings.is_empty())
}

#[derive(Debug)]
enum OutputFormat {
    Text,
    Json,
}

#[derive(Debug)]
struct CliOptions {
    file: String,
    format: OutputFormat,
    strict: bool,
}

fn parse_args(args: Vec<String>) -> Result<CliOptions, String> {
    let mut file: Option<String> = None;
    let mut format = OutputFormat::Text;
    let mut strict = false;

    let mut iter = args.into_iter().skip(1); // skip program name
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--format" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "missing value for --format".to_string())?;
                format = match value.as_str() {
                    "text" => OutputFormat::Text,
                    "json" => OutputFormat::Json,
                    other => return Err(format!("unknown format: {other}")),
                };
            }
            "--strict" => {
                strict = true;
            }
            "--help" | "-h" => {
                return Err(
                    "usage: trysac-elf-inspector <file> [--format text|json] [--strict]"
                        .to_string(),
                );
            }
            _ => {
                if file.is_some() {
                    return Err("multiple files specified".to_string());
                }
                file = Some(arg.clone());
            }
        }
    }

    let file = file.ok_or_else(|| "no file specified".to_string())?;
    Ok(CliOptions {
        file,
        format,
        strict,
    })
}
