#![forbid(unsafe_code)]

//! Pure-Rust bounds-checked binary header triage (ELF64, PE64, Mach-O 64) and ABI import validation.

use std::collections::HashSet;
use std::fmt::Write as _;

use resec_types::porting::{
    BinaryFormat, BinaryTriageReport, CallingConvention, ImportedSymbol, SectionSummary, TargetArch,
};
use sha2::{Digest, Sha256};

use crate::craft::check_safety_scope;

/// Computes the lowercase hex-encoded SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_bytes_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Validates imported symbol declarations for non-empty names, uniqueness, known conventions,
/// and standing repository safety-scope compliance.
///
/// # Errors
///
/// Returns an error describing the first malformed, duplicate, unknown-convention, or
/// safety-violating import.
pub fn validate_abi_imports(imports: &[ImportedSymbol]) -> Result<(), String> {
    let mut seen = HashSet::with_capacity(imports.len());
    for imp in imports {
        let module = imp.module.trim();
        let name = imp.name.trim();
        if module.is_empty() || name.is_empty() {
            return Err("imported symbol module and name must be non-empty".to_owned());
        }
        if imp.convention == CallingConvention::Unknown {
            return Err(format!(
                "imported symbol '{module}::{name}' cannot use Unknown calling convention"
            ));
        }
        check_safety_scope(module)?;
        check_safety_scope(name)?;
        if !seen.insert((module, name)) {
            return Err(format!("duplicate imported symbol '{module}::{name}'"));
        }
    }
    Ok(())
}

/// Performs bounds-checked container triage on `bytes` and pairs it with validated ABI imports.
///
/// # Errors
///
/// Returns an error if `artifact_path` is empty or violates safety scope, `bytes` is empty, or
/// `declared_imports` fails validation.
pub fn triage_binary_bytes(
    artifact_path: &str,
    bytes: &[u8],
    declared_imports: Vec<ImportedSymbol>,
) -> Result<BinaryTriageReport, String> {
    if artifact_path.trim().is_empty() {
        return Err("artifact_path must not be empty".to_owned());
    }
    check_safety_scope(artifact_path)?;
    if bytes.is_empty() {
        return Err("binary artifact bytes must not be empty".to_owned());
    }
    validate_abi_imports(&declared_imports)?;

    let sha256_hex = sha256_bytes_hex(bytes);
    let mut warnings = Vec::new();
    let parsed = parse_container_header(bytes, &mut warnings);

    Ok(BinaryTriageReport {
        artifact_path: artifact_path.to_owned(),
        sha256_hex,
        format: parsed.format,
        arch: parsed.arch,
        entry_point: parsed.entry_point,
        sections: parsed.sections,
        imports: declared_imports,
        warnings,
    })
}

struct ParsedHeader {
    format: BinaryFormat,
    arch: TargetArch,
    entry_point: u64,
    sections: Vec<SectionSummary>,
}

fn parse_container_header(bytes: &[u8], warnings: &mut Vec<String>) -> ParsedHeader {
    if bytes.get(0..4) == Some(b"\x7fELF") {
        return parse_elf64(bytes, warnings);
    }
    if bytes.get(0..2) == Some(b"MZ") {
        return parse_pe64(bytes, warnings);
    }
    if bytes.get(0..4) == Some(&[0xcf, 0xfa, 0xed, 0xfe]) {
        return parse_macho64(bytes, warnings);
    }
    warnings.push("unrecognized binary header magic; classified as Unknown".to_owned());
    ParsedHeader {
        format: BinaryFormat::Unknown,
        arch: TargetArch::Unknown,
        entry_point: 0,
        sections: Vec::new(),
    }
}

fn parse_elf64(bytes: &[u8], warnings: &mut Vec<String>) -> ParsedHeader {
    let mut parsed = ParsedHeader {
        format: BinaryFormat::Elf64,
        arch: TargetArch::Unknown,
        entry_point: 0,
        sections: Vec::new(),
    };
    if bytes.len() < 64 {
        warnings.push("truncated ELF64 header (< 64 bytes)".to_owned());
        return parsed;
    }
    if bytes.get(4) != Some(&2) || bytes.get(5) != Some(&1) {
        warnings.push("ELF header is not 64-bit little-endian".to_owned());
        return parsed;
    }
    let machine = read_u16_le(bytes, 18).unwrap_or(0);
    parsed.arch = match machine {
        0x3e => TargetArch::X86_64,
        0xb7 => TargetArch::Aarch64,
        other => {
            warnings.push(format!("unsupported ELF64 e_machine 0x{other:04x}"));
            TargetArch::Unknown
        }
    };
    parsed.entry_point = read_u64_le(bytes, 24).unwrap_or(0);
    parsed.sections = parse_elf64_sections(bytes, warnings);
    parsed
}

fn parse_elf64_sections(bytes: &[u8], warnings: &mut Vec<String>) -> Vec<SectionSummary> {
    let shoff_u64 = read_u64_le(bytes, 40).unwrap_or(0);
    let shentsize = usize::from(read_u16_le(bytes, 58).unwrap_or(0));
    let shnum = usize::from(read_u16_le(bytes, 60).unwrap_or(0));
    if shoff_u64 == 0 || shnum == 0 {
        return Vec::new();
    }
    let Ok(shoff) = usize::try_from(shoff_u64) else {
        warnings.push("ELF64 e_shoff exceeds addressable usize".to_owned());
        return Vec::new();
    };
    if shentsize < 64 {
        warnings.push("ELF64 e_shentsize smaller than 64 bytes".to_owned());
        return Vec::new();
    }
    let Some(table_bytes) = shentsize.checked_mul(shnum) else {
        warnings.push("ELF64 section header table size overflow".to_owned());
        return Vec::new();
    };
    if shoff.saturating_add(table_bytes) > bytes.len() {
        warnings.push("ELF64 section header table truncated beyond file length".to_owned());
        return Vec::new();
    }

    let mut sections = Vec::with_capacity(shnum);
    for idx in 0..shnum {
        let base = shoff + idx * shentsize;
        let flags = read_u64_le(bytes, base + 8).unwrap_or(0);
        let offset = read_u64_le(bytes, base + 24).unwrap_or(0);
        let size = read_u64_le(bytes, base + 32).unwrap_or(0);
        sections.push(SectionSummary {
            name: format!("section_{idx}"),
            offset,
            size,
            executable: (flags & 0x4) != 0,
            writable: (flags & 0x1) != 0,
        });
    }
    sections
}

fn parse_pe64(bytes: &[u8], warnings: &mut Vec<String>) -> ParsedHeader {
    let mut parsed = ParsedHeader {
        format: BinaryFormat::Pe64,
        arch: TargetArch::Unknown,
        entry_point: 0,
        sections: Vec::new(),
    };
    let Some(e_lfanew) = read_u32_le(bytes, 0x3c).and_then(|v| usize::try_from(v).ok()) else {
        warnings.push("truncated DOS header missing e_lfanew".to_owned());
        return parsed;
    };
    if bytes.get(e_lfanew..e_lfanew.saturating_add(24)).is_none()
        || bytes.get(e_lfanew..e_lfanew + 4) != Some(b"PE\0\0")
    {
        warnings.push("invalid or truncated PE signature".to_owned());
        return parsed;
    }

    let coff = e_lfanew + 4;
    let machine = read_u16_le(bytes, coff).unwrap_or(0);
    parsed.arch = match machine {
        0x8664 => TargetArch::X86_64,
        0xaa64 => TargetArch::Aarch64,
        other => {
            warnings.push(format!("unsupported PE COFF machine 0x{other:04x}"));
            TargetArch::Unknown
        }
    };
    let num_sections = usize::from(read_u16_le(bytes, coff + 2).unwrap_or(0));
    let opt_size = usize::from(read_u16_le(bytes, coff + 16).unwrap_or(0));
    let opt_off = coff + 20;
    if opt_size >= 20 && opt_off.saturating_add(opt_size) <= bytes.len() {
        if read_u16_le(bytes, opt_off) == Some(0x020b) {
            parsed.entry_point = u64::from(read_u32_le(bytes, opt_off + 16).unwrap_or(0));
        } else {
            warnings.push("PE optional header is not PE32+ (0x020b)".to_owned());
        }
    } else {
        warnings.push("PE optional header truncated".to_owned());
    }
    parsed.sections = parse_pe_sections(bytes, opt_off + opt_size, num_sections, warnings);
    parsed
}

fn parse_pe_sections(
    bytes: &[u8],
    table_off: usize,
    num_sections: usize,
    warnings: &mut Vec<String>,
) -> Vec<SectionSummary> {
    if num_sections == 0 {
        return Vec::new();
    }
    let Some(table_bytes) = num_sections.checked_mul(40) else {
        warnings.push("PE section table size overflow".to_owned());
        return Vec::new();
    };
    if table_off.saturating_add(table_bytes) > bytes.len() {
        warnings.push("PE section table truncated beyond file length".to_owned());
        return Vec::new();
    }

    let mut sections = Vec::with_capacity(num_sections);
    for idx in 0..num_sections {
        let base = table_off + idx * 40;
        let raw_name = bytes.get(base..base + 8).unwrap_or(&[]);
        let end = raw_name
            .iter()
            .position(|b| *b == 0)
            .unwrap_or(raw_name.len());
        let name = String::from_utf8_lossy(&raw_name[..end]).into_owned();
        let size = u64::from(read_u32_le(bytes, base + 16).unwrap_or(0));
        let offset = u64::from(read_u32_le(bytes, base + 20).unwrap_or(0));
        let chars = read_u32_le(bytes, base + 36).unwrap_or(0);
        sections.push(SectionSummary {
            name: if name.is_empty() {
                format!("section_{idx}")
            } else {
                name
            },
            offset,
            size,
            executable: (chars & 0x2000_0000) != 0,
            writable: (chars & 0x8000_0000) != 0,
        });
    }
    sections
}

fn parse_macho64(bytes: &[u8], warnings: &mut Vec<String>) -> ParsedHeader {
    let mut parsed = ParsedHeader {
        format: BinaryFormat::MachO64,
        arch: TargetArch::Unknown,
        entry_point: 0,
        sections: Vec::new(),
    };
    if bytes.len() < 32 {
        warnings.push("truncated Mach-O 64 header (< 32 bytes)".to_owned());
        return parsed;
    }
    let cputype = read_u32_le(bytes, 4).unwrap_or(0);
    parsed.arch = match cputype {
        0x0100_0007 => TargetArch::X86_64,
        0x0100_000c => TargetArch::Aarch64,
        other => {
            warnings.push(format!("unsupported Mach-O 64 cputype 0x{other:08x}"));
            TargetArch::Unknown
        }
    };
    parsed
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    let arr: [u8; 2] = slice.try_into().ok()?;
    Some(u16::from_le_bytes(arr))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes.get(offset..offset.checked_add(8)?)?;
    let arr: [u8; 8] = slice.try_into().ok()?;
    Some(u64::from_le_bytes(arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_bytes_hex_matches_empty_and_non_empty() {
        assert_eq!(
            sha256_bytes_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(sha256_bytes_hex(b"resec").len(), 64);
    }
}
