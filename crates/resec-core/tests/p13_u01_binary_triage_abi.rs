#![forbid(unsafe_code)]

use resec_types::porting::{AbiType, BinaryFormat, CallingConvention, ImportedSymbol, TargetArch};

use resec_core::porting::{triage_binary_bytes, validate_abi_imports};

fn synthetic_elf64_x86_64(entry: u64) -> Vec<u8> {
    let mut buf = vec![0_u8; 128];
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2;
    buf[5] = 1;
    buf[18..20].copy_from_slice(&0x3e_u16.to_le_bytes());
    buf[24..32].copy_from_slice(&entry.to_le_bytes());
    buf[40..48].copy_from_slice(&64_u64.to_le_bytes());
    buf[58..60].copy_from_slice(&64_u16.to_le_bytes());
    buf[60..62].copy_from_slice(&1_u16.to_le_bytes());
    buf[72..80].copy_from_slice(&0x4_u64.to_le_bytes());
    buf[88..96].copy_from_slice(&128_u64.to_le_bytes());
    buf[96..104].copy_from_slice(&32_u64.to_le_bytes());
    buf
}

fn synthetic_pe64_aarch64(entry_rva: u32) -> Vec<u8> {
    let mut buf = vec![0_u8; 256];
    buf[0..2].copy_from_slice(b"MZ");
    buf[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
    let pe = 0x80;
    buf[pe..pe + 4].copy_from_slice(b"PE\0\0");
    buf[pe + 4..pe + 6].copy_from_slice(&0xaa64_u16.to_le_bytes());
    buf[pe + 6..pe + 8].copy_from_slice(&1_u16.to_le_bytes());
    buf[pe + 20..pe + 22].copy_from_slice(&24_u16.to_le_bytes());
    let opt = pe + 24;
    buf[opt..opt + 2].copy_from_slice(&0x020b_u16.to_le_bytes());
    buf[opt + 16..opt + 20].copy_from_slice(&entry_rva.to_le_bytes());
    let sec = opt + 24;
    buf[sec..sec + 5].copy_from_slice(b".text");
    buf[sec + 16..sec + 20].copy_from_slice(&64_u32.to_le_bytes());
    buf[sec + 20..sec + 24].copy_from_slice(&192_u32.to_le_bytes());
    buf[sec + 36..sec + 40].copy_from_slice(&0x2000_0000_u32.to_le_bytes());
    buf
}

fn synthetic_macho64_x86_64() -> Vec<u8> {
    let mut buf = vec![0_u8; 32];
    buf[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
    buf[4..8].copy_from_slice(&0x0100_0007_u32.to_le_bytes());
    buf
}

fn sample_import(name: &str) -> ImportedSymbol {
    ImportedSymbol {
        module: "libsample".to_owned(),
        name: name.to_owned(),
        convention: CallingConvention::SysVAmd64,
        params: vec![AbiType::Buffer, AbiType::U64],
        return_type: AbiType::I32,
        required: true,
    }
}

#[test]
fn triages_elf64_pe64_and_macho64_containers_with_sections() {
    let elf = triage_binary_bytes(
        "bin/sample.elf",
        &synthetic_elf64_x86_64(0x40_1000),
        vec![sample_import("decode_frame")],
    )
    .expect("elf triage");
    assert_eq!(elf.format, BinaryFormat::Elf64);
    assert_eq!(elf.arch, TargetArch::X86_64);
    assert_eq!(elf.entry_point, 0x40_1000);
    assert_eq!(elf.sections.len(), 1);
    assert!(elf.sections[0].executable);
    assert!(elf.warnings.is_empty());

    let pe = triage_binary_bytes(
        "bin/sample.exe",
        &synthetic_pe64_aarch64(0x1200),
        Vec::new(),
    )
    .expect("pe triage");
    assert_eq!(pe.format, BinaryFormat::Pe64);
    assert_eq!(pe.arch, TargetArch::Aarch64);
    assert_eq!(pe.entry_point, 0x1200);
    assert_eq!(pe.sections[0].name, ".text");
    assert!(pe.sections[0].executable);

    let macho = triage_binary_bytes("bin/sample.dylib", &synthetic_macho64_x86_64(), Vec::new())
        .expect("macho triage");
    assert_eq!(macho.format, BinaryFormat::MachO64);
    assert_eq!(macho.arch, TargetArch::X86_64);
}

#[test]
fn triage_handles_truncated_and_unknown_inputs_and_enforces_abi_and_safety() {
    let truncated = triage_binary_bytes("bin/trunc.elf", b"\x7fELF\x02\x01", Vec::new())
        .expect("truncated elf returns warning instead of panicking");
    assert_eq!(truncated.format, BinaryFormat::Elf64);
    assert_eq!(truncated.arch, TargetArch::Unknown);
    assert!(!truncated.warnings.is_empty());

    let unknown =
        triage_binary_bytes("bin/blob.bin", b"NOT_A_BINARY_HEADER", Vec::new()).expect("unknown");
    assert_eq!(unknown.format, BinaryFormat::Unknown);
    assert!(!unknown.warnings.is_empty());

    let dup = vec![sample_import("dup_fn"), sample_import("dup_fn")];
    assert!(validate_abi_imports(&dup).is_err());

    let mut unknown_conv = sample_import("bad_conv");
    unknown_conv.convention = CallingConvention::Unknown;
    assert!(validate_abi_imports(&[unknown_conv]).is_err());

    assert!(triage_binary_bytes("bin/drm bypass.bin", b"MZ\0\0", Vec::new()).is_err());
    let unsafe_imp = sample_import("firmware key helper");
    assert!(validate_abi_imports(&[unsafe_imp]).is_err());
}
