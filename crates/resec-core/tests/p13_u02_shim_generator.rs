#![forbid(unsafe_code)]

use resec_types::porting::{AbiType, CallingConvention, ImportedSymbol};
use resec_types::sentinel::SecurityGatePolicy;

use resec_core::porting::{
    calling_convention_arg_registers, generate_shims, render_shim_module, triage_binary_bytes,
};

fn import_symbol(module: &str, name: &str, conv: CallingConvention) -> ImportedSymbol {
    ImportedSymbol {
        module: module.to_owned(),
        name: name.to_owned(),
        convention: conv,
        params: vec![AbiType::Ptr, AbiType::Buffer, AbiType::U32],
        return_type: AbiType::I32,
        required: true,
    }
}

#[test]
fn generates_clean_room_shims_across_conventions_and_renders_safe_module() {
    assert_eq!(
        calling_convention_arg_registers(CallingConvention::SysVAmd64)[0],
        "rdi"
    );
    assert_eq!(
        calling_convention_arg_registers(CallingConvention::Win64)[0],
        "rcx"
    );
    assert_eq!(
        calling_convention_arg_registers(CallingConvention::Aapcs64)[0],
        "x0"
    );

    let triage = triage_binary_bytes(
        "bin/libcodec.so",
        b"\x7fELF\x02\x01",
        vec![
            import_symbol(
                "libcodec",
                "decode_audio_frame",
                CallingConvention::SysVAmd64,
            ),
            import_symbol("libmath", "scale_samples", CallingConvention::Win64),
        ],
    )
    .expect("triage");

    let policy = SecurityGatePolicy::default();
    let win_shims = generate_shims(&triage, CallingConvention::Win64, &policy).expect("win shims");
    assert_eq!(win_shims.len(), 2);
    assert!(win_shims.iter().all(|s| s.safe_wrapper_only));
    assert!(win_shims[0].adapter_body.contains("rdi -> rcx"));
    assert!(win_shims[0]
        .rust_signature
        .contains("pub fn decode_audio_frame(arg0: usize, arg1: &[u8], arg2: u32) -> i32"));

    let rendered_a = render_shim_module("audio_shims", &win_shims).expect("render a");
    let rendered_b = render_shim_module("audio_shims", &win_shims).expect("render b");
    assert_eq!(rendered_a, rendered_b);
    assert!(rendered_a.starts_with("#![forbid(unsafe_code)]"));

    let arm_shims =
        generate_shims(&triage, CallingConvention::Aapcs64, &policy).expect("aapcs64 shims");
    assert!(arm_shims[1].adapter_body.contains("rcx -> x0"));
}

#[test]
fn shim_generator_rejects_unknown_convention_and_invalid_identifiers() {
    let triage = triage_binary_bytes(
        "bin/app.bin",
        b"MZ\0\0",
        vec![import_symbol(
            "libapp",
            "valid_name",
            CallingConvention::SysVAmd64,
        )],
    )
    .expect("triage");
    let policy = SecurityGatePolicy::default();

    assert!(generate_shims(&triage, CallingConvention::Unknown, &policy).is_err());

    let mut bad_ident_triage = triage;
    bad_ident_triage.imports[0].name = "123_invalid".to_owned();
    assert!(generate_shims(&bad_ident_triage, CallingConvention::Win64, &policy).is_err());

    bad_ident_triage.imports[0].name = "bad;ident".to_owned();
    assert!(generate_shims(&bad_ident_triage, CallingConvention::Win64, &policy).is_err());

    assert!(render_shim_module("bad-module-name", &[]).is_err());
}
