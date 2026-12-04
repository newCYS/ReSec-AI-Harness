#![forbid(unsafe_code)]

//! Clean-room safe Rust ABI shim generator gated by the P11 Sentinel security gate.

use std::collections::HashSet;
use std::fmt::Write as _;

use resec_types::porting::{
    AbiType, BinaryTriageReport, CallingConvention, ImportedSymbol, ShimBinding,
};
use resec_types::sentinel::{SecurityGatePolicy, SentinelRole};

use crate::porting::triage::validate_abi_imports;
use crate::sentinel::{evaluate_security_gate, scan_artifacts_for_findings, ArtifactChange};

const SYSV_AMD64_REGS: [&str; 6] = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
const WIN64_REGS: [&str; 4] = ["rcx", "rdx", "r8", "r9"];
const AAPCS64_REGS: [&str; 8] = ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"];
const RESERVED_RUST_KEYWORDS: [&str; 12] = [
    "fn", "struct", "enum", "impl", "trait", "mod", "pub", "unsafe", "extern", "type", "let",
    "match",
];

/// Returns ordered integer/pointer argument register names for `conv`.
#[must_use]
pub const fn calling_convention_arg_registers(conv: CallingConvention) -> &'static [&'static str] {
    match conv {
        CallingConvention::SysVAmd64 => &SYSV_AMD64_REGS,
        CallingConvention::Win64 => &WIN64_REGS,
        CallingConvention::Aapcs64 => &AAPCS64_REGS,
        CallingConvention::Unknown => &[],
    }
}

/// Synthesizes clean-room, `unsafe`-free [`ShimBinding`]s for `triage.imports` targeting
/// `target_convention`, then validates generated code through the P11 Sentinel security gate.
///
/// # Errors
///
/// Returns an error if `target_convention` is [`CallingConvention::Unknown`], imports fail ABI
/// validation or identifier checks, duplicate shim names occur, or the Sentinel security gate
/// blocks the generated module.
pub fn generate_shims(
    triage: &BinaryTriageReport,
    target_convention: CallingConvention,
    security_policy: &SecurityGatePolicy,
) -> Result<Vec<ShimBinding>, String> {
    if target_convention == CallingConvention::Unknown {
        return Err("target calling convention cannot be Unknown".to_owned());
    }
    validate_abi_imports(&triage.imports)?;

    let mut seen_symbols = HashSet::with_capacity(triage.imports.len());
    let mut shims = Vec::with_capacity(triage.imports.len());
    for imp in &triage.imports {
        let ident = validate_rust_ident(&imp.name)?;
        if !seen_symbols.insert(ident.clone()) {
            return Err(format!("duplicate generated shim symbol '{ident}'"));
        }
        shims.push(build_shim_binding(imp, &ident, target_convention)?);
    }

    let rendered = render_shim_module("generated_shims", &shims)?;
    let changes = vec![ArtifactChange {
        path: "src/porting/generated_shims.rs".to_owned(),
        content: rendered,
        is_test: false,
    }];
    let findings = scan_artifacts_for_findings(&changes);
    let verdict = evaluate_security_gate(SentinelRole::SecurityTesting, &findings, security_policy)
        .map_err(|err| format!("sentinel gate evaluation failed: {err}"))?;
    if !verdict.approved {
        return Err(format!(
            "sentinel security gate blocked generated shims ({} blocking findings)",
            verdict.blocking_findings.len()
        ));
    }

    Ok(shims)
}

/// Renders `shims` into a deterministic `#![forbid(unsafe_code)]` Rust module string.
///
/// # Errors
///
/// Returns an error if `module_name` is not a valid Rust identifier.
pub fn render_shim_module(module_name: &str, shims: &[ShimBinding]) -> Result<String, String> {
    let valid_mod = validate_rust_ident(module_name)?;
    let mut out = String::new();
    out.push_str("#![forbid(unsafe_code)]\n\n");
    let _ = writeln!(out, "//! Generated clean-room ABI shims for `{valid_mod}`.");
    out.push('\n');

    for shim in shims {
        let _ = writeln!(
            out,
            "/// Clean-room adapter mapping `{:?}` -> `{:?}`.",
            shim.source_convention, shim.target_convention
        );
        let _ = writeln!(out, "{} {{", shim.rust_signature);
        for line in shim.adapter_body.lines() {
            let _ = writeln!(out, "    {line}");
        }
        out.push_str("}\n\n");
    }
    Ok(out)
}

fn validate_rust_ident(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let mut chars = trimmed.chars();
    let Some(first) = chars.next() else {
        return Err("identifier must not be empty".to_owned());
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return Err(format!(
            "invalid Rust identifier '{trimmed}': must start with ASCII letter or '_'"
        ));
    }
    if !chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_') {
        return Err(format!(
            "invalid Rust identifier '{trimmed}': contains non-identifier characters"
        ));
    }
    if RESERVED_RUST_KEYWORDS.contains(&trimmed) {
        return Err(format!(
            "invalid Rust identifier '{trimmed}': reserved keyword"
        ));
    }
    Ok(trimmed.to_owned())
}

fn build_shim_binding(
    imp: &ImportedSymbol,
    ident: &str,
    target_convention: CallingConvention,
) -> Result<ShimBinding, String> {
    let src_regs = calling_convention_arg_registers(imp.convention);
    let dst_regs = calling_convention_arg_registers(target_convention);

    let mut params_str = String::new();
    let mut mapping_lines = String::new();
    let mut ignore_args = String::new();

    for (idx, abi_ty) in imp.params.iter().enumerate() {
        if idx > 0 {
            params_str.push_str(", ");
            ignore_args.push_str(", ");
        }
        let rust_ty = abi_type_to_rust(*abi_ty);
        let _ = write!(params_str, "arg{idx}: {rust_ty}");
        let _ = write!(ignore_args, "arg{idx}");

        let src_reg = src_regs.get(idx).copied().unwrap_or("stack");
        let dst_reg = dst_regs.get(idx).copied().unwrap_or("stack");
        let _ = writeln!(
            mapping_lines,
            "// arg{idx} ({abi_ty:?}): {src_reg} -> {dst_reg}"
        );
    }

    let ret_ty = abi_type_to_rust(imp.return_type);
    let rust_signature = format!("pub fn {ident}({params_str}) -> {ret_ty}");
    let mut adapter_body = mapping_lines;
    if !imp.params.is_empty() {
        let _ = writeln!(adapter_body, "let _ = ({ignore_args});");
    }
    adapter_body.push_str(default_return_expr(imp.return_type));
    if adapter_body.contains("unsafe") {
        return Err(format!(
            "generated adapter for '{ident}' unexpectedly references unsafe"
        ));
    }

    Ok(ShimBinding {
        symbol_name: ident.to_owned(),
        source_convention: imp.convention,
        target_convention,
        rust_signature,
        adapter_body,
        safe_wrapper_only: true,
    })
}

const fn abi_type_to_rust(ty: AbiType) -> &'static str {
    match ty {
        AbiType::Void => "()",
        AbiType::I32 => "i32",
        AbiType::U32 => "u32",
        AbiType::I64 => "i64",
        AbiType::U64 => "u64",
        AbiType::F32 => "f32",
        AbiType::F64 => "f64",
        AbiType::Ptr => "usize",
        AbiType::Buffer => "&[u8]",
    }
}

const fn default_return_expr(ty: AbiType) -> &'static str {
    match ty {
        AbiType::Void => "()",
        AbiType::I32 | AbiType::U32 | AbiType::I64 | AbiType::U64 | AbiType::Ptr => "0",
        AbiType::F32 | AbiType::F64 => "0.0",
        AbiType::Buffer => "&[]",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calling_convention_registers_match_abi_specs() {
        assert_eq!(
            calling_convention_arg_registers(CallingConvention::SysVAmd64).len(),
            6
        );
        assert_eq!(
            calling_convention_arg_registers(CallingConvention::Win64).len(),
            4
        );
        assert_eq!(
            calling_convention_arg_registers(CallingConvention::Aapcs64).len(),
            8
        );
        assert!(calling_convention_arg_registers(CallingConvention::Unknown).is_empty());
    }
}
