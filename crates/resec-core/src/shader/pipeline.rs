#![forbid(unsafe_code)]

//! End-to-end shader translation, Sentinel security review, rendered differential verification,
//! and `SQLite` knowledge-graph provenance persistence.

use std::collections::BTreeMap;

use anyhow::ensure;
use resec_types::kg::{KgEntity, KgEntityInput, KgRelationInput};
use resec_types::sentinel::{SecurityGatePolicy, SentinelRole};
use resec_types::shader::{
    RenderedDiffReport, ShaderLanguage, ShaderPipelineReport, TranslatedShader,
};
use resec_types::JsonMap;
use serde_json::json;
use uuid::Uuid;

use crate::kg::{KnowledgeGraphStore, SharedKgStore};
use crate::sentinel::{evaluate_security_gate, scan_artifacts_for_findings, ArtifactChange};
use crate::shader::ir::shader_ir_sha256;
use crate::shader::render_diff::{compare_rendered_images, render_fragment_ir};
use crate::shader::translate::{emit_shader, parse_shader_subset};

/// Configuration for [`ShaderTranslationPipeline`].
#[derive(Debug, Clone, PartialEq)]
pub struct ShaderPipelineConfig {
    /// Rasterization framebuffer width (`1..=256`).
    pub render_width: u32,
    /// Rasterization framebuffer height (`1..=256`).
    pub render_height: u32,
    /// Maximum allowed per-channel byte delta (`0..=255`).
    pub max_channel_delta: u8,
    /// Maximum allowed mean absolute error across pixel channels.
    pub max_mae: f64,
    /// Uniform values bound during fragment rasterization.
    pub uniforms: BTreeMap<String, [f32; 4]>,
}

impl Default for ShaderPipelineConfig {
    fn default() -> Self {
        Self {
            render_width: 16,
            render_height: 16,
            max_channel_delta: 0,
            max_mae: 0.0,
            uniforms: BTreeMap::new(),
        }
    }
}

/// Orchestrates multi-target shader translation, P11 Sentinel checks, rendered pixel diffing,
/// and optional `SQLite` KG audit persistence.
#[derive(Clone)]
pub struct ShaderTranslationPipeline {
    config: ShaderPipelineConfig,
    kg_store: Option<SharedKgStore>,
}

impl std::fmt::Debug for ShaderTranslationPipeline {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ShaderTranslationPipeline")
            .field("config", &self.config)
            .field("has_kg_store", &self.kg_store.is_some())
            .finish()
    }
}

impl ShaderTranslationPipeline {
    /// Creates a translation pipeline with `config` and no KG persistence.
    #[must_use]
    pub const fn new(config: ShaderPipelineConfig) -> Self {
        Self {
            config,
            kg_store: None,
        }
    }

    /// Attaches a [`SharedKgStore`] to persist `ShaderModule`, `ShaderTranslationRun`, and
    /// `translated_from` lineage records.
    #[must_use]
    pub fn with_kg_store(mut self, store: SharedKgStore) -> Self {
        self.kg_store = Some(store);
        self
    }

    /// Parses `source_code` in `source_language`, translates to every target in `targets`,
    /// verifies Sentinel gate approval and rendered image parity, and persists KG records.
    ///
    /// # Errors
    ///
    /// Returns an error if `targets` is empty, source parsing/rasterization fails, Sentinel gate
    /// blocks any emitted shader, target re-parsing/rasterization fails, or KG persistence fails.
    pub fn run(
        &self,
        source_language: ShaderLanguage,
        source_code: &str,
        targets: &[ShaderLanguage],
    ) -> anyhow::Result<ShaderPipelineReport> {
        ensure!(
            !targets.is_empty(),
            "shader translation pipeline requires at least one target language"
        );

        let run_id = format!("shader_{}", Uuid::new_v4());
        let src_ir = parse_shader_subset(source_language, source_code)
            .map_err(|err| anyhow::anyhow!("{err}"))?;
        let src_hash = shader_ir_sha256(&src_ir).map_err(|err| anyhow::anyhow!("{err}"))?;
        let reference_img = render_fragment_ir(
            &src_ir,
            self.config.render_width,
            self.config.render_height,
            &self.config.uniforms,
        )
        .map_err(|err| anyhow::anyhow!("{err}"))?;

        let mut audit_log = vec![format!(
            "stage=parse_ir module='{}' ir_hash={src_hash} size={}x{}",
            src_ir.module_id, self.config.render_width, self.config.render_height
        )];

        let mut translations = Vec::with_capacity(targets.len());
        let mut diff_reports = Vec::with_capacity(targets.len());
        let mut all_passed = true;

        for target in targets {
            let (translated, diff, target_passed) = self.translate_and_verify_target(
                &src_ir,
                source_language,
                *target,
                &reference_img,
            )?;
            audit_log.push(format!(
                "stage=target lang={target:?} max_delta={} mae={:.4} passed={target_passed}",
                diff.max_channel_delta, diff.mean_abs_error
            ));
            if !target_passed {
                all_passed = false;
            }
            translations.push(translated);
            diff_reports.push((*target, diff));
        }

        let report = ShaderPipelineReport {
            run_id,
            module_id: src_ir.module_id,
            translations,
            diff_reports,
            passed: all_passed,
            audit_log,
        };
        self.persist_to_kg(&src_hash, source_language, &report)?;
        Ok(report)
    }

    fn translate_and_verify_target(
        &self,
        src_ir: &resec_types::shader::ShaderModuleIr,
        source_language: ShaderLanguage,
        target: ShaderLanguage,
        reference_img: &resec_types::shader::RgbaImage,
    ) -> anyhow::Result<(TranslatedShader, RenderedDiffReport, bool)> {
        let translated =
            emit_shader(src_ir, source_language, target).map_err(|err| anyhow::anyhow!("{err}"))?;
        let changes = vec![ArtifactChange {
            path: format!("shaders/{}.txt", target_ext(target)),
            content: translated.source_code.clone(),
            is_test: false,
        }];
        let findings = scan_artifacts_for_findings(&changes);
        let verdict = evaluate_security_gate(
            SentinelRole::SecurityTesting,
            &findings,
            &SecurityGatePolicy::default(),
        )?;
        ensure!(
            verdict.approved,
            "sentinel gate blocked translated shader for {target:?}"
        );

        let reparsed = parse_shader_subset(target, &translated.source_code)
            .map_err(|err| anyhow::anyhow!("{err}"))?;
        let reparsed_hash = shader_ir_sha256(&reparsed).map_err(|err| anyhow::anyhow!("{err}"))?;
        let candidate_img = render_fragment_ir(
            &reparsed,
            self.config.render_width,
            self.config.render_height,
            &self.config.uniforms,
        )
        .map_err(|err| anyhow::anyhow!("{err}"))?;
        let diff = compare_rendered_images(
            reference_img,
            &candidate_img,
            self.config.max_channel_delta,
            self.config.max_mae,
        )
        .map_err(|err| anyhow::anyhow!("{err}"))?;
        let target_passed = diff.passed && reparsed_hash == translated.ir_sha256_hex;
        Ok((translated, diff, target_passed))
    }

    fn persist_to_kg(
        &self,
        src_hash: &str,
        source_language: ShaderLanguage,
        report: &ShaderPipelineReport,
    ) -> anyhow::Result<()> {
        let Some(store_arc) = &self.kg_store else {
            return Ok(());
        };
        let mut store = store_arc
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let mod_entity = upsert_module_entity(&mut store, src_hash, source_language, report)?;
        let run_entity = upsert_run_entity(&mut store, report)?;

        let mut rel_props = JsonMap::new();
        rel_props.insert("passed".to_owned(), json!(report.passed));
        rel_props.insert("targets".to_owned(), json!(report.translations.len()));
        store.upsert_relation(&KgRelationInput {
            source_id: run_entity.id,
            relation: "translated_from".to_owned(),
            target_id: mod_entity.id,
            properties: rel_props,
            confidence: Some(1.0),
            source_session_id: Some(report.run_id.clone()),
        })?;
        Ok(())
    }
}

fn upsert_module_entity(
    store: &mut KnowledgeGraphStore,
    src_hash: &str,
    source_language: ShaderLanguage,
    report: &ShaderPipelineReport,
) -> anyhow::Result<KgEntity> {
    let mut props = JsonMap::new();
    props.insert("module_id".to_owned(), json!(report.module_id));
    props.insert("ir_sha256_hex".to_owned(), json!(src_hash));
    props.insert("source_language".to_owned(), json!(source_language));
    let (entity, _) = store.upsert_entity(&KgEntityInput {
        id: Some(format!("shader_mod_{src_hash}")),
        kind: "ShaderModule".to_owned(),
        name: report.module_id.clone(),
        properties: props,
        confidence: Some(1.0),
        source_session_id: Some(report.run_id.clone()),
    })?;
    Ok(entity)
}

fn upsert_run_entity(
    store: &mut KnowledgeGraphStore,
    report: &ShaderPipelineReport,
) -> anyhow::Result<KgEntity> {
    let mut props = JsonMap::new();
    props.insert("passed".to_owned(), json!(report.passed));
    props.insert(
        "translation_count".to_owned(),
        json!(report.translations.len()),
    );
    let (entity, _) = store.upsert_entity(&KgEntityInput {
        id: Some(report.run_id.clone()),
        kind: "ShaderTranslationRun".to_owned(),
        name: report.run_id.clone(),
        properties: props,
        confidence: Some(1.0),
        source_session_id: Some(report.run_id.clone()),
    })?;
    Ok(entity)
}

const fn target_ext(lang: ShaderLanguage) -> &'static str {
    match lang {
        ShaderLanguage::Glsl => "glsl",
        ShaderLanguage::Hlsl => "hlsl",
        ShaderLanguage::Wgsl => "wgsl",
        ShaderLanguage::Msl => "metal",
        ShaderLanguage::SpirvAsm => "spvasm",
    }
}

#[cfg(test)]
mod tests {
    use resec_types::shader::{
        ShaderIoVar, ShaderModuleIr, ShaderOp, ShaderScalarType, ShaderStage, ShaderType,
    };

    use super::*;

    #[test]
    fn pipeline_translates_wgsl_to_glsl_and_msl_with_zero_pixel_diff() {
        let v4 = ShaderType::Vec4(ShaderScalarType::F32);
        let ir = ShaderModuleIr {
            module_id: "unit_pipe".to_owned(),
            stage: ShaderStage::Fragment,
            entry_point: "main".to_owned(),
            inputs: vec![ShaderIoVar {
                location: 0,
                name: "v_uv".to_owned(),
                ty: v4,
            }],
            outputs: vec![ShaderIoVar {
                location: 0,
                name: "out_col".to_owned(),
                ty: v4,
            }],
            bindings: Vec::new(),
            ops: vec![
                ShaderOp::LoadInput {
                    dst: "uv".to_owned(),
                    input_name: "v_uv".to_owned(),
                },
                ShaderOp::Clamp01 {
                    dst: "c".to_owned(),
                    src: "uv".to_owned(),
                },
                ShaderOp::StoreOutput {
                    output_name: "out_col".to_owned(),
                    src: "c".to_owned(),
                },
            ],
        };
        let src = emit_shader(&ir, ShaderLanguage::Wgsl, ShaderLanguage::Wgsl)
            .expect("emit")
            .source_code;
        let pipeline = ShaderTranslationPipeline::new(ShaderPipelineConfig::default());
        let report = pipeline
            .run(
                ShaderLanguage::Wgsl,
                &src,
                &[ShaderLanguage::Glsl, ShaderLanguage::Msl],
            )
            .expect("run");
        assert!(report.passed);
        assert_eq!(report.translations.len(), 2);
    }
}
