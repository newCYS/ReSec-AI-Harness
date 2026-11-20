#[test]
fn test_prompt_dump_snapshot_gemini() {
    let temp = tempfile::tempdir().expect("tempdir");
    let cwd = temp.path().to_str().expect("utf8 path").to_string();

    let args = vec![
        "--model".to_string(),
        "google/gemini-2.5-pro".to_string(),
        "--cwd".to_string(),
        cwd,
        "--json".to_string(),
    ];

    let code = resec_cli::prompt_command::run_prompt_command(&args);
    assert_eq!(code, 0, "run_prompt_command should succeed");
}

#[test]
fn test_prompt_dump_snapshot_models_and_cache_boundary() {
    let temp = tempfile::tempdir().expect("tempdir");
    let cwd = temp.path();

    // 1. Gemini
    let (gemini_breakdown, errors) =
        resec_cli::prompt_command::assemble_breakdown_for_test(cwd, Some("google/gemini-2.5-pro"))
            .expect("assemble gemini");
    assert!(errors.is_empty(), "unexpected errors: {errors:?}");

    let gemini_model_seg = gemini_breakdown
        .segments
        .iter()
        .find(|s| s.name == "model-prompts")
        .expect("model-prompts segment present for gemini");
    assert_eq!(
        gemini_model_seg.kind,
        resec_core::prompts::SegmentKind::Static
    );
    assert!(
        gemini_model_seg
            .text
            .contains("Concise tool-call discipline"),
        "missing concise tool-call guidance"
    );
    assert!(
        gemini_model_seg
            .text
            .contains("No code fences inside tool args"),
        "missing code fences guidance"
    );
    assert!(
        gemini_model_seg
            .text
            .contains("Prefer parallel independent calls"),
        "missing parallel calls guidance"
    );
    assert!(
        gemini_model_seg.text.contains("Never invent file paths"),
        "missing never invent file paths guidance"
    );

    // Verify static cache prefix boundary
    for seg in &gemini_breakdown.segments {
        let inside = gemini_breakdown
            .assembled
            .find(&seg.text)
            .is_some_and(|pos| pos < gemini_breakdown.cached_prefix_len);
        assert_eq!(
            inside,
            seg.kind == resec_core::prompts::SegmentKind::Static,
            "segment {} on wrong side of cache boundary",
            seg.name
        );
    }

    // 2. Anthropic
    let (anthropic_breakdown, errors) = resec_cli::prompt_command::assemble_breakdown_for_test(
        cwd,
        Some("anthropic/claude-3-7-sonnet"),
    )
    .expect("assemble anthropic");
    assert!(errors.is_empty());
    let anthropic_model_seg = anthropic_breakdown
        .segments
        .iter()
        .find(|s| s.name == "model-prompts")
        .expect("model-prompts segment present for anthropic");
    assert!(anthropic_model_seg.text.contains("Comment density"));

    // 3. OpenAI
    let (openai_breakdown, errors) =
        resec_cli::prompt_command::assemble_breakdown_for_test(cwd, Some("openai/gpt-4o"))
            .expect("assemble openai");
    assert!(errors.is_empty());
    let openai_model_seg = openai_breakdown
        .segments
        .iter()
        .find(|s| s.name == "model-prompts")
        .expect("model-prompts segment present for openai");
    assert!(openai_model_seg.text.contains("Direct tool use"));

    // 4. GLM bash-over-subprocess
    let (glm_breakdown, errors) =
        resec_cli::prompt_command::assemble_breakdown_for_test(cwd, Some("z-ai/glm-5.3"))
            .expect("assemble glm");
    assert!(errors.is_empty());
    let glm_model_seg = glm_breakdown
        .segments
        .iter()
        .find(|s| s.name == "model-prompts")
        .expect("model-prompts segment present for glm");
    assert!(glm_model_seg.text.contains("bash(cmd)"));

    // 5. Unmapped model
    let (unmapped_breakdown, errors) = resec_cli::prompt_command::assemble_breakdown_for_test(
        cwd,
        Some("unmapped-vendor/test-model-42"),
    )
    .expect("assemble unmapped");
    assert!(errors.is_empty());
    assert!(
        unmapped_breakdown
            .segments
            .iter()
            .all(|s| s.name != "model-prompts"),
        "unmapped model must not receive model-prompts"
    );
}

#[test]
fn test_prompt_dump_snapshot_deterministic_layers() {
    let temp = tempfile::tempdir().expect("tempdir");
    let cwd = temp.path();

    let (run1, _) = resec_cli::prompt_command::assemble_breakdown_for_test(
        cwd,
        Some("google/gemini-2.5-flash"),
    )
    .expect("run1");
    let (run2, _) = resec_cli::prompt_command::assemble_breakdown_for_test(
        cwd,
        Some("google/gemini-2.5-flash"),
    )
    .expect("run2");

    assert_eq!(run1.cached_prefix_len, run2.cached_prefix_len);
    assert_eq!(
        &run1.assembled[..run1.cached_prefix_len],
        &run2.assembled[..run2.cached_prefix_len]
    );

    let segment_names_1: Vec<&str> = run1.segments.iter().map(|s| s.name).collect();
    let segment_names_2: Vec<&str> = run2.segments.iter().map(|s| s.name).collect();
    assert_eq!(segment_names_1, segment_names_2);

    // Verify static layers appear first in fixed order: core, usage, opinionated, model-prompts
    assert_eq!(
        &segment_names_1[..4],
        &["core", "usage", "opinionated", "model-prompts"]
    );
}
