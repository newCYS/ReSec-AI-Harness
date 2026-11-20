use resec_cli::auth_command::{
    gather_authenticated_integrations, provider_display_name, resolve_provider_id,
    run_auth_command_with_dir, AuthIntegration,
};
use resec_cli::models_command::{models_help_text, parse_models_args, run_models_command_with_dir};

#[test]
fn test_models_command_lists_all_models_alphabetically() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (code, output) = run_models_command_with_dir(&[], temp.path());
    assert_eq!(code, 0, "exit code must be 0");
    assert!(!output.is_empty(), "output should list models");

    let lines: Vec<&str> = output.lines().collect();
    assert!(lines.len() > 10, "catalog should contain many models");

    // Must be in provider/id format
    for line in &lines {
        assert!(
            line.contains('/'),
            "model line '{line}' must contain provider separator '/'"
        );
    }

    // Must be sorted alphabetically
    let mut sorted = lines.clone();
    sorted.sort_unstable();
    assert_eq!(lines, sorted, "models list must be sorted alphabetically");

    // Spot-check standard known providers
    assert!(
        lines.iter().any(|l| l.starts_with("google/")),
        "google models expected in output"
    );
    assert!(
        lines.iter().any(|l| l.starts_with("anthropic/")),
        "anthropic models expected in output"
    );
    assert!(
        lines.iter().any(|l| l.starts_with("openai/")),
        "openai models expected in output"
    );
}

#[test]
fn test_models_command_filters_by_provider() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (code, output) = run_models_command_with_dir(&["google".to_string()], temp.path());
    assert_eq!(code, 0);

    let lines: Vec<&str> = output.lines().collect();
    assert!(!lines.is_empty(), "google models must be present");
    for line in lines {
        assert!(
            line.starts_with("google/"),
            "filtered line '{line}' must start with google/"
        );
    }
}

#[test]
fn test_models_command_json_output() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (code, output) =
        run_models_command_with_dir(&["google".to_string(), "--json".to_string()], temp.path());
    assert_eq!(code, 0);

    let parsed: Vec<String> = serde_json::from_str(&output).expect("valid JSON array");
    assert!(!parsed.is_empty());
    for model in parsed {
        assert!(model.starts_with("google/"));
    }
}

#[test]
fn test_models_command_nonexistent_provider() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (code, output) =
        run_models_command_with_dir(&["nonexistent_provider_xyz".to_string()], temp.path());
    assert_eq!(code, 0);
    assert!(output.is_empty());
}

#[test]
fn test_models_command_help() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (code, output) = run_models_command_with_dir(&["--help".to_string()], temp.path());
    assert_eq!(code, 0);
    assert_eq!(output, models_help_text());
    assert!(output.contains("Usage:\n  resec models [provider] [--json] [--available]"));
}

#[test]
fn test_models_parse_args() {
    let args = vec![
        "google".to_string(),
        "--json".to_string(),
        "--available".to_string(),
    ];
    let parsed = parse_models_args(&args);
    assert_eq!(parsed.provider.as_deref(), Some("google"));
    assert!(parsed.json);
    assert!(parsed.available);
    assert!(!parsed.help);
}

#[test]
fn test_auth_provider_display_name_and_id_resolution() {
    assert_eq!(provider_display_name("google"), "Google Gemini");
    assert_eq!(provider_display_name("anthropic"), "Anthropic");
    assert_eq!(provider_display_name("openai"), "OpenAI");
    assert_eq!(provider_display_name("github-copilot"), "GitHub Copilot");
    assert_eq!(provider_display_name("custom-provider"), "Custom-provider");

    assert_eq!(resolve_provider_id("Google"), "google");
    assert_eq!(resolve_provider_id("Google Gemini"), "google");
    assert_eq!(resolve_provider_id("Anthropic"), "anthropic");
    assert_eq!(resolve_provider_id("Claude"), "anthropic");
    assert_eq!(resolve_provider_id("OpenAI"), "openai");
    assert_eq!(resolve_provider_id("ChatGPT"), "openai");
}

#[test]
fn test_auth_login_lifecycle_and_list() {
    let temp = tempfile::tempdir().expect("tempdir");
    let agent_dir = temp.path();

    // 1. Initial list in isolated agent dir (without stored credentials)
    let (code, _output) = run_auth_command_with_dir(&["list".to_string()], agent_dir);
    assert_eq!(code, 0);
    // May have ambient env keys or "No authenticated integrations"
    let (code_json, json_output) = run_auth_command_with_dir(
        &[
            "list".to_string(),
            "--format".to_string(),
            "json".to_string(),
        ],
        agent_dir,
    );
    assert_eq!(code_json, 0);
    let initial_integrations: Vec<AuthIntegration> =
        serde_json::from_str(&json_output).expect("valid JSON array");
    assert!(
        !initial_integrations.iter().any(|i| i.id == "anthropic"
            && i.connections
                .iter()
                .any(|c| c.connection_type == "credential")),
        "anthropic stored credential must not exist initially"
    );

    // 2. Auth login with --key
    let (login_code, login_out) = run_auth_command_with_dir(
        &[
            "login".to_string(),
            "anthropic".to_string(),
            "--key".to_string(),
            "sk-ant-test-golden-key".to_string(),
        ],
        agent_dir,
    );
    assert_eq!(login_code, 0);
    assert!(
        login_out.contains("Saved API key for Anthropic"),
        "login out: {login_out}"
    );

    // 3. Auth list now includes stored Anthropic credential
    let (list_code, list_out) = run_auth_command_with_dir(&["list".to_string()], agent_dir);
    assert_eq!(list_code, 0);
    assert!(list_out.contains("Anthropic"));
    assert!(list_out.contains("stored API key"));
    assert!(list_out.contains("stored"));

    // 4. Auth list in JSON includes Anthropic with credential connection
    let (json_code, json_out) =
        run_auth_command_with_dir(&["list".to_string(), "--json".to_string()], agent_dir);
    assert_eq!(json_code, 0);
    let integrations: Vec<AuthIntegration> =
        serde_json::from_str(&json_out).expect("valid JSON integrations");
    let anthropic = integrations
        .iter()
        .find(|i| i.id == "anthropic")
        .expect("anthropic integration present");
    assert_eq!(anthropic.name, "Anthropic");
    assert!(
        anthropic
            .connections
            .iter()
            .any(|c| c.connection_type == "credential"
                && c.label.as_deref() == Some("stored API key"))
    );

    // 5. Auth logout removes the stored credential
    let (logout_code, logout_out) =
        run_auth_command_with_dir(&["logout".to_string(), "anthropic".to_string()], agent_dir);
    assert_eq!(logout_code, 0);
    assert!(
        logout_out.contains("Removed stored API key for Anthropic"),
        "logout out: {logout_out}"
    );

    // 6. Repeated logout reports not configured
    let (second_logout_code, second_logout_output) =
        run_auth_command_with_dir(&["logout".to_string(), "anthropic".to_string()], agent_dir);
    assert_eq!(second_logout_code, 0);
    assert!(
        second_logout_output.contains("Anthropic is not configured."),
        "second logout out: {second_logout_output}"
    );
}

#[test]
fn test_auth_login_with_answer_key_syntax() {
    let temp = tempfile::tempdir().expect("tempdir");
    let agent_dir = temp.path();

    let (login_code, login_out) = run_auth_command_with_dir(
        &[
            "login".to_string(),
            "google".to_string(),
            "--answer".to_string(),
            "key=AIzaSyTestGoogleKey123".to_string(),
        ],
        agent_dir,
    );
    assert_eq!(login_code, 0);
    assert!(login_out.contains("Saved API key for Google Gemini"));

    let integrations = gather_authenticated_integrations(agent_dir);
    let google = integrations
        .iter()
        .find(|i| i.id == "google")
        .expect("google integration present");
    assert!(google
        .connections
        .iter()
        .any(|c| c.connection_type == "credential"));
}

#[test]
fn test_auth_login_empty_key_error() {
    let temp = tempfile::tempdir().expect("tempdir");
    let agent_dir = temp.path();

    let (code, out) = run_auth_command_with_dir(
        &[
            "login".to_string(),
            "openai".to_string(),
            "--key".to_string(),
            "   ".to_string(),
        ],
        agent_dir,
    );
    assert_eq!(code, 1);
    assert!(out.contains("API key cannot be empty"));
}

#[test]
fn test_auth_non_interactive_guards() {
    let temp = tempfile::tempdir().expect("tempdir");
    let agent_dir = temp.path();

    // Login without target
    let (code1, out1) = run_auth_command_with_dir(&["login".to_string()], agent_dir);
    assert_eq!(code1, 1);
    assert!(out1
        .contains("Pass an integration ID or name when running without an interactive terminal"));

    // Login with target but without key in non-interactive environment
    let (code2, out2) =
        run_auth_command_with_dir(&["login".to_string(), "anthropic".to_string()], agent_dir);
    assert_eq!(code2, 1);
    assert!(out2.contains("Pass --key <API_KEY> or --answer key=<API_KEY>"));

    // Logout without target
    let (code3, out3) = run_auth_command_with_dir(&["logout".to_string()], agent_dir);
    assert_eq!(code3, 1);
    assert!(out3
        .contains("Pass an integration ID or name when running without an interactive terminal"));
}

#[test]
fn test_command_spec_help_texts() {
    let models_help = models_help_text();
    assert!(models_help.contains("Usage:\n  resec models [provider] [--json] [--available]"));
    assert!(models_help.contains("List all available models"));

    let auth_help = resec_cli::auth_command::auth_help_text();
    assert!(auth_help.contains("Usage:\n  resec auth <login|list|logout>"));
    assert!(auth_help.contains("login"));
    assert!(auth_help.contains("list"));
    assert!(auth_help.contains("logout"));

    let auth_list_help = resec_cli::auth_command::auth_list_help_text();
    assert!(auth_list_help.contains("auth list [--format default|json]"));

    let auth_login_help = resec_cli::auth_command::auth_login_help_text();
    assert!(auth_login_help.contains("auth login [target] [--method <method>] [--key <key>]"));

    let auth_logout_help = resec_cli::auth_command::auth_logout_help_text();
    assert!(auth_logout_help.contains("auth logout [target] [credential]"));
}

#[test]
fn test_main_with_runtime_models_and_auth_help_dispatch() {
    let runtime = resec_cli::PrintRuntime;

    // `resec models --help`
    let code_models =
        resec_cli::main_with_runtime(&["models".to_string(), "--help".to_string()], &runtime);
    assert_eq!(code_models, 0);

    // `resec auth --help`
    let code_auth =
        resec_cli::main_with_runtime(&["auth".to_string(), "--help".to_string()], &runtime);
    assert_eq!(code_auth, 0);

    // `resec help models`
    let code_help_models =
        resec_cli::main_with_runtime(&["help".to_string(), "models".to_string()], &runtime);
    assert_eq!(code_help_models, 0);

    // `resec help auth`
    let code_help_auth =
        resec_cli::main_with_runtime(&["help".to_string(), "auth".to_string()], &runtime);
    assert_eq!(code_help_auth, 0);
}
