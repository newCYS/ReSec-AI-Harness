//! Golden table of 115+ shell commands verifying `resec-perm::shell_resources` parsing,
//! arity save prefixes, env-stripped resource extraction, directory tracking, and
//! deny-by-default gating on unparseable/opaque constructs.

use std::path::Path;

use resec_perm::rules::{
    DenyReason, EvaluationLayers, PermissionDecision, PermissionRule, Ruleset,
};
use resec_perm::shell_resources::{
    assert_shell_command, extract_shell_resources, OpaqueReason, ShellResourceExtraction,
};

enum Expected {
    Parsed {
        resources: &'static [&'static str],
        stripped: &'static [&'static str],
        saves: &'static [&'static str],
        dirs: &'static [&'static str],
    },
    Opaque(OpaqueReason),
}

struct GoldenCase {
    name: &'static str,
    shell: &'static str,
    command: &'static str,
    expected: Expected,
}

const fn parsed(
    name: &'static str,
    shell: &'static str,
    command: &'static str,
    resources: &'static [&'static str],
    saves: &'static [&'static str],
) -> GoldenCase {
    GoldenCase {
        name,
        shell,
        command,
        expected: Expected::Parsed {
            resources,
            stripped: &[],
            saves,
            dirs: &[],
        },
    }
}

const fn parsed_with(
    name: &'static str,
    shell: &'static str,
    command: &'static str,
    resources: &'static [&'static str],
    stripped: &'static [&'static str],
    saves: &'static [&'static str],
    dirs: &'static [&'static str],
) -> GoldenCase {
    GoldenCase {
        name,
        shell,
        command,
        expected: Expected::Parsed {
            resources,
            stripped,
            saves,
            dirs,
        },
    }
}

const fn opaque(
    name: &'static str,
    shell: &'static str,
    command: &'static str,
    reason: OpaqueReason,
) -> GoldenCase {
    GoldenCase {
        name,
        shell,
        command,
        expected: Expected::Opaque(reason),
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn golden_table_over_100_shell_commands() {
    let huge_command = format!("echo {}", "x".repeat(65 * 1024));

    let cases: Vec<GoldenCase> = vec![
        // 1. Simple commands & arity prefixes (1-word, 2-word, 3-word)
        parsed("empty_whitespace", "/bin/bash", "   \n\t  ", &[], &[]),
        parsed("comment_only", "/bin/bash", "# comment only", &[], &[]),
        parsed("ls_bare", "/bin/bash", "ls", &["ls"], &["ls *"]),
        parsed(
            "ls_flags",
            "/bin/bash",
            "ls -la /tmp",
            &["ls -la /tmp"],
            &["ls *"],
        ),
        parsed(
            "cat_file",
            "/bin/bash",
            "cat Cargo.toml",
            &["cat Cargo.toml"],
            &["cat *"],
        ),
        parsed(
            "rm_rf_root",
            "/bin/bash",
            "rm -rf /",
            &["rm -rf /"],
            &["rm *"],
        ),
        parsed(
            "rm_rf_tmp",
            "/bin/bash",
            "rm -rf /tmp/scratch",
            &["rm -rf /tmp/scratch"],
            &["rm *"],
        ),
        parsed("pwd", "/bin/bash", "pwd", &["pwd"], &["pwd *"]),
        parsed("whoami", "/bin/bash", "whoami", &["whoami"], &["whoami *"]),
        parsed(
            "chmod",
            "/bin/bash",
            "chmod +x run.sh",
            &["chmod +x run.sh"],
            &["chmod *"],
        ),
        parsed(
            "git_status",
            "/bin/bash",
            "git status",
            &["git status"],
            &["git status *"],
        ),
        parsed(
            "git_diff_stat",
            "/bin/bash",
            "git diff --stat",
            &["git diff --stat"],
            &["git diff *"],
        ),
        parsed(
            "git_push",
            "/bin/bash",
            "git push origin main",
            &["git push origin main"],
            &["git push *"],
        ),
        parsed(
            "git_force_push",
            "/bin/bash",
            "git push --force origin main",
            &["git push --force origin main"],
            &["git push *"],
        ),
        parsed(
            "git_remote_add",
            "/bin/bash",
            "git remote add upstream https://x",
            &["git remote add upstream https://x"],
            &["git remote add *"],
        ),
        parsed(
            "git_stash_pop",
            "/bin/bash",
            "git stash pop",
            &["git stash pop"],
            &["git stash pop *"],
        ),
        parsed(
            "git_config_list",
            "/bin/bash",
            "git config --list",
            &["git config --list"],
            &["git config --list *"],
        ),
        parsed(
            "cargo_test",
            "/bin/bash",
            "cargo test -p resec-perm",
            &["cargo test -p resec-perm"],
            &["cargo test *"],
        ),
        parsed(
            "cargo_add",
            "/bin/bash",
            "cargo add serde --features derive",
            &["cargo add serde --features derive"],
            &["cargo add serde *"],
        ),
        parsed(
            "cargo_run",
            "/bin/bash",
            "cargo run --bin resec -- doctor",
            &["cargo run --bin resec -- doctor"],
            &["cargo run --bin *"],
        ),
        parsed(
            "npm_install",
            "/bin/bash",
            "npm install lodash",
            &["npm install lodash"],
            &["npm install *"],
        ),
        parsed(
            "npm_run_test",
            "/bin/bash",
            "npm run test -- --watch",
            &["npm run test -- --watch"],
            &["npm run test *"],
        ),
        parsed(
            "pnpm_exec",
            "/bin/bash",
            "pnpm exec vitest run",
            &["pnpm exec vitest run"],
            &["pnpm exec vitest *"],
        ),
        parsed(
            "yarn_run",
            "/bin/bash",
            "yarn run build",
            &["yarn run build"],
            &["yarn run build *"],
        ),
        parsed(
            "bun_x",
            "/bin/bash",
            "bun x tsc --noEmit",
            &["bun x tsc --noEmit"],
            &["bun x tsc *"],
        ),
        parsed(
            "docker_ps",
            "/bin/bash",
            "docker ps -a",
            &["docker ps -a"],
            &["docker ps *"],
        ),
        parsed(
            "docker_compose_up",
            "/bin/bash",
            "docker compose up -d",
            &["docker compose up -d"],
            &["docker compose up *"],
        ),
        parsed(
            "docker_image_ls",
            "/bin/bash",
            "docker image ls",
            &["docker image ls"],
            &["docker image ls *"],
        ),
        parsed(
            "kubectl_get",
            "/bin/bash",
            "kubectl get pods -A",
            &["kubectl get pods -A"],
            &["kubectl get *"],
        ),
        parsed(
            "kubectl_rollout",
            "/bin/bash",
            "kubectl rollout status deploy/api",
            &["kubectl rollout status deploy/api"],
            &["kubectl rollout status *"],
        ),
        parsed(
            "aws_s3_cp",
            "/bin/bash",
            "aws s3 cp a b",
            &["aws s3 cp a b"],
            &["aws s3 cp *"],
        ),
        parsed(
            "az_account_show",
            "/bin/bash",
            "az account show --output json",
            &["az account show --output json"],
            &["az account show *"],
        ),
        parsed(
            "gcloud_instances",
            "/bin/bash",
            "gcloud compute instances list",
            &["gcloud compute instances list"],
            &["gcloud compute instances *"],
        ),
        parsed(
            "gh_pr_view",
            "/bin/bash",
            "gh pr view 42",
            &["gh pr view 42"],
            &["gh pr view *"],
        ),
        parsed(
            "terraform_ws",
            "/bin/bash",
            "terraform workspace select prod",
            &["terraform workspace select prod"],
            &["terraform workspace select *"],
        ),
        parsed(
            "openssl_x509",
            "/bin/bash",
            "openssl x509 -in cert.pem -text",
            &["openssl x509 -in cert.pem -text"],
            &["openssl x509 -in *"],
        ),
        parsed(
            "go_test",
            "/bin/bash",
            "go test ./...",
            &["go test ./..."],
            &["go test *"],
        ),
        parsed(
            "python_m",
            "/bin/bash",
            "python -m pytest",
            &["python -m pytest"],
            &["python -m *"],
        ),
        // 2. Pipes, lists, background, newlines
        parsed(
            "pipe_two",
            "/bin/bash",
            "git log --oneline | head -n 5",
            &["git log --oneline", "head -n 5"],
            &["git log *", "head *"],
        ),
        parsed(
            "pipe_and_err",
            "/bin/bash",
            "cargo check |& grep error",
            &["cargo check", "grep error"],
            &["cargo check *", "grep *"],
        ),
        parsed(
            "and_or_chain",
            "/bin/bash",
            "mkdir -p out && touch out/a || echo failed",
            &["mkdir -p out", "touch out/a", "echo failed"],
            &["mkdir *", "touch *", "echo *"],
        ),
        parsed(
            "semicolon_chain",
            "/bin/bash",
            "date; id; uname -a",
            &["date", "id", "uname -a"],
            &["date *", "id *", "uname *"],
        ),
        parsed(
            "background_then_fg",
            "/bin/bash",
            "sleep 1 & ps aux",
            &["sleep 1", "ps aux"],
            &["sleep *", "ps *"],
        ),
        parsed(
            "newline_commands",
            "/bin/bash",
            "echo one\necho two\necho three",
            &["echo one", "echo two", "echo three"],
            &["echo *", "echo *", "echo *"],
        ),
        parsed(
            "multi_pipe_tail",
            "/bin/bash",
            "ps aux | grep rustc | awk '{print $1}' | sort -u",
            &["ps aux", "grep rustc", "awk '{print $1}'", "sort -u"],
            &["ps *", "grep *", "awk *", "sort *"],
        ),
        // 3. Subshells, command substitution, process substitution
        parsed(
            "subshell_cd_ls",
            "/bin/bash",
            "(cd crates && ls -1)",
            &["ls -1"],
            &["ls *"],
        ),
        parsed(
            "brace_group",
            "/bin/bash",
            "{ echo hi; id; }",
            &["echo hi", "id"],
            &["echo *", "id *"],
        ),
        parsed(
            "cmd_subst_dollar",
            "/bin/bash",
            r#"echo "$(whoami)""#,
            &[r#"echo "$(whoami)""#, "whoami"],
            &["echo *", "whoami *"],
        ),
        parsed(
            "cmd_subst_nested_pipe",
            "/bin/bash",
            r#"printf %s "$(curl -s https://x | sha256sum)""#,
            &[
                r#"printf %s "$(curl -s https://x | sha256sum)""#,
                "curl -s https://x",
                "sha256sum",
            ],
            &["printf *", "curl *", "sha256sum *"],
        ),
        parsed(
            "cmd_subst_backtick",
            "/bin/bash",
            "echo `uname -s`",
            &["echo `uname -s`", "uname -s"],
            &["echo *", "uname *"],
        ),
        parsed(
            "process_subst_in",
            "/bin/bash",
            "diff <(sort a.txt) <(sort b.txt)",
            &[
                "diff <(sort a.txt) <(sort b.txt)",
                "sort a.txt",
                "sort b.txt",
            ],
            &["diff *", "sort *", "sort *"],
        ),
        parsed(
            "process_subst_out",
            "/bin/bash",
            "echo hi > >(tee out.log)",
            &["echo hi > >(tee out.log)", "tee out.log"],
            &["echo *", "tee *"],
        ),
        parsed(
            "arithmetic_standalone",
            "/bin/bash",
            "((count += 1))",
            &["((count += 1))"],
            &["((count += 1)) *"],
        ),
        parsed(
            "conditional_test",
            "/bin/bash",
            "[[ -f Cargo.toml ]] && echo exists",
            &["echo exists"],
            &["echo *"],
        ),
        parsed(
            "posix_bracket_test",
            "/bin/bash",
            "[ -d crates ] && echo yes",
            &["[ -d crates ]", "echo yes"],
            &["[ *", "echo *"],
        ),
        // 4. Redirects, heredocs, here-strings
        parsed(
            "redirect_stdout",
            "/bin/bash",
            "echo hello > out.txt",
            &["echo hello > out.txt"],
            &["echo *"],
        ),
        parsed(
            "redirect_append_err",
            "/bin/bash",
            "cargo build 2>> build.log",
            &["cargo build 2>> build.log"],
            &["cargo build *"],
        ),
        parsed(
            "redirect_amp",
            "/bin/bash",
            "make all &> make.log",
            &["make all", "> make.log"],
            &["make all *", "> *"],
        ),
        parsed(
            "redirect_only",
            "/bin/bash",
            "> empty.txt",
            &["> empty.txt"],
            &["> *"],
        ),
        parsed(
            "redirect_before_cmd",
            "/bin/bash",
            "< in.txt wc -l",
            &["< in.txt wc -l"],
            &["wc *"],
        ),
        parsed(
            "redirect_fd_dup",
            "/bin/bash",
            "cargo test 2>&1",
            &["cargo test 2>&1"],
            &["cargo test *"],
        ),
        parsed(
            "here_string",
            "/bin/bash",
            "cat <<< 'hello'",
            &["cat <<< 'hello'"],
            &["cat *"],
        ),
        parsed(
            "heredoc_quoted",
            "/bin/bash",
            "cat <<'EOF'\n$(ignored)\nEOF",
            &["cat <<'EOF'\n$(ignored)\nEOF"],
            &["cat *"],
        ),
        parsed(
            "heredoc_unquoted_expand",
            "/bin/bash",
            "cat <<EOF\n$(date)\nEOF",
            &["cat <<EOF\n$(date)\nEOF", "date"],
            &["cat *", "date *"],
        ),
        // 5. Env assignments & declarations
        parsed("pure_assignment", "/bin/bash", "FOO=bar BAZ=qux", &[], &[]),
        parsed_with(
            "env_prefix_ls",
            "/bin/bash",
            "FOO=bar ls -la",
            &["FOO=bar ls -la"],
            &["ls -la"],
            &["ls *"],
            &[],
        ),
        parsed_with(
            "multi_env_prefix_push",
            "/bin/bash",
            "GIT_SSH=ssh GIT_TRACE=1 git push origin main",
            &["GIT_SSH=ssh GIT_TRACE=1 git push origin main"],
            &["git push origin main"],
            &["git push *"],
            &[],
        ),
        parsed_with(
            "ld_preload_bypass_attempt",
            "/bin/bash",
            "LD_PRELOAD=/tmp/lib.so cat /etc/shadow",
            &["LD_PRELOAD=/tmp/lib.so cat /etc/shadow"],
            &["cat /etc/shadow"],
            &["cat *"],
            &[],
        ),
        parsed(
            "export_decl",
            "/bin/bash",
            "export RUST_LOG=debug",
            &[],
            &[],
        ),
        parsed(
            "export_subst",
            "/bin/bash",
            "export TOKEN=$(id -u)",
            &["id -u"],
            &["id *"],
        ),
        parsed(
            "unset_decl",
            "/bin/bash",
            "unset AWS_SECRET_ACCESS_KEY",
            &[],
            &[],
        ),
        // 6. Directory tracking (`cd`, `pushd`, `Set-Location`, dynamic targets)
        parsed_with(
            "cd_and_ls",
            "/bin/bash",
            "cd crates && ls",
            &["ls"],
            &[],
            &["ls *"],
            &["crates"],
        ),
        parsed_with(
            "cd_quoted_spaces",
            "/bin/bash",
            "cd 'dir with spaces' && pwd",
            &["pwd"],
            &[],
            &["pwd *"],
            &["dir with spaces"],
        ),
        parsed_with(
            "pushd_and_pwd",
            "/bin/bash",
            "pushd /tmp && pwd",
            &["pwd"],
            &[],
            &["pwd *"],
            &["/tmp"],
        ),
        parsed(
            "cd_dynamic_var",
            "/bin/bash",
            "cd $TARGET && ls",
            &["cd $TARGET", "ls"],
            &["cd *", "ls *"],
        ),
        parsed(
            "cd_dash",
            "/bin/bash",
            "cd - && pwd",
            &["cd -", "pwd"],
            &["cd *", "pwd *"],
        ),
        parsed(
            "cd_quoted_cmd_literal",
            "/bin/bash",
            "'cd' /tmp",
            &["'cd' /tmp"],
            &["'cd' *"],
        ),
        parsed_with(
            "command_cd_opt",
            "/bin/bash",
            "command cd /opt && ls",
            &["command cd /opt", "ls"],
            &[],
            &["command *", "ls *"],
            &["/opt"],
        ),
        parsed_with(
            "cd_backslash_env_not_suppressed",
            "/bin/bash",
            "CDPATH=. cd sub",
            &["CDPATH=. cd sub"],
            &["cd sub"],
            &["cd *"],
            &["sub"],
        ),
        // 7. Control flow & quoting / line continuations
        parsed(
            "if_else_fi",
            "/bin/bash",
            "if test -f Cargo.toml; then echo ok; else echo missing; fi",
            &["test -f Cargo.toml", "echo ok", "echo missing"],
            &["test *", "echo *", "echo *"],
        ),
        parsed(
            "for_loop",
            "/bin/bash",
            "for f in a b; do wc -c $f; done",
            &["wc -c $f"],
            &["wc *"],
        ),
        parsed(
            "while_loop",
            "/bin/bash",
            "while true; do sleep 1; break; done",
            &["true", "sleep 1", "break"],
            &["true *", "sleep *", "break *"],
        ),
        parsed(
            "case_stmt",
            "/bin/bash",
            "case $x in a) echo A;; *) echo other;; esac",
            &["echo A", "echo other"],
            &["echo *", "echo *"],
        ),
        parsed(
            "ansi_c_quoting",
            "/bin/bash",
            r"printf $'a\nb\tc'",
            &[r"printf $'a\nb\tc'"],
            &["printf *"],
        ),
        parsed(
            "line_continuation",
            "/bin/bash",
            "cargo test \\\n  -p resec-perm",
            &["cargo test \\\n  -p resec-perm"],
            &["cargo test *"],
        ),
        parsed(
            "single_quoted_cmd_literal_dollar",
            "/bin/bash",
            "'$literal' arg",
            &["'$literal' arg"],
            &["'$literal' *"],
        ),
        parsed(
            "zsh_noglob_find",
            "/bin/zsh",
            "noglob find . -name *.rs",
            &["noglob find . -name *.rs"],
            &["noglob *"],
        ),
        parsed(
            "zsh_nocorrect_mv",
            "/bin/zsh",
            "nocorrect mv a b",
            &["nocorrect mv a b"],
            &["nocorrect *"],
        ),
        // 8. PowerShell commands
        parsed(
            "pwsh_get_childitem",
            "pwsh",
            "Get-ChildItem -Path crates",
            &["Get-ChildItem -Path crates"],
            &["Get-ChildItem *"],
        ),
        parsed(
            "pwsh_remove_item",
            "powershell.exe",
            "Remove-Item -Recurse -Force tmp_out",
            &["Remove-Item -Recurse -Force tmp_out"],
            &["Remove-Item *"],
        ),
        parsed(
            "pwsh_pipeline",
            "pwsh",
            "git status | Select-String Cargo",
            &["git status", "Select-String Cargo"],
            &["git status *", "Select-String *"],
        ),
        parsed(
            "pwsh_call_op",
            "pwsh",
            "& $exe --version",
            &["& $exe --version"],
            &["& $exe *"],
        ),
        parsed(
            "pwsh_static_method",
            "pwsh",
            r#"[IO.File]::ReadAllText("README.md")"#,
            &[r#"[IO.File]::ReadAllText("README.md")"#],
            &["[IO.File]::ReadAllText(*"],
        ),
        parsed(
            "pwsh_instance_method",
            "pwsh",
            "$proc.WaitForExit()",
            &["$proc.WaitForExit()"],
            &["$proc.WaitForExit(*"],
        ),
        parsed(
            "pwsh_subexpr",
            "pwsh",
            r#"Write-Output "$(Get-Date)""#,
            &[r#"Write-Output "$(Get-Date)""#, "Get-Date"],
            &["Write-Output *", "Get-Date *"],
        ),
        parsed_with(
            "pwsh_set_location",
            "pwsh",
            "Set-Location -LiteralPath '..\\other'; Get-Location",
            &["Get-Location"],
            &[],
            &["Get-Location *"],
            &["..\\other"],
        ),
        parsed(
            "pwsh_if_block",
            "pwsh",
            "if ($true) { Write-Host ok }",
            &["Write-Host ok"],
            &["Write-Host *"],
        ),
        parsed(
            "pwsh_herestring_redirect",
            "pwsh",
            "\"hi\" > out.txt",
            &["\"hi\" > out.txt"],
            &["\"hi\" *"],
        ),
        // 9. Unparseable / opaque constructs (deny-by-default)
        opaque(
            "opaque_unterminated_dbl_quote",
            "/bin/bash",
            "echo \"unclosed",
            OpaqueReason::UnterminatedQuote,
        ),
        opaque(
            "opaque_unterminated_sgl_quote",
            "/bin/bash",
            "echo 'unclosed",
            OpaqueReason::UnterminatedQuote,
        ),
        opaque(
            "opaque_unterminated_ansi_quote",
            "/bin/bash",
            "echo $'unclosed",
            OpaqueReason::UnterminatedQuote,
        ),
        opaque(
            "opaque_unterminated_escape",
            "/bin/bash",
            "echo trailing\\",
            OpaqueReason::UnterminatedEscape,
        ),
        opaque(
            "opaque_unterminated_backtick",
            "/bin/bash",
            "echo `unclosed",
            OpaqueReason::UnterminatedQuote,
        ),
        opaque(
            "opaque_dangling_and",
            "/bin/bash",
            "ls &&",
            OpaqueReason::InvalidStructure,
        ),
        opaque(
            "opaque_dangling_or",
            "/bin/bash",
            "ls ||",
            OpaqueReason::InvalidStructure,
        ),
        opaque(
            "opaque_dangling_pipe",
            "/bin/bash",
            "ls |",
            OpaqueReason::InvalidStructure,
        ),
        opaque(
            "opaque_leading_and",
            "/bin/bash",
            "&& ls",
            OpaqueReason::InvalidStructure,
        ),
        opaque(
            "opaque_dangling_redirect",
            "/bin/bash",
            "cat >",
            OpaqueReason::InvalidRedirect,
        ),
        opaque(
            "opaque_dangling_append",
            "/bin/bash",
            "echo hi >>",
            OpaqueReason::InvalidRedirect,
        ),
        opaque(
            "opaque_unclosed_heredoc",
            "/bin/bash",
            "cat <<EOF\nnever closed",
            OpaqueReason::Heredoc,
        ),
        opaque(
            "opaque_unclosed_if",
            "/bin/bash",
            "if true; then ls",
            OpaqueReason::InvalidStructure,
        ),
        opaque(
            "opaque_unclosed_for",
            "/bin/bash",
            "for x in a b; do echo $x",
            OpaqueReason::InvalidStructure,
        ),
        opaque(
            "opaque_unclosed_subshell",
            "/bin/bash",
            "(ls && pwd",
            OpaqueReason::InvalidStructure,
        ),
        opaque(
            "opaque_unclosed_brace",
            "/bin/bash",
            "{ ls;",
            OpaqueReason::InvalidStructure,
        ),
        opaque(
            "opaque_dynamic_var_head",
            "/bin/bash",
            "$CMD arg",
            OpaqueReason::DynamicCommandName,
        ),
        opaque(
            "opaque_dynamic_brace_head",
            "/bin/bash",
            "${BIN} push origin main",
            OpaqueReason::DynamicCommandName,
        ),
        opaque(
            "opaque_dynamic_subst_head",
            "/bin/bash",
            "$(echo rm) -rf /",
            OpaqueReason::DynamicCommandName,
        ),
        opaque(
            "opaque_dynamic_backtick_head",
            "/bin/bash",
            "`echo rm` -rf /",
            OpaqueReason::DynamicCommandName,
        ),
        opaque(
            "opaque_dynamic_env_prefix_head",
            "/bin/bash",
            "FOO=1 $CMD --flag",
            OpaqueReason::DynamicCommandName,
        ),
        opaque(
            "opaque_dynamic_path_head",
            "/bin/bash",
            "\"/bin/$CMD\" arg",
            OpaqueReason::DynamicCommandName,
        ),
        opaque(
            "opaque_pwsh_unterminated_quote",
            "pwsh",
            "Write-Host 'oops",
            OpaqueReason::UnterminatedQuote,
        ),
        opaque(
            "opaque_pwsh_dangling_redirect",
            "pwsh",
            "Get-Date >",
            OpaqueReason::InvalidRedirect,
        ),
        opaque(
            "opaque_pwsh_unterminated_backtick",
            "pwsh",
            "Write-Host `",
            OpaqueReason::UnterminatedEscape,
        ),
        opaque(
            "opaque_pwsh_unclosed_brace",
            "pwsh",
            "if ($true) { ls",
            OpaqueReason::InvalidStructure,
        ),
        opaque(
            "opaque_oversized_input",
            "/bin/bash",
            Box::leak(huge_command.into_boxed_str()),
            OpaqueReason::InvalidStructure,
        ),
    ];

    assert!(
        cases.len() >= 100,
        "golden table must hold at least 100 cases, found {}",
        cases.len()
    );

    let cwd = Path::new("/workspace");
    let allow_all = Ruleset::from_rules(vec![PermissionRule::allow("*", "*")]);
    let permissive_layers = EvaluationLayers {
        base: Some(&allow_all),
        ..EvaluationLayers::default()
    };

    for case in &cases {
        let actual = extract_shell_resources(case.command, case.shell, cwd);
        match (&case.expected, actual) {
            (
                Expected::Parsed {
                    resources,
                    stripped,
                    saves,
                    dirs,
                },
                ShellResourceExtraction::Parsed {
                    commands,
                    directories,
                },
            ) => {
                let actual_res: Vec<&str> = commands.iter().map(|c| c.resource.as_str()).collect();
                let actual_saves: Vec<&str> = commands.iter().map(|c| c.save.as_str()).collect();
                let actual_stripped: Vec<&str> = commands
                    .iter()
                    .filter_map(|c| c.command_without_env.as_deref())
                    .collect();
                let actual_dirs: Vec<&str> = directories.iter().map(String::as_str).collect();

                assert_eq!(actual_res, *resources, "case `{}` resources", case.name);
                assert_eq!(actual_saves, *saves, "case `{}` saves", case.name);
                assert_eq!(
                    actual_stripped, *stripped,
                    "case `{}` env-stripped commands",
                    case.name
                );
                if !dirs.is_empty() {
                    assert_eq!(actual_dirs, *dirs, "case `{}` directories", case.name);
                }
            }
            (Expected::Opaque(expected_reason), ShellResourceExtraction::Opaque { reason, .. }) => {
                assert_eq!(
                    reason, *expected_reason,
                    "case `{}` opaque reason",
                    case.name
                );
                // Deny-by-default even when ruleset grants `allow("*", "*")`.
                assert!(
                    matches!(
                        assert_shell_command(
                            &permissive_layers,
                            "golden-session",
                            None,
                            case.command,
                            case.shell,
                            cwd,
                        ),
                        PermissionDecision::Denied(DenyReason::OpaqueShell { .. })
                    ),
                    "case `{}` must fail closed under assert_shell_command",
                    case.name
                );
            }
            (_, other) => panic!(
                "case `{}` mismatched extraction outcome: {other:?}",
                case.name
            ),
        }
    }
}
