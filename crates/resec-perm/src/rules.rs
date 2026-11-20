//! Ordered last-match-wins permission rulesets, wildcard/action matching, and layered
//! decision evaluation (`allow` | `ask` | `deny`).
//!
//! Behaviour spec: `OpenCode` (`packages/core/src/permission.ts`, `util/wildcard.ts`).

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;
use uuid::Uuid;

/// Permission outcome specified by a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PermissionEffect {
    Allow,
    Ask,
    Deny,
}

impl PermissionEffect {
    /// Return the stricter of two effects (`Deny` > `Ask` > `Allow`).
    #[must_use]
    pub const fn stricter(self, other: Self) -> Self {
        match (self, other) {
            (Self::Deny, _) | (_, Self::Deny) => Self::Deny,
            (Self::Ask, _) | (_, Self::Ask) => Self::Ask,
            (Self::Allow, Self::Allow) => Self::Allow,
        }
    }
}

/// Normalize legacy tool names into canonical permission action identifiers.
#[must_use]
pub fn normalize_action(action: &str) -> &str {
    match action {
        "bash" => "shell",
        "task" => "subagent",
        "apply_patch" => "patch",
        other => other,
    }
}

/// Return `true` when `rule_action` covers `invocation_action` (supporting aliases,
/// `*` wildcards such as `mcp:github:*`, and the `edit` group governing `write`/`patch`).
#[must_use]
pub fn action_matches(invocation_action: &str, rule_action: &str) -> bool {
    let norm_inv = normalize_action(invocation_action);
    let norm_rule = normalize_action(rule_action);
    wildcard_match_with_case(norm_inv, norm_rule, false)
        || (norm_rule == "edit" && matches!(norm_inv, "write" | "patch"))
}

/// Match `input` against `pattern` using `OpenCode` wildcard rules (`*`, `?`, normalized `/`,
/// optional trailing ` *`, and case-insensitivity on Windows hosts).
#[must_use]
pub fn wildcard_match(input: &str, pattern: &str) -> bool {
    wildcard_match_with_case(input, pattern, cfg!(windows))
}

/// Match `input` against `pattern` with explicit case-sensitivity control.
#[must_use]
pub fn wildcard_match_with_case(input: &str, pattern: &str, case_insensitive: bool) -> bool {
    let norm_input = input.replace('\\', "/");
    let norm_pattern = pattern.replace('\\', "/");

    if let Some(head) = norm_pattern.strip_suffix(" *") {
        if glob_match_str(&norm_input, head, case_insensitive) {
            return true;
        }
    }
    glob_match_str(&norm_input, &norm_pattern, case_insensitive)
}

fn glob_match_str(input: &str, pattern: &str, case_insensitive: bool) -> bool {
    let text: Vec<char> = input.chars().collect();
    let pat: Vec<char> = pattern.chars().collect();
    let mut t_idx = 0usize;
    let mut p_idx = 0usize;
    let mut star_p: Option<usize> = None;
    let mut star_t = 0usize;

    while t_idx < text.len() {
        if let Some(&pch) = pat.get(p_idx) {
            if pch == '*' {
                star_p = Some(p_idx);
                star_t = t_idx;
                p_idx += 1;
                continue;
            }
            if pch == '?' || chars_equal(text[t_idx], pch, case_insensitive) {
                t_idx += 1;
                p_idx += 1;
                continue;
            }
        }
        if let Some(sp) = star_p {
            star_t += 1;
            t_idx = star_t;
            p_idx = sp + 1;
        } else {
            return false;
        }
    }

    while pat.get(p_idx) == Some(&'*') {
        p_idx += 1;
    }
    p_idx == pat.len()
}

fn chars_equal(lhs: char, rhs: char, case_insensitive: bool) -> bool {
    if case_insensitive {
        lhs.to_lowercase().eq(rhs.to_lowercase())
    } else {
        lhs == rhs
    }
}

/// Single ordered permission rule matching `action` x `resource` glob -> [`PermissionEffect`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PermissionRule {
    pub action: String,
    pub resource: String,
    pub effect: PermissionEffect,
}

impl PermissionRule {
    /// Construct a rule with explicit `effect`.
    #[must_use]
    pub fn new(
        action: impl Into<String>,
        resource: impl Into<String>,
        effect: PermissionEffect,
    ) -> Self {
        Self {
            action: action.into(),
            resource: resource.into(),
            effect,
        }
    }

    /// Shorthand for an `allow` rule.
    #[must_use]
    pub fn allow(action: impl Into<String>, resource: impl Into<String>) -> Self {
        Self::new(action, resource, PermissionEffect::Allow)
    }

    /// Shorthand for an `ask` rule.
    #[must_use]
    pub fn ask(action: impl Into<String>, resource: impl Into<String>) -> Self {
        Self::new(action, resource, PermissionEffect::Ask)
    }

    /// Shorthand for a `deny` rule.
    #[must_use]
    pub fn deny(action: impl Into<String>, resource: impl Into<String>) -> Self {
        Self::new(action, resource, PermissionEffect::Deny)
    }
}

/// Ordered sequence of [`PermissionRule`]s evaluated last-match-wins.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Ruleset {
    rules: Vec<PermissionRule>,
}

impl Ruleset {
    /// Create an empty ruleset.
    #[must_use]
    pub const fn new() -> Self {
        Self { rules: Vec::new() }
    }

    /// Construct a ruleset from ordered rules (earliest lowest priority, latest highest).
    #[must_use]
    pub const fn from_rules(rules: Vec<PermissionRule>) -> Self {
        Self { rules }
    }

    /// Fail-closed default ruleset used when a requested agent cannot be resolved.
    #[must_use]
    pub fn missing_agent_deny() -> Self {
        Self::from_rules(vec![PermissionRule::deny("*", "*")])
    }

    /// Append a rule to the end of this ruleset (highest precedence).
    pub fn push(&mut self, rule: PermissionRule) {
        self.rules.push(rule);
    }

    /// Append multiple rules in order.
    pub fn extend<I>(&mut self, iter: I)
    where
        I: IntoIterator<Item = PermissionRule>,
    {
        self.rules.extend(iter);
    }

    /// Borrow underlying rules in order.
    #[must_use]
    pub fn rules(&self) -> &[PermissionRule] {
        &self.rules
    }

    /// Return `true` when this ruleset contains no rules.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Number of rules contained in this ruleset.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Merge multiple ordered rulesets into a single combined ruleset (later rulesets override
    /// earlier ones via last-match-wins).
    #[must_use]
    pub fn merge(rulesets: &[&Self]) -> Self {
        let total_len = rulesets.iter().map(|rs| rs.rules.len()).sum();
        let mut combined = Vec::with_capacity(total_len);
        for rs in rulesets {
            combined.extend(rs.rules.iter().cloned());
        }
        Self { rules: combined }
    }

    /// Return a new ruleset with `overlay` appended after `self`.
    #[must_use]
    pub fn with_overlay(&self, overlay: &Self) -> Self {
        Self::merge(&[self, overlay])
    }

    /// Evaluate `(action, resource)` using last-match-wins semantics. Unmatched inputs default
    /// to `{ action: normalized, resource: "*", effect: Ask }`.
    #[must_use]
    pub fn evaluate_single(&self, action: &str, resource: &str) -> PermissionRule {
        self.rules
            .iter()
            .rev()
            .find(|rule| {
                action_matches(action, &rule.action) && wildcard_match(resource, &rule.resource)
            })
            .cloned()
            .unwrap_or_else(|| PermissionRule {
                action: normalize_action(action).to_string(),
                resource: String::from("*"),
                effect: PermissionEffect::Ask,
            })
    }

    /// Return all rules whose `action` selector covers `action`, preserving order.
    #[must_use]
    pub fn relevant_rules(&self, action: &str) -> Vec<PermissionRule> {
        self.rules
            .iter()
            .filter(|rule| action_matches(action, &rule.action))
            .cloned()
            .collect()
    }

    /// Assert permission for `invocation` against this single ruleset.
    #[must_use]
    pub fn assert(&self, invocation: &PermissionInvocation) -> PermissionDecision {
        assert_layered(
            &EvaluationLayers {
                base: Some(self),
                ..EvaluationLayers::default()
            },
            invocation,
        )
    }

    /// Return `true` only when every resource in `invocation` resolves directly to `Allow`
    /// without prompting.
    #[must_use]
    pub fn allows(&self, invocation: &PermissionInvocation) -> bool {
        matches!(self.assert(invocation), PermissionDecision::Allowed)
    }

    /// Fail only when rules explicitly deny `invocation`; `Ask` and `Allow` both return `Ok(())`.
    ///
    /// # Errors
    ///
    /// Returns boxed [`DenyReason`] if any resource in `invocation` is denied by policy.
    pub fn assert_not_denied(
        &self,
        invocation: &PermissionInvocation,
    ) -> Result<(), Box<DenyReason>> {
        match self.assert(invocation) {
            PermissionDecision::Denied(reason) => Err(Box::new(reason)),
            PermissionDecision::Allowed | PermissionDecision::Ask(_) => Ok(()),
        }
    }
}

/// Tool/capability invocation submitted for permission evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionInvocation {
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    pub action: String,
    pub resources: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub save_patterns: Vec<String>,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub metadata: Map<String, Value>,
}

impl PermissionInvocation {
    /// Construct an invocation for `action` against `resources` within `session_id`.
    #[must_use]
    pub fn new(
        session_id: impl Into<String>,
        action: impl Into<String>,
        resources: Vec<String>,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            agent: None,
            action: action.into(),
            resources,
            save_patterns: Vec::new(),
            metadata: Map::new(),
        }
    }

    /// Attach the invoking agent identifier.
    #[must_use]
    pub fn with_agent(mut self, agent: impl Into<String>) -> Self {
        self.agent = Some(agent.into());
        self
    }

    /// Attach candidate wildcard patterns offered when user chooses `"always"`.
    #[must_use]
    pub fn with_save_patterns(mut self, save_patterns: Vec<String>) -> Self {
        self.save_patterns = save_patterns;
        self
    }

    /// Attach structured metadata displayed with a confirmation prompt.
    #[must_use]
    pub fn with_metadata(mut self, metadata: Map<String, Value>) -> Self {
        self.metadata = metadata;
        self
    }
}

/// Interactive confirmation request surfaced when evaluation resolves to `Ask`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionRequest {
    pub id: String,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    pub action: String,
    pub resources: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub save_patterns: Vec<String>,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub metadata: Map<String, Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched_rules: Vec<PermissionRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Structured denial reason emitted when permission cannot proceed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
pub enum DenyReason {
    #[error(
        "Permission denied for `{action}` on `{resource}` by rule `{}`",
        rule.resource
    )]
    RuleDenied {
        action: String,
        resource: String,
        rule: PermissionRule,
        relevant_rules: Vec<PermissionRule>,
    },
    #[error("Permission denied: unknown agent `{agent}`")]
    MissingAgent { agent: String },
    #[error("Permission `{action}` requires approval, and nobody is present to grant it")]
    UnattendedNotAllowed {
        action: String,
        resources: Vec<String>,
    },
    #[error("Shell command denied (unparseable/opaque: {reason})")]
    OpaqueShell { reason: String, command: String },
    #[error("Access to protected path `{path}` denied: {reason}")]
    ProtectedPath { path: String, reason: String },
}

/// Outcome of evaluating a [`PermissionInvocation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PermissionDecision {
    Allowed,
    Ask(PermissionRequest),
    Denied(DenyReason),
}

/// Layered inputs evaluated in order:
/// `base` -> `agent_overlay` -> `session_overlay`, with configured `Deny` enforced before
/// `saved_allows` and optional `unattended` settlement.
#[derive(Debug, Clone, Default)]
pub struct EvaluationLayers<'a> {
    pub base: Option<&'a Ruleset>,
    pub agent_overlay: Option<&'a Ruleset>,
    pub session_overlay: Option<&'a Ruleset>,
    pub saved_allows: Option<&'a Ruleset>,
    pub unattended: Option<&'a Ruleset>,
    pub agent_missing: bool,
}

/// Evaluate `invocation` across ordered [`EvaluationLayers`].
///
/// Precedence invariants:
/// 1. Unknown agent (`agent_missing == true`) fails closed with [`DenyReason::MissingAgent`].
/// 2. Explicit configured `Deny` across `base < agent_overlay < session_overlay` cannot be
///    overridden by `saved_allows` or `unattended`.
/// 3. Multiple resources combine conservatively (`Deny` > `Ask` > `Allow`).
/// 4. If `unattended` is active, remaining `Ask` decisions become `Allowed` only when covered by
///    `Allow` in `effective + unattended`, otherwise [`DenyReason::UnattendedNotAllowed`].
#[must_use]
pub fn assert_layered(
    layers: &EvaluationLayers<'_>,
    invocation: &PermissionInvocation,
) -> PermissionDecision {
    if layers.agent_missing {
        return PermissionDecision::Denied(DenyReason::MissingAgent {
            agent: invocation.agent.clone().unwrap_or_default(),
        });
    }

    let mut configured_slice: Vec<&Ruleset> = Vec::with_capacity(3);
    if let Some(base) = layers.base {
        configured_slice.push(base);
    }
    if let Some(agent) = layers.agent_overlay {
        configured_slice.push(agent);
    }
    if let Some(session) = layers.session_overlay {
        configured_slice.push(session);
    }
    let configured = Ruleset::merge(&configured_slice);

    let resources: Vec<String> = if invocation.resources.is_empty() {
        vec![String::from("*")]
    } else {
        invocation.resources.clone()
    };

    for res in &resources {
        let matched = configured.evaluate_single(&invocation.action, res);
        if matched.effect == PermissionEffect::Deny {
            return PermissionDecision::Denied(DenyReason::RuleDenied {
                action: invocation.action.clone(),
                resource: res.clone(),
                rule: matched,
                relevant_rules: configured.relevant_rules(&invocation.action),
            });
        }
    }

    let mut effective = configured;
    if let Some(saved) = layers.saved_allows {
        effective.extend(
            saved
                .rules()
                .iter()
                .filter(|rule| rule.effect == PermissionEffect::Allow)
                .cloned(),
        );
    }

    let mut matched_rules = Vec::with_capacity(resources.len());
    let mut needs_ask = false;
    for res in &resources {
        let matched = effective.evaluate_single(&invocation.action, res);
        match matched.effect {
            PermissionEffect::Deny => {
                return PermissionDecision::Denied(DenyReason::RuleDenied {
                    action: invocation.action.clone(),
                    resource: res.clone(),
                    rule: matched,
                    relevant_rules: effective.relevant_rules(&invocation.action),
                });
            }
            PermissionEffect::Ask => {
                needs_ask = true;
            }
            PermissionEffect::Allow => {}
        }
        matched_rules.push(matched);
    }

    if !needs_ask {
        return PermissionDecision::Allowed;
    }

    if let Some(unattended) = layers.unattended {
        let settled = effective.with_overlay(unattended);
        let all_allowed = resources.iter().all(|res| {
            settled.evaluate_single(&invocation.action, res).effect == PermissionEffect::Allow
        });
        if all_allowed {
            return PermissionDecision::Allowed;
        }
        return PermissionDecision::Denied(DenyReason::UnattendedNotAllowed {
            action: invocation.action.clone(),
            resources,
        });
    }

    PermissionDecision::Ask(PermissionRequest {
        id: Uuid::new_v4().to_string(),
        session_id: invocation.session_id.clone(),
        agent: invocation.agent.clone(),
        action: invocation.action.clone(),
        resources,
        save_patterns: invocation.save_patterns.clone(),
        metadata: invocation.metadata.clone(),
        matched_rules,
        message: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inv(action: &str, resources: &[&str]) -> PermissionInvocation {
        PermissionInvocation::new(
            "sess-1",
            action,
            resources.iter().map(|s| (*s).to_string()).collect(),
        )
    }

    #[test]
    fn last_match_wins_ordering_and_default_ask() {
        let rs = Ruleset::from_rules(vec![
            PermissionRule::allow("read", "*"),
            PermissionRule::ask("read", "*.env"),
            PermissionRule::ask("read", "*.env.*"),
            PermissionRule::allow("read", "*.env.example"),
        ]);

        assert_eq!(
            rs.assert(&inv("read", &["src/lib.rs"])),
            PermissionDecision::Allowed
        );
        assert!(matches!(
            rs.assert(&inv("read", &[".env"])),
            PermissionDecision::Ask(_)
        ));
        assert!(matches!(
            rs.assert(&inv("read", &[".env.local"])),
            PermissionDecision::Ask(_)
        ));
        assert_eq!(
            rs.assert(&inv("read", &[".env.example"])),
            PermissionDecision::Allowed
        );
        // Unmatched action defaults to Ask rather than Allow or Deny.
        let webfetch = rs.assert(&inv("webfetch", &["https://example.com"]));
        assert!(matches!(webfetch, PermissionDecision::Ask(_)));
    }

    #[test]
    fn wildcard_matching_handles_slashes_trailing_arg_star_and_question_mark() {
        assert!(wildcard_match_with_case(
            "git status",
            "git status *",
            false
        ));
        assert!(wildcard_match_with_case(
            "git status -s --branch",
            "git status *",
            false
        ));
        assert!(!wildcard_match_with_case(
            "git statusbar",
            "git status *",
            false
        ));
        assert!(wildcard_match_with_case(
            r"src\perm\rules.rs",
            "src/*/rules.rs",
            false
        ));
        assert!(wildcard_match_with_case("a1b", "a?b", false));
        assert!(!wildcard_match_with_case("a12b", "a?b", false));
        assert!(wildcard_match_with_case("line1\nline2", "line1*", false));
        assert!(!wildcard_match_with_case("Src/Lib.rs", "src/*", false));
        assert!(wildcard_match_with_case("Src/Lib.rs", "src/*", true));
    }

    #[test]
    fn action_aliases_and_edit_group_and_mcp_wildcards() {
        let rs = Ruleset::from_rules(vec![
            PermissionRule::allow("*", "*"),
            PermissionRule::deny("edit", "*"),
            PermissionRule::allow("edit", "docs/*"),
            PermissionRule::ask("shell", "git push *"),
            PermissionRule::deny("subagent", "*"),
            PermissionRule::ask("mcp:github:*", "*"),
        ]);

        assert!(matches!(
            rs.assert(&inv("write", &["src/main.rs"])),
            PermissionDecision::Denied(DenyReason::RuleDenied { .. })
        ));
        assert!(matches!(
            rs.assert(&inv("apply_patch", &["src/main.rs"])),
            PermissionDecision::Denied(DenyReason::RuleDenied { .. })
        ));
        assert_eq!(
            rs.assert(&inv("write", &["docs/guide.md"])),
            PermissionDecision::Allowed
        );
        assert!(matches!(
            rs.assert(&inv("bash", &["git push origin main"])),
            PermissionDecision::Ask(_)
        ));
        assert!(matches!(
            rs.assert(&inv("task", &["explore"])),
            PermissionDecision::Denied(_)
        ));
        assert!(matches!(
            rs.assert(&inv("mcp:github:create_issue", &["repo"])),
            PermissionDecision::Ask(_)
        ));
        assert_eq!(
            rs.assert(&inv("mcp:slack:post", &["general"])),
            PermissionDecision::Allowed
        );
    }

    #[test]
    fn configured_deny_cannot_be_overridden_by_saved_allows() {
        let base = Ruleset::from_rules(vec![
            PermissionRule::ask("shell", "*"),
            PermissionRule::deny("shell", "rm -rf /*"),
        ]);
        let saved = Ruleset::from_rules(vec![
            PermissionRule::allow("shell", "rm -rf /*"),
            PermissionRule::allow("shell", "git status *"),
        ]);
        let layers = EvaluationLayers {
            base: Some(&base),
            saved_allows: Some(&saved),
            ..EvaluationLayers::default()
        };

        assert_eq!(
            assert_layered(&layers, &inv("shell", &["git status"])),
            PermissionDecision::Allowed
        );
        assert!(matches!(
            assert_layered(&layers, &inv("shell", &["rm -rf /"])),
            PermissionDecision::Denied(DenyReason::RuleDenied { .. })
        ));
    }

    #[test]
    fn agent_and_session_overlays_plus_missing_agent_and_unattended_mode() {
        let base = Ruleset::from_rules(vec![
            PermissionRule::allow("read", "*"),
            PermissionRule::ask("shell", "*"),
            PermissionRule::deny("webfetch", "http://*"),
        ]);
        let agent = Ruleset::from_rules(vec![PermissionRule::allow("shell", "cargo test *")]);
        let session = Ruleset::from_rules(vec![PermissionRule::allow("shell", "git status *")]);
        let unattended = Ruleset::from_rules(vec![PermissionRule::allow("shell", "git diff *")]);

        // Unattended mode turns covered Ask into Allowed, blocks uncovered Ask, and preserves Deny.
        let unattended_layers = EvaluationLayers {
            base: Some(&base),
            agent_overlay: Some(&agent),
            session_overlay: Some(&session),
            unattended: Some(&unattended),
            ..EvaluationLayers::default()
        };
        assert_eq!(
            assert_layered(
                &unattended_layers,
                &inv("shell", &["cargo test -p resec-perm"])
            ),
            PermissionDecision::Allowed
        );
        assert_eq!(
            assert_layered(&unattended_layers, &inv("shell", &["git diff --stat"])),
            PermissionDecision::Allowed
        );
        assert!(matches!(
            assert_layered(&unattended_layers, &inv("shell", &["curl https://x"])),
            PermissionDecision::Denied(DenyReason::UnattendedNotAllowed { .. })
        ));
        assert!(matches!(
            assert_layered(&unattended_layers, &inv("webfetch", &["http://insecure"])),
            PermissionDecision::Denied(DenyReason::RuleDenied { .. })
        ));

        // Missing agent always fails closed even when base ruleset would allow.
        let missing = EvaluationLayers {
            base: Some(&base),
            agent_missing: true,
            ..EvaluationLayers::default()
        };
        assert!(matches!(
            assert_layered(&missing, &inv("read", &["README.md"]).with_agent("ghost")),
            PermissionDecision::Denied(DenyReason::MissingAgent { agent }) if agent == "ghost"
        ));
    }

    #[test]
    fn multi_resource_invocation_uses_strictest_effect() {
        let rs = Ruleset::from_rules(vec![
            PermissionRule::allow("shell", "ls*"),
            PermissionRule::ask("shell", "git push *"),
            PermissionRule::deny("shell", "rm -rf *"),
        ]);

        assert!(matches!(
            rs.assert(&inv("shell", &["ls -la", "git push origin main"])),
            PermissionDecision::Ask(req) if req.matched_rules.len() == 2
        ));
        assert!(matches!(
            rs.assert(&inv("shell", &["ls -la", "rm -rf /tmp/x"])),
            PermissionDecision::Denied(DenyReason::RuleDenied { .. })
        ));
        assert!(rs.allows(&inv("shell", &["ls"])));
        assert!(rs
            .assert_not_denied(&inv("shell", &["git push origin main"]))
            .is_ok());
        assert!(rs.assert_not_denied(&inv("shell", &["rm -rf /"])).is_err());
    }
}
