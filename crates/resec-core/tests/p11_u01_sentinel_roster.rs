#![forbid(unsafe_code)]

use resec_perm::PermissionEffect;
use resec_types::sentinel::SentinelRole;

use resec_core::sentinel::{
    build_sentinel_team, sentinel_agent_for_role, sentinel_role_for_agent_id,
    validate_team_separation,
};

#[test]
fn sentinel_roster_contains_all_six_specialists_with_valid_mapping() {
    let team = build_sentinel_team();
    assert_eq!(team.len(), 6);
    assert!(validate_team_separation(&team).is_ok());

    for role in SentinelRole::ALL {
        let agent = sentinel_agent_for_role(role);
        assert_eq!(sentinel_role_for_agent_id(&agent.id), Some(role));
    }
    assert!(sentinel_role_for_agent_id("unknown-agent").is_none());
}

#[test]
fn security_orchestrator_and_docs_enforce_least_privilege_rulesets() {
    let security = sentinel_agent_for_role(SentinelRole::SecurityTesting);
    assert!(security.is_subagent_callable());
    assert!(!security.is_tool_allowed("write"));
    assert!(!security.is_tool_allowed("edit"));
    assert!(!security.is_tool_allowed("patch"));
    assert!(security.is_tool_allowed("read"));
    let sec_rules = security.to_permission_ruleset();
    assert_eq!(
        sec_rules.evaluate_single("write", "src/lib.rs").effect,
        PermissionEffect::Deny
    );
    assert_eq!(
        sec_rules.evaluate_single("read", "src/lib.rs").effect,
        PermissionEffect::Allow
    );

    let orchestrator = sentinel_agent_for_role(SentinelRole::Orchestrator);
    assert!(orchestrator.is_primary_selectable());
    assert!(!orchestrator.is_tool_allowed("write"));
    assert!(orchestrator.is_tool_allowed("subagent"));

    let docs = sentinel_agent_for_role(SentinelRole::Documentation);
    assert!(!docs.is_tool_allowed("shell"));
    assert!(!docs.is_tool_allowed("bash"));
    assert!(docs.is_tool_allowed("write"));

    let coding = sentinel_agent_for_role(SentinelRole::Coding);
    assert!(coding.is_tool_allowed("write"));
    assert!(coding.is_tool_allowed("shell"));
}

#[test]
fn validate_team_separation_rejects_missing_role_or_writable_security_agent() {
    let mut team = build_sentinel_team();
    team.retain(|a| a.id != SentinelRole::DevOps.as_agent_id());
    let missing_err = validate_team_separation(&team).expect_err("missing role must fail");
    assert!(missing_err.contains("sentinel-devops"));

    let mut compromised = build_sentinel_team();
    let sec = compromised
        .iter_mut()
        .find(|m| m.id == SentinelRole::SecurityTesting.as_agent_id())
        .expect("security member");
    sec.permissions.clear();
    let priv_err = validate_team_separation(&compromised).expect_err("writable security must fail");
    assert!(priv_err.contains("sentinel-security"));
}
