#![forbid(unsafe_code)]

//! Sentinel specialist team roles, security gate findings/policies, and workflow handoff types.

use serde::{Deserialize, Serialize};

/// Specialist role in the ReSec Sentinel engineering and security team.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SentinelRole {
    /// Coordinates specialist delegations and enforces the security gate prior to sign-off.
    Orchestrator,
    /// Implements production code and unit/integration fixes.
    Coding,
    /// Independent read-only security reviewer owning gate approval.
    SecurityTesting,
    /// Manages CI/CD workflows, containers, and release automation.
    DevOps,
    /// Hardens infrastructure manifests, IAM policies, and sandboxes.
    Infrastructure,
    /// Authors technical documentation, changelogs, and operator runbooks.
    Documentation,
}

impl SentinelRole {
    /// Complete ordered roster of Sentinel specialist roles.
    pub const ALL: [Self; 6] = [
        Self::Orchestrator,
        Self::Coding,
        Self::SecurityTesting,
        Self::DevOps,
        Self::Infrastructure,
        Self::Documentation,
    ];

    /// Canonical ReSec agent identifier associated with this role.
    #[must_use]
    pub const fn as_agent_id(self) -> &'static str {
        match self {
            Self::Orchestrator => "sentinel-orchestrator",
            Self::Coding => "sentinel-coding",
            Self::SecurityTesting => "sentinel-security",
            Self::DevOps => "sentinel-devops",
            Self::Infrastructure => "sentinel-infra",
            Self::Documentation => "sentinel-docs",
        }
    }
}

/// Ordered severity classification for security gate findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecuritySeverity {
    /// Informational observation.
    Info,
    /// Low-risk hardening improvement.
    Low,
    /// Moderate risk subject to threshold policy.
    Medium,
    /// High-risk finding blocking approval unless explicitly waived when permitted.
    High,
    /// Critical finding that unconditionally blocks approval and cannot be waived.
    Critical,
}

/// Domain category of a [`SecurityFinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingCategory {
    /// Exposed credential, API key, token, or private key material.
    SecretExposure,
    /// Unsafe memory block or unguarded unsafe execution construct.
    UnsafeExecution,
    /// Command, SQL, shell, or template injection surface.
    InjectionRisk,
    /// Missing authentication/TLS verification or wildcard privilege grant.
    AuthBypass,
    /// Dependency lockfile tampering or untrusted remote fetch execution.
    SupplyChain,
    /// Violation of repository coding/process safety rules.
    PolicyViolation,
    /// Insecure infrastructure permission, file mode, or network exposure.
    InfraMisconfig,
}

/// Single security finding emitted during artifact scanning or specialist review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityFinding {
    /// Unique finding identifier.
    pub finding_id: String,
    /// Risk category.
    pub category: FindingCategory,
    /// Risk severity.
    pub severity: SecuritySeverity,
    /// Concise finding summary.
    pub title: String,
    /// Affected file path, symbol, or resource location.
    pub location: String,
    /// Redacted or structural evidence supporting the finding.
    pub evidence: String,
    /// Actionable remediation guidance.
    pub remediation: String,
    /// Explicit waiver flag (never overrides [`SecuritySeverity::Critical`]).
    pub waived: bool,
}

/// Policy rules governing [`SecurityGateVerdict`] approval decisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityGatePolicy {
    /// Minimum finding severity that blocks gate approval.
    pub block_on_min_severity: SecuritySeverity,
    /// Whether review by [`SentinelRole::SecurityTesting`] is mandatory.
    pub require_security_review: bool,
    /// Whether non-critical blocking findings may pass when explicitly marked `waived`.
    pub allow_waiver_below_critical: bool,
    /// Maximum tolerated non-waived [`SecuritySeverity::Medium`] findings before blocking.
    pub max_medium_findings: usize,
}

impl Default for SecurityGatePolicy {
    fn default() -> Self {
        Self {
            block_on_min_severity: SecuritySeverity::High,
            require_security_review: true,
            allow_waiver_below_critical: true,
            max_medium_findings: 3,
        }
    }
}

/// Enforced decision issued by the Sentinel security gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityGateVerdict {
    /// Unique gate evaluation identifier.
    pub gate_id: String,
    /// `true` only when no blocking findings remain under the active policy.
    pub approved: bool,
    /// Findings preventing release or workflow completion.
    #[serde(default)]
    pub blocking_findings: Vec<SecurityFinding>,
    /// Findings tolerated or explicitly waived under policy.
    #[serde(default)]
    pub non_blocking_findings: Vec<SecurityFinding>,
    /// Role authoring this verdict (must be [`SentinelRole::SecurityTesting`]).
    pub reviewer_role: SentinelRole,
    /// Human-readable gate summary.
    pub rationale: String,
}

/// Structured handoff record passed between Sentinel specialists during a workflow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffArtifact {
    /// Unique handoff artifact identifier.
    pub artifact_id: String,
    /// Delegating role.
    pub from_role: SentinelRole,
    /// Executing specialist role.
    pub to_role: SentinelRole,
    /// Concise summary of work completed in this handoff.
    pub summary: String,
    /// Workspace-relative file paths created or modified.
    #[serde(default)]
    pub changed_files: Vec<String>,
    /// Verification commands executed during this step.
    #[serde(default)]
    pub verification_commands: Vec<String>,
    /// Any findings raised or observed during this step.
    #[serde(default)]
    pub findings: Vec<SecurityFinding>,
}

/// Lifecycle state of a coordinated Sentinel team workflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SentinelStageStatus {
    /// Workflow initialized and awaiting execution.
    Pending,
    /// Specialist delegations are running.
    InProgress,
    /// Execution finished; awaiting mandatory security gate evaluation.
    AwaitingSecurityGate,
    /// Security gate approved the change set.
    Approved,
    /// Security gate blocked completion due to unresolved findings or policy failures.
    Blocked,
    /// Workflow finished and cleared the enforced security gate.
    Completed,
}

/// Full audit report produced by a Sentinel team workflow run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentinelWorkflowReport {
    /// Unique workflow identifier.
    pub workflow_id: String,
    /// Goal statement executed by the team.
    pub goal: String,
    /// Ordered specialist handoffs recorded during execution.
    #[serde(default)]
    pub delegations: Vec<HandoffArtifact>,
    /// Security gate verdict required prior to sign-off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_verdict: Option<SecurityGateVerdict>,
    /// Terminal or current workflow status.
    pub final_status: SentinelStageStatus,
    /// Chronological audit trail entries.
    #[serde(default)]
    pub audit_log: Vec<String>,
}
