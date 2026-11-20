//! Ordered permission ruleset evaluation, shell resource extraction, and deny/ask/allow gating.

pub mod path_guard;
pub mod reply_flow;
pub mod rules;
pub mod saved;
pub mod shell_resources;

pub use path_guard::{
    expand_user_path, expand_user_path_with_home, is_filesystem_root, lexical_normalize, may_reach,
    path_inside, real_path, really_inside, BoundaryEscapeKind, CleanRoomPolicy, PathAccess,
    PathCheck, PathGuard,
};
pub use reply_flow::{
    check_never_unasked, NeverUnaskedCategory, NeverUnaskedHit, PermissionBroker, PermissionEvent,
    PermissionReply, ReplyFlowError, ReplyInput, ShellAssertParams,
};
pub use rules::{
    action_matches, assert_layered, normalize_action, wildcard_match, wildcard_match_with_case,
    DenyReason, EvaluationLayers, PermissionDecision, PermissionEffect, PermissionInvocation,
    PermissionRequest, PermissionRule, Ruleset,
};
pub use saved::{
    GrantConflict, GrantConflictKind, GrantScope, SavedGrant, SavedPermissionError,
    SavedPermissionStore,
};
pub use shell_resources::{
    assert_shell_command, extract_shell_resources, scan_command, ExtractedShellCommand,
    OpaqueReason, ScannedCommand, ShellDialect, ShellResourceExtraction, ShellScanOutput,
};
