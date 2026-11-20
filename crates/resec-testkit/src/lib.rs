//! `resec-testkit`: Scripted faux provider harness, test fixtures, and streaming simulators for ReSec AI.
// Testkit library root, MIT OR Apache-2.0.

pub mod faux;
pub mod fixtures;
pub mod pacing;
pub mod scripted;

pub use faux::{
    load_faux_script_from_file, load_faux_script_from_str, parse_faux_script,
    register_faux_provider, register_faux_provider_from_script, FauxChildQueue, FauxModelBuilder,
    FauxModelDefinition, FauxProviderRegistration, FauxQueueBuilder, FauxResponseStep, FauxScript,
    RegisterFauxProviderOptions,
};
pub use fixtures::{
    mock_agent_model, mock_anthropic, mock_assistant_message, mock_gemini, mock_model, mock_openai,
    mock_reasoning_model, mock_thinking_message, mock_tool_call_message, mock_tool_result_message,
    mock_user_message,
};
pub use pacing::{AiEventCollector, PacingChunker, StreamCollector};
pub use scripted::{
    create_test_scripted_provider, ScriptStep, ScriptedProvider, ScriptedProviderExt, ScriptedTurn,
    ScriptedTurnBuilder,
};
