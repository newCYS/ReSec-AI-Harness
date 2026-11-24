//! `resec serve`: start an OpenCode-compatible HTTP/SSE server backed by the daemon supervisor.

use std::path::PathBuf;

use resec_server::{BasicAuthConfig, ServerConfig, DEFAULT_HOST, DEFAULT_PORT};

/// Parsed arguments for `resec serve`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServeCommandArgs {
    pub host: String,
    pub port: u16,
    pub cors_origins: Vec<String>,
    pub socket: Option<PathBuf>,
    pub cwd: Option<PathBuf>,
    pub agent_dir: Option<PathBuf>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub no_daemon: bool,
    pub help: bool,
}

impl Default for ServeCommandArgs {
    fn default() -> Self {
        Self {
            host: DEFAULT_HOST.to_string(),
            port: DEFAULT_PORT,
            cors_origins: Vec::new(),
            socket: None,
            cwd: None,
            agent_dir: None,
            username: None,
            password: None,
            no_daemon: false,
            help: false,
        }
    }
}

fn take_value(args: &[String], index: &mut usize, flag: &str) -> Result<String, String> {
    *index += 1;
    args.get(*index)
        .cloned()
        .ok_or_else(|| format!("{flag} requires a value"))
}

/// Parse `resec serve` CLI arguments.
///
/// # Errors
///
/// Returns a human-readable error message when a flag value is missing, `--port`
/// cannot parse as a `u16`, or an unknown option/argument is supplied.
pub fn parse_serve_args(args: &[String]) -> Result<ServeCommandArgs, String> {
    let default_host = std::env::var("RESEC_SERVER_HOST")
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| DEFAULT_HOST.to_string());
    let default_port = match std::env::var("RESEC_SERVER_PORT") {
        Ok(raw) if !raw.is_empty() => raw
            .parse::<u16>()
            .map_err(|_| format!("Invalid RESEC_SERVER_PORT: {raw}"))?,
        _ => DEFAULT_PORT,
    };
    parse_serve_args_with_defaults(args, default_host, default_port)
}

fn parse_serve_args_with_defaults(
    args: &[String],
    default_host: String,
    default_port: u16,
) -> Result<ServeCommandArgs, String> {
    let mut parsed = ServeCommandArgs {
        host: default_host,
        port: default_port,
        ..ServeCommandArgs::default()
    };
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        match arg {
            "--help" | "-h" => parsed.help = true,
            "--no-daemon" => parsed.no_daemon = true,
            "--port" | "-p" => {
                let raw = take_value(args, &mut index, arg)?;
                parsed.port = raw
                    .parse::<u16>()
                    .map_err(|_| format!("Invalid port value: {raw}"))?;
            }
            "--hostname" | "--host" => {
                parsed.host = take_value(args, &mut index, arg)?;
            }
            "--cors" => {
                parsed.cors_origins.push(take_value(args, &mut index, arg)?);
            }
            "--socket" | "--daemon-socket" => {
                parsed.socket = Some(PathBuf::from(take_value(args, &mut index, arg)?));
            }
            "--cwd" => {
                parsed.cwd = Some(PathBuf::from(take_value(args, &mut index, arg)?));
            }
            "--agent-dir" => {
                parsed.agent_dir = Some(PathBuf::from(take_value(args, &mut index, arg)?));
            }
            "--username" => {
                parsed.username = Some(take_value(args, &mut index, arg)?);
            }
            "--password" => {
                parsed.password = Some(take_value(args, &mut index, arg)?);
            }
            other => return Err(format!("Unknown option for serve: {other}")),
        }
        index += 1;
    }
    Ok(parsed)
}

/// Help output printed by `resec serve --help`.
#[must_use]
pub fn serve_help_text() -> &'static str {
    "Usage:\n  resec serve [--port <port>] [--hostname <host>] [--cors <origin>]\n\nStart a headless HTTP/SSE server backed by the background daemon.\n\nOptions:\n  -p, --port <port>       TCP port to listen on (default: 4096)\n  --hostname <host>       Host address to bind (default: 127.0.0.1)\n  --cors <origin>         Allow an additional CORS origin (repeatable)\n  --socket <path>         Explicit daemon supervisor socket or pipe path\n  --cwd <dir>             Workspace directory to expose over HTTP\n  --agent-dir <dir>       Agent configuration directory override\n  --no-daemon             Do not auto-start the background daemon\n"
}

fn resolve_auth(parsed: &ServeCommandArgs) -> Option<BasicAuthConfig> {
    if let Some(password) = parsed.password.as_ref().filter(|p| !p.is_empty()) {
        let username = parsed
            .username
            .as_ref()
            .filter(|u| !u.is_empty())
            .cloned()
            .unwrap_or_else(|| "resec".to_string());
        return Some(BasicAuthConfig {
            username,
            password: password.clone(),
        });
    }
    let mut env_auth = BasicAuthConfig::from_env()?;
    if let Some(username) = parsed.username.as_ref().filter(|u| !u.is_empty()) {
        env_auth.username.clone_from(username);
    }
    Some(env_auth)
}

/// Execute `resec serve` synchronously on a multi-threaded Tokio runtime.
#[must_use]
pub fn run_serve_command(args: &[String]) -> i32 {
    let parsed = match parse_serve_args(args) {
        Ok(parsed) => parsed,
        Err(error) => {
            eprintln!("Error: {error}");
            return 1;
        }
    };
    if parsed.help {
        print!("{}", serve_help_text());
        return 0;
    }

    let cwd = parsed
        .cwd
        .clone()
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let agent_dir = parsed
        .agent_dir
        .clone()
        .unwrap_or_else(crate::config::get_agent_dir);
    let socket_path = parsed
        .socket
        .clone()
        .unwrap_or_else(|| crate::config::resolve_daemon_socket_path(None));
    let auth = resolve_auth(&parsed);

    let config = ServerConfig::new(cwd.clone(), agent_dir, socket_path.clone())
        .with_host(parsed.host)
        .with_port(parsed.port)
        .with_cors_origins(parsed.cors_origins)
        .with_auth(auth);

    let runtime = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(error) => {
            eprintln!("Error: failed to start async runtime: {error}");
            return 1;
        }
    };

    runtime.block_on(async move {
        if !parsed.no_daemon {
            if let Err(error) =
                crate::interactive_mode::ensure_daemon_running(&socket_path, &cwd).await
            {
                eprintln!("Error: failed to connect or start daemon: {error:#}");
                return 1;
            }
        }
        let handle = match resec_server::start_server(config).await {
            Ok(handle) => handle,
            Err(error) => {
                eprintln!("Error: failed to start HTTP server: {error:#}");
                return 1;
            }
        };
        println!("ReSec AI server listening on {}", handle.base_url());
        if let Err(error) = tokio::signal::ctrl_c().await {
            eprintln!("Error: signal listener failed: {error}");
        }
        handle.shutdown().await;
        0
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_serve_args_handles_defaults_flags_and_errors() {
        let empty = parse_serve_args_with_defaults(&[], DEFAULT_HOST.to_string(), DEFAULT_PORT)
            .expect("empty args parse");
        assert_eq!(empty.host, "127.0.0.1");
        assert_eq!(empty.port, 4096);
        assert!(!empty.no_daemon);

        let args: Vec<String> = [
            "-p",
            "8080",
            "--hostname",
            "0.0.0.0",
            "--cors",
            "https://a.example",
            "--cors",
            "https://b.example",
            "--no-daemon",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        let parsed = parse_serve_args_with_defaults(&args, DEFAULT_HOST.to_string(), DEFAULT_PORT)
            .expect("valid flags");
        assert_eq!(parsed.port, 8080);
        assert_eq!(parsed.host, "0.0.0.0");
        assert_eq!(
            parsed.cors_origins,
            vec![
                "https://a.example".to_string(),
                "https://b.example".to_string()
            ]
        );
        assert!(parsed.no_daemon);

        let bad_port = parse_serve_args_with_defaults(
            &["--port".to_string(), "bogus".to_string()],
            DEFAULT_HOST.to_string(),
            DEFAULT_PORT,
        );
        assert!(bad_port.is_err());

        let unknown = parse_serve_args_with_defaults(
            &["--unknown".to_string()],
            DEFAULT_HOST.to_string(),
            DEFAULT_PORT,
        );
        assert!(unknown.is_err());
    }
}
