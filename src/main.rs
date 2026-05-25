mod proto {
    tonic::include_proto!("commandexecutor");
}

mod auth;
mod types;

use auth::AuthLayer;
use types::Config;

use anyhow::Result;
use proto::command_executor_server::{CommandExecutor, CommandExecutorServer};
use proto::{CommandRequest, CommandResponse};
use std::sync::Arc;
use tokio::process::Command;
use tonic::{transport::Server, Request, Response, Status};
use tracing::{debug, error, info, instrument, warn};
use tracing_subscriber::EnvFilter;

#[derive(Debug)]
struct MyCommandExecutor {
    config: Arc<Config>,
}

#[tonic::async_trait]
impl CommandExecutor for MyCommandExecutor {
    #[instrument(skip(self, request), fields(user_email, command, args_len))]
    async fn execute_command(
        &self,
        request: Request<CommandRequest>,
    ) -> Result<Response<CommandResponse>, Status> {
        // Extract user email from request extensions
        let user_email = request
            .extensions()
            .get::<String>()
            .cloned()
            .unwrap_or_else(|| "unknown".to_string());
        tracing::Span::current().record("user_email", user_email.as_str());
        if !self.config.allowed_users.contains(&user_email) {
            warn!(%user_email, "user is not allowed to execute commands");
            return Ok(Response::new(CommandResponse {
                exit_code: 1,
                stdout: "".into(),
                stderr: "".into(),
                error: format!("User '{}' is not allowed", user_email),
            }));
        }
        let req = request.into_inner();
        tracing::Span::current().record("command", req.command.as_str());

        debug!(args = ?req.args, "received command execution request");

        let allowed = self
            .config
            .allowed_commands
            .iter()
            .find(|c| c.name == req.command);
        if let Some(cmd) = allowed {
            // Validate args
            if !cmd.allowed_args.is_empty() {
                for arg in &req.args {
                    if !cmd.allowed_args.contains(arg) {
                        warn!(command = %cmd.name, arg, "argument is not allowed for command");
                        return Ok(Response::new(CommandResponse {
                            exit_code: 1,
                            stdout: "".into(),
                            stderr: "".into(),
                            error: format!(
                                "Argument '{}' not allowed for command '{}'",
                                arg, cmd.name
                            ),
                        }));
                    }
                }
            }
            // Execute command
            info!(command = %cmd.name, args_len = req.args.len(), "executing command");
            let output = Command::new(&cmd.name).args(&req.args).output().await;
            match output {
                Ok(out) => {
                    let exit_code = out.status.code().unwrap_or(-1);
                    if exit_code == 0 {
                        info!(command = %cmd.name, exit_code, "command completed");
                    } else {
                        warn!(command = %cmd.name, exit_code, "command exited unsuccessfully");
                    }
                    Ok(Response::new(CommandResponse {
                        exit_code,
                        stdout: String::from_utf8_lossy(&out.stdout).to_string(),
                        stderr: String::from_utf8_lossy(&out.stderr).to_string(),
                        error: "".into(),
                    }))
                }
                Err(e) => {
                    error!(command = %cmd.name, error = %e, "failed to execute command");
                    Ok(Response::new(CommandResponse {
                        exit_code: 1,
                        stdout: "".into(),
                        stderr: "".into(),
                        error: format!("Failed to execute: {}", e),
                    }))
                }
            }
        } else {
            warn!(command = %req.command, "command is not allowed");
            Ok(Response::new(CommandResponse {
                exit_code: 1,
                stdout: "".into(),
                stderr: "".into(),
                error: format!("Command '{}' not allowed", req.command),
            }))
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "ecute=info".into()))
        .init();

    // Load config
    info!("loading configuration");
    let settings = config::Config::builder()
        .add_source(config::File::with_name("config/config.yaml"))
        .build()?;
    let config: Config = settings.try_deserialize()?;
    let addr = "[::1]:50051".parse().unwrap();
    info!(
        %addr,
        allowed_users = config.allowed_users.len(),
        allowed_commands = config.allowed_commands.len(),
        "configuration loaded"
    );
    let config = Arc::new(config);
    let svc = MyCommandExecutor {
        config: config.clone(),
    };

    // Auth Middleware
    let auth = AuthLayer { config };

    info!(%addr, "gRPC server with JWT and Basic auth listening");
    Server::builder()
        .layer(auth)
        .add_service(CommandExecutorServer::new(svc))
        .serve(addr)
        .await?;
    Ok(())
}
