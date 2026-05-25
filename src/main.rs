mod proto {
    tonic::include_proto!("commandexecutor");
}

use anyhow::Result;
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, TokenData, Validation};
use proto::command_executor_server::{CommandExecutor, CommandExecutorServer};
use proto::{CommandRequest, CommandResponse};
use reqwest::Client;
use serde::Deserialize;
use serde_json::Value;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::process::Command;
use tonic::body::Body;
use tonic::codegen::http::{Request as HttpRequest, Response as HttpResponse};
use tonic::codegen::Service;
use tonic::{transport::Server, Request, Response, Status};
use tower::Layer;
use tracing::{debug, error, info, instrument, warn};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Deserialize, Clone)]
struct AllowedCommand {
    name: String,
    allowed_args: Vec<String>,
}

#[derive(Debug, Deserialize, Clone)]
struct OAuth2Settings {
    jwks_url: String,
    audience: String,
    issuer: String,
}

#[derive(Debug, Deserialize, Clone)]
struct BasicAuthSettings {
    username: String,
    password: String,
}

#[derive(Debug, Deserialize, Clone)]
struct Config {
    oauth2: OAuth2Settings,
    basic_auth: BasicAuthSettings,
    allowed_users: Vec<String>,
    allowed_commands: Vec<AllowedCommand>,
}

#[derive(Debug)]
struct MyCommandExecutor {
    config: Arc<Config>,
}

#[derive(Debug, Clone)]
struct AuthLayer {
    config: Arc<Config>,
}

impl<S> Layer<S> for AuthLayer {
    type Service = AuthService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        AuthService {
            inner,
            config: self.config.clone(),
        }
    }
}

#[derive(Debug, Clone)]
struct AuthService<S> {
    inner: S,
    config: Arc<Config>,
}

impl<S> Service<HttpRequest<Body>> for AuthService<S>
where
    S: Service<HttpRequest<Body>, Response = HttpResponse<Body>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: HttpRequest<Body>) -> Self::Future {
        let config = self.config.clone();
        let mut inner = self.inner.clone();

        Box::pin(async move {
            match authenticate_request(&config, &mut req).await {
                Ok(()) => inner.call(req).await,
                Err(status) => {
                    warn!(code = ?status.code(), message = status.message(), "authentication rejected");
                    Ok(status.into_http())
                }
            }
        })
    }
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
        tracing::Span::current().record("args_len", req.args.len());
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

// JWKS and JWT validation helpers
#[instrument(skip(jwks_url), fields(kid))]
async fn get_jwk(jwks_url: &str, kid: &str) -> Result<DecodingKey, Status> {
    let client = Client::new();
    debug!("fetching JWKS");
    let jwks: Value = client
        .get(jwks_url)
        .send()
        .await
        .map_err(|e| {
            warn!(error = %e, "failed to fetch JWKS");
            Status::unauthenticated("Failed to fetch JWKS")
        })?
        .json()
        .await
        .map_err(|e| {
            warn!(error = %e, "invalid JWKS JSON");
            Status::unauthenticated("Invalid JWKS JSON")
        })?;
    let keys = jwks["keys"].as_array().ok_or_else(|| {
        warn!("JWKS response has no keys array");
        Status::unauthenticated("No 'keys' in JWKS")
    })?;
    for key in keys {
        if key["kid"] == kid {
            let n = key["n"].as_str().ok_or_else(|| {
                warn!("matching JWK has no modulus");
                Status::unauthenticated("No 'n' in JWK")
            })?;
            let e = key["e"].as_str().ok_or_else(|| {
                warn!("matching JWK has no exponent");
                Status::unauthenticated("No 'e' in JWK")
            })?;
            return DecodingKey::from_rsa_components(n, e).map_err(|e| {
                warn!(error = %e, "invalid RSA components in JWK");
                Status::unauthenticated("Invalid RSA components")
            });
        }
    }
    warn!("no matching JWK found");
    Err(Status::unauthenticated("No matching JWK found"))
}

#[instrument(skip(config, req), fields(kid, user_email))]
async fn authenticate_request(config: &Config, req: &mut HttpRequest<Body>) -> Result<(), Status> {
    let auth_header = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let auth_header = match auth_header.as_deref() {
        Some(auth_header) => auth_header,
        None => {
            warn!("missing authorization header");
            return Err(Status::unauthenticated("Missing Authorization header"));
        }
    };

    if let Some(token) = auth_header.strip_prefix("Bearer ") {
        return authenticate_bearer(config, req, token).await;
    }

    if let Some(credentials) = auth_header.strip_prefix("Basic ") {
        return authenticate_basic(config, req, credentials);
    }

    warn!("unsupported authorization scheme");
    Err(Status::unauthenticated("Unsupported authorization scheme"))
}

async fn authenticate_bearer(
    config: &Config,
    req: &mut HttpRequest<Body>,
    token: &str,
) -> Result<(), Status> {
    let header = decode_header(token).map_err(|e| {
        warn!(error = %e, "invalid token header");
        Status::unauthenticated("Invalid token header")
    })?;
    let kid = header.kid.ok_or_else(|| {
        warn!("token header has no kid");
        Status::unauthenticated("No kid in token header")
    })?;
    tracing::Span::current().record("kid", kid.as_str());

    let decoding_key = get_jwk(&config.oauth2.jwks_url, &kid).await?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_audience(&[config.oauth2.audience.clone()]);
    validation.set_issuer(&[config.oauth2.issuer.clone()]);

    let token_data: TokenData<Value> =
        decode::<Value>(token, &decoding_key, &validation).map_err(|e| {
            warn!(error = %e, "JWT validation failed");
            Status::unauthenticated("JWT validation failed")
        })?;
    validate_claims(&token_data.claims, &config.oauth2)?;

    let email = extract_email(&token_data.claims).ok_or_else(|| {
        warn!("token claims have no email");
        Status::unauthenticated("No email in token claims")
    })?;
    tracing::Span::current().record("user_email", email.as_str());
    req.extensions_mut().insert(email);
    debug!("request authenticated with bearer token");
    Ok(())
}

fn authenticate_basic(
    config: &Config,
    req: &mut HttpRequest<Body>,
    credentials: &str,
) -> Result<(), Status> {
    let decoded = BASE64_STANDARD.decode(credentials).map_err(|e| {
        warn!(error = %e, "invalid basic auth encoding");
        Status::unauthenticated("Invalid Basic auth credentials")
    })?;
    let decoded = String::from_utf8(decoded).map_err(|e| {
        warn!(error = %e, "basic auth credentials are not UTF-8");
        Status::unauthenticated("Invalid Basic auth credentials")
    })?;
    let (username, password) = decoded.split_once(':').ok_or_else(|| {
        warn!("basic auth credentials are missing separator");
        Status::unauthenticated("Invalid Basic auth credentials")
    })?;

    if username != config.basic_auth.username || password != config.basic_auth.password {
        warn!(%username, "invalid basic auth credentials");
        return Err(Status::unauthenticated("Invalid Basic auth credentials"));
    }

    tracing::Span::current().record("user_email", username);
    req.extensions_mut().insert(username.to_string());
    debug!(%username, "request authenticated with basic auth");
    Ok(())
}

fn validate_claims(claims: &Value, config: &OAuth2Settings) -> Result<(), Status> {
    if claims["iss"] != config.issuer {
        warn!("invalid token issuer");
        return Err(Status::unauthenticated("Invalid issuer"));
    }
    if claims["aud"] != config.audience {
        warn!("invalid token audience");
        return Err(Status::unauthenticated("Invalid audience"));
    }
    Ok(())
}

fn extract_email(claims: &Value) -> Option<String> {
    claims["email"].as_str().map(|s| s.to_string())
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
