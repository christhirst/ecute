mod proto {
    tonic::include_proto!("commandexecutor");
}

use anyhow::Result;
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
struct Config {
    oauth2: OAuth2Settings,
    allowed_users: Vec<String>,
    allowed_commands: Vec<AllowedCommand>,
}

#[derive(Debug)]
struct MyCommandExecutor {
    config: Arc<Config>,
}

#[derive(Debug, Clone)]
struct JwtAuthLayer {
    config: Arc<Config>,
}

impl<S> Layer<S> for JwtAuthLayer {
    type Service = JwtAuthService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        JwtAuthService {
            inner,
            config: self.config.clone(),
        }
    }
}

#[derive(Debug, Clone)]
struct JwtAuthService<S> {
    inner: S,
    config: Arc<Config>,
}

impl<S> Service<HttpRequest<Body>> for JwtAuthService<S>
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
                Err(status) => Ok(status.into_http()),
            }
        })
    }
}

#[tonic::async_trait]
impl CommandExecutor for MyCommandExecutor {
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
        if !self.config.allowed_users.contains(&user_email) {
            return Ok(Response::new(CommandResponse {
                exit_code: 1,
                stdout: "".into(),
                stderr: "".into(),
                error: format!("User '{}' is not allowed", user_email),
            }));
        }
        let req = request.into_inner();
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
            let output = Command::new(&cmd.name).args(&req.args).output().await;
            match output {
                Ok(out) => Ok(Response::new(CommandResponse {
                    exit_code: out.status.code().unwrap_or(-1),
                    stdout: String::from_utf8_lossy(&out.stdout).to_string(),
                    stderr: String::from_utf8_lossy(&out.stderr).to_string(),
                    error: "".into(),
                })),
                Err(e) => Ok(Response::new(CommandResponse {
                    exit_code: 1,
                    stdout: "".into(),
                    stderr: "".into(),
                    error: format!("Failed to execute: {}", e),
                })),
            }
        } else {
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
async fn get_jwk(jwks_url: &str, kid: &str) -> Result<DecodingKey, Status> {
    let client = Client::new();
    let jwks: Value = client
        .get(jwks_url)
        .send()
        .await
        .map_err(|_| Status::unauthenticated("Failed to fetch JWKS"))?
        .json()
        .await
        .map_err(|_| Status::unauthenticated("Invalid JWKS JSON"))?;
    let keys = jwks["keys"]
        .as_array()
        .ok_or_else(|| Status::unauthenticated("No 'keys' in JWKS"))?;
    for key in keys {
        if key["kid"] == kid {
            let n = key["n"]
                .as_str()
                .ok_or_else(|| Status::unauthenticated("No 'n' in JWK"))?;
            let e = key["e"]
                .as_str()
                .ok_or_else(|| Status::unauthenticated("No 'e' in JWK"))?;
            return DecodingKey::from_rsa_components(n, e)
                .map_err(|_| Status::unauthenticated("Invalid RSA components"));
        }
    }
    Err(Status::unauthenticated("No matching JWK found"))
}

async fn authenticate_request(
    config: &Config,
    req: &mut HttpRequest<Body>,
) -> Result<(), Status> {
    let auth_header = req.headers().get("authorization").and_then(|v| v.to_str().ok());
    let token = match auth_header.and_then(|h| h.strip_prefix("Bearer ")) {
        Some(t) => t,
        None => return Err(Status::unauthenticated("Missing Bearer token")),
    };

    let header =
        decode_header(token).map_err(|_| Status::unauthenticated("Invalid token header"))?;
    let kid = header
        .kid
        .ok_or_else(|| Status::unauthenticated("No kid in token header"))?;

    let decoding_key = get_jwk(&config.oauth2.jwks_url, &kid).await?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_audience(&[config.oauth2.audience.clone()]);
    validation.set_issuer(&[config.oauth2.issuer.clone()]);

    let token_data: TokenData<Value> = decode::<Value>(token, &decoding_key, &validation)
        .map_err(|_| Status::unauthenticated("JWT validation failed"))?;
    validate_claims(&token_data.claims, &config.oauth2)?;

    let email = extract_email(&token_data.claims)
        .ok_or_else(|| Status::unauthenticated("No email in token claims"))?;
    req.extensions_mut().insert(email);
    Ok(())
}

fn validate_claims(claims: &Value, config: &OAuth2Settings) -> Result<(), Status> {
    if claims["iss"] != config.issuer {
        return Err(Status::unauthenticated("Invalid issuer"));
    }
    if claims["aud"] != config.audience {
        return Err(Status::unauthenticated("Invalid audience"));
    }
    Ok(())
}

fn extract_email(claims: &Value) -> Option<String> {
    claims["email"].as_str().map(|s| s.to_string())
}

#[tokio::main]
async fn main() -> Result<()> {
    // Load config
    let settings = config::Config::builder()
        .add_source(config::File::with_name("config.yaml"))
        .build()?;
    let config: Config = settings.try_deserialize()?;
    let addr = "[::1]:50051".parse().unwrap();
    let config = Arc::new(config);
    let svc = MyCommandExecutor {
        config: config.clone(),
    };

    // JWT Auth Middleware
    let jwt_auth = JwtAuthLayer { config };

    println!("gRPC server with JWT auth listening on {}", addr);
    Server::builder()
        .layer(jwt_auth)
        .add_service(CommandExecutorServer::new(svc))
        .serve(addr)
        .await?;
    Ok(())
}
