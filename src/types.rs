use serde::Deserialize;

#[derive(Debug, Deserialize, Clone)]
pub struct AllowedCommand {
    pub name: String,
    pub allowed_args: Vec<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct OAuth2Settings {
    pub jwks_url: String,
    pub audience: String,
    pub issuer: String,
}

#[derive(Debug, Deserialize, Clone)]
pub struct BasicAuthSettings {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Config {
    pub oauth2: OAuth2Settings,
    pub basic_auth: BasicAuthSettings,
    pub allowed_users: Vec<String>,
    pub allowed_commands: Vec<AllowedCommand>,
}
