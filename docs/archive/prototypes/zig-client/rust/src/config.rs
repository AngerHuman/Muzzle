//! Mirrors clients/basic/src/config.ts: values are normally baked in at build
//! time via build.rs. The environment is used as a fallback when the binary was
//! built without BASE_URL / TOKEN.

const EMBEDDED_BASE_URL: &str = env!("MUZZLE_BASE_URL");
const EMBEDDED_TOKEN: &str = env!("MUZZLE_TOKEN");

pub struct Config {
    pub base_url: String,
    pub token: String,
}

pub enum LoadError {
    MissingBaseUrl,
    MissingToken,
}

impl LoadError {
    pub fn message(&self) -> &'static str {
        match self {
            LoadError::MissingBaseUrl => "BASE_URL is required",
            LoadError::MissingToken => "TOKEN is required",
        }
    }
}

pub fn load() -> Result<Config, LoadError> {
    let base_url = if EMBEDDED_BASE_URL.is_empty() {
        std::env::var("BASE_URL").unwrap_or_default()
    } else {
        EMBEDDED_BASE_URL.to_owned()
    };

    let token = if EMBEDDED_TOKEN.is_empty() {
        std::env::var("TOKEN").unwrap_or_default()
    } else {
        EMBEDDED_TOKEN.to_owned()
    };

    if base_url.is_empty() {
        return Err(LoadError::MissingBaseUrl);
    }

    if token.is_empty() {
        return Err(LoadError::MissingToken);
    }

    Ok(Config { base_url, token })
}
