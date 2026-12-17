use crate::api::{Api, Request, Response};
use crate::util::truncate;
use serde_json::{Value, json};
use std::io::ErrorKind;
use std::process::Command;

const SECRET_PLACEHOLDER: &str = "{{SECRET}}";
const REDACTED: &str = "[REDACTED]";

/// `tools/list` payload. Byte-identical to clients/basic and clients/zig.
pub const LIST_JSON: &str = include_str!("tools.json");

pub fn execute(api: &Api, name: &str, args: &Value) -> Result<String, String> {
    match name {
        "get_plain_secret" => plain(api, args),
        "list_secrets" => list(api),
        "inject_secret" => inject(api, args),
        "rest_request" => rest(api, args),
        other => Err(format!("Tool {other} not found")),
    }
}

fn plain(api: &Api, args: &Value) -> Result<String, String> {
    let key = arg_str(args, "key").ok_or("Key is required")?;
    secret(api, key)
}

fn list(api: &Api) -> Result<String, String> {
    let body = match api.list_secrets() {
        Response::Ok(fetched) => fetched.body,
        Response::Fail(message) => return Err(message),
    };

    let keys: Vec<String> = serde_json::from_str(&body).map_err(|_| invalid_json(&body))?;

    Ok(serde_json::to_string_pretty(&keys).expect("keys are serializable"))
}

fn inject(api: &Api, args: &Value) -> Result<String, String> {
    let key = arg_str(args, "key").ok_or("key is required")?;
    let env_var = arg_str(args, "envVar").ok_or("envVar is required")?;
    let command = arg_str(args, "command").ok_or("command is required")?;

    let secret = secret(api, key)?;

    let mut process = Command::new(command);
    process.args(arg_strings(args, "args"));
    process.env(env_var, &secret);

    if let Some(cwd) = arg_str(args, "cwd") {
        process.current_dir(cwd);
    }

    let output = process
        .output()
        .map_err(|error| spawn_failure(&error, command))?;

    let exit_code: i64 = match output.status.code() {
        Some(code) => i64::from(code),
        None => {
            #[cfg(unix)]
            {
                use std::os::unix::process::ExitStatusExt;
                128 + i64::from(output.status.signal().unwrap_or(0))
            }
            #[cfg(not(unix))]
            {
                -1
            }
        }
    };

    let stdout = redact(&String::from_utf8_lossy(&output.stdout), &secret);
    let stderr = redact(&String::from_utf8_lossy(&output.stderr), &secret);

    Ok(serde_json::to_string_pretty(&json!({
        "exitCode": exit_code,
        "stdout": stdout,
        "stderr": stderr,
    }))
    .expect("result is serializable"))
}

fn rest(api: &Api, args: &Value) -> Result<String, String> {
    let key = arg_str(args, "key").ok_or("key is required")?;
    let url = arg_str(args, "url").ok_or("url is required")?;
    let method = arg_str(args, "method")
        .unwrap_or("GET")
        .to_ascii_uppercase();

    let secret = secret(api, key)?;

    let body = arg_str(args, "body").map(|body| body.replace(SECRET_PLACEHOLDER, &secret));

    // Same guard as clients/basic and clients/zig.
    if body.is_some() && (method == "GET" || method == "HEAD") {
        return Err("fetch() request with GET/HEAD method cannot have body.".to_owned());
    }

    let request = Request {
        url: url.replace(SECRET_PLACEHOLDER, &secret),
        method,
        headers: resolve_headers(args, &secret),
        body,
    };

    match api.fetch(&request) {
        Response::Fail(message) => Err(redact(&message, &secret)),
        Response::Ok(fetched) => Ok(serde_json::to_string_pretty(&json!({
            "status": fetched.status,
            "statusText": fetched.status_text,
            "body": redact(&fetched.body, &secret),
        }))
        .expect("result is serializable")),
    }
}

fn secret(api: &Api, key: &str) -> Result<String, String> {
    let body = match api.get_secret(key) {
        Response::Ok(fetched) => fetched.body,
        Response::Fail(message) => return Err(message),
    };

    serde_json::from_str(&body).map_err(|_| invalid_json(&body))
}

fn resolve_headers(args: &Value, secret: &str) -> Vec<(String, String)> {
    let Some(headers) = args.get("headers").and_then(Value::as_object) else {
        return Vec::new();
    };

    headers
        .iter()
        .map(|(name, value)| {
            let value = value.as_str().unwrap_or("");
            (name.clone(), value.replace(SECRET_PLACEHOLDER, secret))
        })
        .collect()
}

fn arg_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(Value::as_str)
}

fn arg_strings<'a>(args: &'a Value, key: &str) -> Vec<&'a str> {
    match args.get(key).and_then(Value::as_array) {
        Some(items) => items
            .iter()
            .map(|item| item.as_str().unwrap_or(""))
            .collect(),
        None => Vec::new(),
    }
}

fn redact(text: &str, secret: &str) -> String {
    if secret.is_empty() {
        return text.to_owned();
    }

    text.replace(secret, REDACTED)
}

fn invalid_json(body: &str) -> String {
    format!("Invalid JSON response: {}", truncate(body, 512))
}

fn spawn_failure(error: &std::io::Error, command: &str) -> String {
    match error.kind() {
        ErrorKind::NotFound => format!("Executable not found in $PATH: \"{command}\""),
        ErrorKind::PermissionDenied => format!("Permission denied: {command}"),
        _ => format!("Failed to spawn command: {error}"),
    }
}

#[cfg(test)]
mod tests {
    use super::{REDACTED, redact};

    #[test]
    fn redacts_every_occurrence() {
        assert_eq!(
            redact("a-SECRET-b-SECRET", "SECRET"),
            format!("a-{REDACTED}-b-{REDACTED}")
        );
    }

    #[test]
    fn keeps_text_for_empty_secret() {
        assert_eq!(redact("plain", ""), "plain");
    }
}
