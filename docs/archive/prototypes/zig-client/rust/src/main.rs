mod api;
mod config;
mod framing;
mod tools;
mod util;

use api::Api;
use serde_json::{Map, Value, json};
use std::io::{self, BufRead, Write};

const LOG_PREFIX: &str = "[muzzle-mcp]";

const INITIALIZE_JSON: &str = r#"{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"muzzle","version":"1.0.0"}}"#;

fn main() {
    let config = match config::load() {
        Ok(config) => config,
        Err(error) => {
            log(error.message());
            std::process::exit(1);
        }
    };

    let api = Api::new(config);

    let stdin = io::stdin();
    let mut input = stdin.lock();
    let stdout = io::stdout();
    let mut output = stdout.lock();

    let mut initialized = false;
    let mut buffer: Vec<u8> = Vec::new();

    loop {
        match framing::read_line(&mut input, &mut buffer, framing::MAX_MESSAGE_BYTES) {
            Ok(framing::Line::Line(line)) => {
                let line = line.trim_ascii();
                if line.is_empty() {
                    continue;
                }

                if handle_line(&mut output, &api, &mut initialized, line).is_err() {
                    std::process::exit(1);
                }
            }
            Ok(framing::Line::Oversized) => {
                log(&format!(
                    "Incoming message exceeded {} bytes, discarding",
                    framing::MAX_MESSAGE_BYTES
                ));
            }
            Ok(framing::Line::Eof) => break,
            Err(_) => std::process::exit(1),
        }
    }
}

fn handle_line<W: Write>(
    out: &mut W,
    api: &Api,
    initialized: &mut bool,
    line: &[u8],
) -> io::Result<()> {
    let message: Value = match serde_json::from_slice(line) {
        Ok(message) => message,
        Err(_) => {
            let text = String::from_utf8_lossy(line);
            log(&format!("Failed to parse: {}", util::truncate(&text, 200)));
            return Ok(());
        }
    };

    let Some(object) = message.as_object() else {
        return Ok(());
    };

    let id = object.get("id");
    let Some(method) = object.get("method").and_then(Value::as_str) else {
        if id.is_some() {
            return respond_error(out, id, -32601, "Unknown method: undefined");
        }
        return Ok(());
    };

    match method {
        "initialize" => respond_raw_result(out, id, INITIALIZE_JSON),
        "notifications/initialized" => {
            *initialized = true;
            log("Server initialized");
            Ok(())
        }
        "tools/list" => respond_raw_result(out, id, tools::LIST_JSON.trim_end()),
        "tools/call" => handle_tool_call(out, api, *initialized, id, object),
        "ping" => {
            if id.is_some() {
                respond_raw_result(out, id, "{}")
            } else {
                Ok(())
            }
        }
        "resources/list" => {
            if id.is_some() {
                respond_raw_result(out, id, r#"{"resources":[]}"#)
            } else {
                Ok(())
            }
        }
        "prompts/list" => {
            if id.is_some() {
                respond_raw_result(out, id, r#"{"prompts":[]}"#)
            } else {
                Ok(())
            }
        }
        "notifications/cancelled" => {
            if id.is_some() {
                respond_raw_result(out, id, "{}")
            } else {
                Ok(())
            }
        }
        other => {
            if id.is_some() {
                respond_error(out, id, -32601, &format!("Unknown method: {other}"))
            } else {
                Ok(())
            }
        }
    }
}

fn handle_tool_call<W: Write>(
    out: &mut W,
    api: &Api,
    initialized: bool,
    id: Option<&Value>,
    object: &Map<String, Value>,
) -> io::Result<()> {
    if !initialized {
        return respond_error(out, id, -32002, "Server not initialized");
    }

    let params = object.get("params");
    let name = params
        .and_then(|params| params.get("name"))
        .and_then(Value::as_str);

    let args = params
        .and_then(|params| params.get("arguments"))
        .cloned()
        .unwrap_or(Value::Null);

    let Some(name) = name else {
        return respond_error(out, id, -32000, "Tool undefined not found");
    };

    match tools::execute(api, name, &args) {
        Ok(text) => respond_result(
            out,
            id,
            json!({"content": [{"type": "text", "text": text}]}),
        ),
        Err(message) => respond_error(out, id, -32000, &message),
    }
}

fn respond_result<W: Write>(out: &mut W, id: Option<&Value>, value: Value) -> io::Result<()> {
    respond(out, id, "result", value)
}

fn respond_raw_result<W: Write>(out: &mut W, id: Option<&Value>, raw: &str) -> io::Result<()> {
    let value: Value = serde_json::from_str(raw).expect("static JSON is valid");
    respond(out, id, "result", value)
}

fn respond_error<W: Write>(
    out: &mut W,
    id: Option<&Value>,
    code: i64,
    message: &str,
) -> io::Result<()> {
    respond(out, id, "error", json!({"code": code, "message": message}))
}

fn respond<W: Write>(out: &mut W, id: Option<&Value>, key: &str, value: Value) -> io::Result<()> {
    // serde_json::Map keeps insertion order because of the `preserve_order`
    // feature, so the envelope matches JSON.stringify in clients/basic.
    let mut envelope = Map::new();
    envelope.insert("jsonrpc".to_owned(), Value::String("2.0".to_owned()));

    if let Some(id) = id {
        envelope.insert("id".to_owned(), id.clone());
    }

    envelope.insert(key.to_owned(), value);

    let message =
        serde_json::to_string(&Value::Object(envelope)).expect("response is serializable");

    log(&format!(">>> {}", util::truncate(&message, 300)));

    writeln!(out, "{message}")?;
    out.flush()
}

fn log(message: &str) {
    eprintln!("{LOG_PREFIX} {message}");
}
