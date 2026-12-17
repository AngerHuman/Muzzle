use crate::config::Config;
use std::io::ErrorKind;

pub struct Fetched {
    pub status: u16,
    pub status_text: String,
    pub body: String,
}

pub enum Response {
    Ok(Fetched),
    Fail(String),
}

pub struct Request {
    pub url: String,
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
}

/// HTTP counterpart of clients/basic/src/api/http.ts.
pub struct Api {
    agent: ureq::Agent,
    config: Config,
}

impl Api {
    pub fn new(config: Config) -> Self {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            // The rest tool reports statuses instead of failing on them, and
            // `get`/`list` do their own ok-check, like clients/basic.
            .http_status_as_error(false)
            .build()
            .into();

        Self { agent, config }
    }

    pub fn list_secrets(&self) -> Response {
        let url = format!("{}/_temp/secret", self.config.base_url);
        self.authenticated_get(&url)
    }

    pub fn get_secret(&self, key: &str) -> Response {
        let url = format!("{}/_temp/secret/{}", self.config.base_url, key);
        self.authenticated_get(&url)
    }

    pub fn fetch(&self, request: &Request) -> Response {
        let mut builder = ureq::http::Request::builder()
            .method(request.method.as_str())
            .uri(request.url.as_str());

        for (name, value) in &request.headers {
            builder = builder.header(name.as_str(), value.as_str());
        }

        let result = match &request.body {
            Some(body) => match builder.body(body.clone()) {
                Ok(request) => self.agent.run(request),
                Err(error) => Err(ureq::Error::Http(error)),
            },
            None => match builder.body(()) {
                Ok(request) => self.agent.run(request),
                Err(error) => Err(ureq::Error::Http(error)),
            },
        };

        let mut response = match result {
            Ok(response) => response,
            Err(error) => return Response::Fail(network_message(&error)),
        };

        let status = response.status();
        let body = match response.body_mut().read_to_string() {
            Ok(body) => body,
            Err(error) => return Response::Fail(network_message(&error)),
        };

        Response::Ok(Fetched {
            status: status.as_u16(),
            status_text: status.canonical_reason().unwrap_or("").to_owned(),
            body,
        })
    }

    fn authenticated_get(&self, url: &str) -> Response {
        let response = self.fetch(&Request {
            url: url.to_owned(),
            method: "GET".to_owned(),
            headers: vec![
                ("content-type".to_owned(), "application/json".to_owned()),
                ("x-token".to_owned(), self.config.token.clone()),
            ],
            body: None,
        });

        match response {
            Response::Ok(fetched) if (200..300).contains(&fetched.status) => Response::Ok(fetched),
            Response::Ok(fetched) => Response::Fail(status_message(&fetched)),
            Response::Fail(message) => Response::Fail(message),
        }
    }
}

fn status_message(fetched: &Fetched) -> String {
    format!(
        "HTTP {} {}: {}",
        fetched.status, fetched.status_text, fetched.body
    )
}

/// Keeps transport error text close to what Bun's fetch and the Zig client
/// report, so all three clients are comparable.
fn network_message(error: &ureq::Error) -> String {
    match error {
        ureq::Error::Io(io) => match io.kind() {
            ErrorKind::ConnectionRefused => {
                "ECONNREFUSED: Unable to connect. Is the computer able to access the url?"
                    .to_owned()
            }
            ErrorKind::ConnectionReset => {
                "ECONNRESET: The connection was reset by the server.".to_owned()
            }
            ErrorKind::NetworkUnreachable => "ENETUNREACH: A network error occurred.".to_owned(),
            ErrorKind::HostUnreachable => "EHOSTUNREACH: A network error occurred.".to_owned(),
            ErrorKind::TimedOut => "ETIMEDOUT: The operation timed out.".to_owned(),
            _ => format!("network error: {error}"),
        },
        ureq::Error::HostNotFound => "ENOTFOUND: Unable to resolve the hostname.".to_owned(),
        ureq::Error::Timeout(_) => "ETIMEDOUT: The operation timed out.".to_owned(),
        other => format!("network error: {other}"),
    }
}
