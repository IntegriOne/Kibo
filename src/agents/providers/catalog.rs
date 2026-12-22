//! Model metadata returned by the connected provider. No built-in model names.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Model {
    pub id: String,
    pub context_tokens: Option<u64>,
    pub max_output_tokens: Option<u64>,
}

impl std::fmt::Display for Model {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.id)
    }
}

const UNAVAILABLE: &str = "Model discovery unavailable.";
const FAILED: &str = "Unable to load models.";
const TOO_MANY: &str = "Model list exceeds the supported limit.";
const MAX_MODELS: usize = 8192;

pub(crate) fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !id.starts_with('-')
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:/-".contains(&b))
}

fn list_url(raw: &str) -> Result<Url> {
    let mut url = endpoint(raw)?;
    let path = url.path().trim_end_matches('/');
    let base = [
        "/chat/completions",
        "/messages",
        "/responses",
        "/completions",
        "/chat",
    ]
    .iter()
    .find_map(|suffix| path.strip_suffix(suffix))
    .ok_or(UNAVAILABLE)?;
    url.set_path(&format!("{base}/models"));
    Ok(url)
}

pub struct Discovery(Call);
impl Discovery {
    pub fn new(profile: &Profile, project: &Project) -> Result<Self> {
        if profile.provider.cli().is_some() {
            return Err(UNAVAILABLE);
        }
        let url = list_url(&profile.url)?;
        if !profile.key.is_empty() && url.scheme() != "https" {
            return Err("Credentials require HTTPS.");
        }
        if profile.key.len() > 4096 || !profile.key.bytes().all(|c| c.is_ascii_graphic()) {
            return Err("Invalid credential.");
        }
        Ok(Self(
            Call {
                method: "GET",
                url,
                body: String::new(),
                format: Some(profile.format),
                key: profile.key.clone(),
                route: ApiRoute::default(),
            }
            .with_project_network(project),
        ))
    }

    pub async fn load(self) -> Result<Vec<Model>> {
        tokio::time::timeout(Duration::from_secs(25), self.pages())
            .await
            .map_err(|_| "Model discovery timed out.")?
    }

    async fn pages(self) -> Result<Vec<Model>> {
        let base = self.0;
        let mut url = base.url.clone();
        let mut models = BTreeMap::new();
        let mut cursors = BTreeSet::new();
        for _ in 0..32 {
            let request = Call {
                method: "GET",
                url,
                body: String::new(),
                format: base.format,
                key: base.key.clone(),
                route: base.route.clone(),
            };
            let Reply::Text(data) = request.send().await? else {
                return Err(FAILED);
            };
            let doc: Value = serde_json::from_str(&data).map_err(|_| FAILED)?;
            let rows = doc["data"]
                .as_array()
                .or_else(|| doc["models"].as_array())
                .ok_or(UNAVAILABLE)?;
            for item in rows {
                let Some(id) = item["id"]
                    .as_str()
                    .or_else(|| item.as_str())
                    .filter(|id| valid_id(id))
                else {
                    continue;
                };
                if !base.key.is_empty() && id.contains(base.key.as_str()) {
                    return Err(FAILED);
                }
                let capacity = |keys: &[&str]| {
                    keys.iter()
                        .find_map(|key| item[*key].as_u64().filter(|v| *v > 0))
                };
                models.insert(
                    id.to_owned(),
                    Model {
                        id: id.to_owned(),
                        context_tokens: capacity(&[
                            "context_length",
                            "context_window",
                            "max_input_tokens",
                        ]),
                        max_output_tokens: capacity(&["max_output_tokens", "max_tokens"]),
                    },
                );
                if models.len() > MAX_MODELS {
                    return Err(TOO_MANY);
                }
            }
            if doc["has_more"] != true {
                return if models.is_empty() {
                    Err("No models available for this account.")
                } else {
                    Ok(models.into_values().collect())
                };
            }
            let cursor = doc["last_id"]
                .as_str()
                .filter(|id| valid_id(id))
                .ok_or(FAILED)?;
            if !cursors.insert(cursor.to_owned()) {
                return Err(FAILED);
            }
            url = base.url.clone();
            url.query_pairs_mut().append_pair("after_id", cursor);
        }
        Err(TOO_MANY)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::Provider;
    #[test]
    fn derive_catalog_only_from_the_approved_provider_route() {
        for (suffix, expected) in [
            ("/v1/responses", "/v1/models"),
            ("/chat/completions", "/models"),
            ("/v1/messages", "/v1/models"),
            ("/custom/chat/completions/", "/custom/models"),
        ] {
            assert_eq!(
                list_url(&format!("https://example.test{suffix}"))
                    .unwrap()
                    .path(),
                expected
            );
        }
        assert!(list_url("https://example.test/other").is_err());
    }
    #[tokio::test]
    async fn catalog_uses_only_provider_rows_and_follows_the_cursor() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut profile = Provider::Custom.profile();
        profile.url = format!("http://{}/v1/messages", listener.local_addr().unwrap());
        profile.format = Format::Messages;
        let job = Discovery::new(&profile, &Project::default()).unwrap();
        let server = async {
            for (query, body) in [
                (
                    "",
                    r#"{"data":[{"id":"first","max_input_tokens":8192}],"has_more":true,"last_id":"first"}"#,
                ),
                (
                    "?after_id=first",
                    r#"{"data":[{"id":"second"},{"id":"-invalid"}],"has_more":false}"#,
                ),
            ] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut req = Vec::new();
                while !req.ends_with(b"\r\n\r\n") {
                    req.push(stream.read_u8().await.unwrap());
                }
                assert!(
                    String::from_utf8(req)
                        .unwrap()
                        .starts_with(&format!("GET /v1/models{query} HTTP/1.1"))
                );
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
            }
        };
        let ((), result) = tokio::join!(server, job.load());
        let models = result.unwrap();
        assert_eq!(models.len(), 2);
        assert_eq!(models[0].context_tokens, Some(8192));
        assert_eq!(models[1].id, "second");
    }
}
