//! Query the approved local CLI for picker entries without opening a conversation.
use super::*;
use crate::agents::providers::catalog::{Model, valid_id};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};

const UNAVAILABLE: &str = "Model discovery unavailable. Using the CLI default.";

impl Login {
    pub async fn models(&self) -> Result<Vec<Model>> {
        if self.provider != Provider::Codex {
            return Err(UNAVAILABLE);
        }
        tokio::time::timeout(Duration::from_secs(25), self.codex_models())
            .await
            .map_err(|_| "Model discovery timed out.")?
    }

    async fn codex_models(&self) -> Result<Vec<Model>> {
        let dir = tempfile::tempdir().map_err(|_| FAILED)?;
        let mut child = self
            .command(dir.path())
            .arg("app-server")
            .stdin(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| UNAVAILABLE)?;
        let mut input = child.stdin.take().ok_or(FAILED)?;
        let mut lines =
            BufReader::new(child.stdout.take().ok_or(FAILED)?.take(2 * 1024 * 1024)).lines();
        let mut models = std::collections::BTreeMap::new();
        let mut cursor = Value::Null;
        for id in 0..=32 {
            let req = if id == 0 {
                json!({"id":0,"method":"initialize","params":{"clientInfo":{"name":"kibo_chat","version":env!("CARGO_PKG_VERSION")}}})
            } else {
                json!({"id":id,"method":"model/list","params":{"cursor":cursor,"limit":100,"includeHidden":false}})
            };
            input
                .write_all(format!("{req}\n").as_bytes())
                .await
                .map_err(|_| UNAVAILABLE)?;
            let result = loop {
                let line = lines
                    .next_line()
                    .await
                    .map_err(|_| UNAVAILABLE)?
                    .ok_or(UNAVAILABLE)?;
                let msg: Value = serde_json::from_str(&line).map_err(|_| UNAVAILABLE)?;
                if msg["id"] == id && msg.get("method").is_none() {
                    break msg.get("result").cloned().ok_or(UNAVAILABLE)?;
                }
            };
            if id == 0 {
                input
                    .write_all(b"{\"method\":\"initialized\"}\n")
                    .await
                    .map_err(|_| UNAVAILABLE)?;
                continue;
            }
            for row in result["data"].as_array().ok_or(UNAVAILABLE)? {
                if row["hidden"] == true {
                    continue;
                }
                if let Some(id) = row["model"]
                    .as_str()
                    .or_else(|| row["id"].as_str())
                    .filter(|s| valid_id(s))
                {
                    models.insert(
                        id.to_owned(),
                        Model {
                            id: id.to_owned(),
                            context_tokens: row["contextWindow"].as_u64(),
                            max_output_tokens: row["maxOutputTokens"].as_u64(),
                        },
                    );
                }
            }
            if result["nextCursor"].is_null() {
                drop(input);
                let _ = child.kill().await;
                return if models.is_empty() {
                    Err(UNAVAILABLE)
                } else {
                    Ok(models.into_values().collect())
                };
            }
            cursor = result["nextCursor"].clone();
        }
        Err(UNAVAILABLE)
    }
}
