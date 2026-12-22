//! Stable grouping and display of saved responses from race.Signature.
use super::outcome::CapturedResult;
use crate::core::http_message::HttpMessage;
use sha2::{Digest, Sha256};

pub trait Signature {
    fn key(&self, result: Option<&CapturedResult>) -> String;
    fn label(&self, result: Option<&CapturedResult>) -> String;
}

#[derive(Clone, Copy, Default)]
pub struct StatusLengthBody;

pub fn status_length_body() -> StatusLengthBody {
    StatusLengthBody
}

fn response(result: Option<&CapturedResult>) -> Result<&HttpMessage, &str> {
    let result = result.ok_or("")?;
    if !result.error.is_empty() {
        return Err(&result.error);
    }
    result.response.as_ref().ok_or("")
}

impl Signature for StatusLengthBody {
    fn key(&self, result: Option<&CapturedResult>) -> String {
        match response(result) {
            Ok(message) => {
                // Length includes the headers. Only the body contributes to the digest.
                let digest = Sha256::digest(message.body());
                format!(
                    "{}|{}|{}",
                    message.status_code(),
                    message.len(),
                    hex::encode(&digest[..8])
                )
            }
            Err(error) => format!("error:{error}"),
        }
    }

    fn label(&self, result: Option<&CapturedResult>) -> String {
        match response(result) {
            Ok(message) => format!("{}, {} bytes", message.status_code(), message.len()),
            Err("") => "no answer".to_owned(),
            Err(error) => error.to_owned(),
        }
    }
}
