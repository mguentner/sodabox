//! `soda provider test`: check that a provider works before a VM depends on
//! it (ADR-0020).
//!
//! The probe fetches the credential the way the gateway does and asks the
//! provider for its model list with it: `GET {base_url}/models` for
//! OpenAI-compatible and Mistral providers, `GET {base_url}/api/tags` for
//! Ollama. Listing models costs no tokens, and the list helps pick the
//! upstream name for `soda model add`. The credential itself is never part
//! of the result.
//!
//! Each model's metadata is whatever the list answer itself reports — a
//! context window, an output cap, reasoning/vision flags, per-million
//! pricing, Ollama's parameter size — and nothing invented: providers that
//! only name their models leave the fields empty.

use std::time::Instant;

use hyper::StatusCode;
use serde_json::Value;
use sodabox_common::provider::{Provider, ProviderApi};

use crate::creds::Credentials;
use crate::{auth_header, error_chain, http_client, read_error_body};

/// One model the provider offers, with the metadata its list answer reported.
/// Fields the answer doesn't carry stay empty rather than being guessed.
#[derive(Debug, Clone, PartialEq)]
pub struct ProbedModel {
    pub id: String,
    pub context_window: Option<u64>,
    pub max_tokens: Option<u64>,
    pub reasoning: bool,
    pub vision: bool,
    /// Per-million-token input/output prices in USD, when the answer quotes
    /// both legs (e.g. OpenRouter's `pricing.prompt` / `pricing.completion`).
    pub price: Option<(f64, f64)>,
    /// Ollama's `details.parameter_size` and quantization, e.g. `7B · Q4_K_M`.
    pub params: Option<String>,
}

impl ProbedModel {
    fn bare(id: String) -> ProbedModel {
        ProbedModel {
            id,
            context_window: None,
            max_tokens: None,
            reasoning: false,
            vision: false,
            price: None,
            params: None,
        }
    }
}

/// What a successful probe found.
#[derive(Debug, Clone, PartialEq)]
pub struct Probe {
    /// Whether a credential was fetched (false: the provider needs none).
    pub credential: bool,
    pub status: u16,
    pub latency_ms: u64,
    /// The models the provider offers, as it names them.
    pub models: Vec<ProbedModel>,
}

/// Where a probe failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeError {
    /// The credential command or variable failed.
    Credential(String),
    /// The provider couldn't be reached (DNS, connect, TLS, timeout).
    Unreachable(String),
    /// The provider rejected the credential (401/403).
    Rejected(u16, String),
    /// Any other HTTP error.
    Http(u16, String),
    /// The answer wasn't a model list.
    BadResponse(String),
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProbeError::Credential(e) => write!(f, "{e}"),
            ProbeError::Unreachable(e) => write!(f, "unreachable: {e}"),
            ProbeError::Rejected(s, d) => write!(f, "credential rejected ({s}): {d}"),
            ProbeError::Http(s, d) => write!(f, "provider returned {s}: {d}"),
            ProbeError::BadResponse(e) => write!(f, "unexpected answer: {e}"),
        }
    }
}

/// The path of the model list, relative to `base_url`.
pub fn models_path(api: ProviderApi) -> &'static str {
    match api {
        ProviderApi::Openai | ProviderApi::Mistral => "/models",
        ProviderApi::Ollama => "/api/tags",
    }
}

/// Probe `provider`.
pub async fn probe(provider: &Provider) -> Result<Probe, ProbeError> {
    let secret = Credentials::default()
        .get(provider)
        .await
        .map_err(ProbeError::Credential)?;
    let client = http_client().map_err(ProbeError::Unreachable)?;
    let url = format!(
        "{}{}",
        provider.spec.base_url.trim_end_matches('/'),
        models_path(provider.spec.api)
    );
    let mut req = client.get(&url);
    if let Some((header, value)) =
        auth_header(provider, secret.as_deref()).map_err(ProbeError::Credential)?
    {
        req = req.header(header, value);
    }

    let started = Instant::now();
    let resp = req
        .send()
        .await
        .map_err(|e| ProbeError::Unreachable(error_chain(e)))?;
    let status = resp.status();
    if !status.is_success() {
        let detail = read_error_body(resp, secret.as_deref()).await;
        return Err(
            if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
                ProbeError::Rejected(status.as_u16(), detail)
            } else {
                ProbeError::Http(status.as_u16(), detail)
            },
        );
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| ProbeError::Unreachable(error_chain(e)))?;
    let body: Value = serde_json::from_slice(&bytes)
        .map_err(|e| ProbeError::BadResponse(format!("not JSON: {e}")))?;
    let latency_ms = started.elapsed().as_millis() as u64;
    let models = model_list(provider.spec.api, &body).ok_or_else(|| {
        ProbeError::BadResponse(format!(
            "no model list at {}",
            models_path(provider.spec.api)
        ))
    })?;
    Ok(Probe {
        credential: secret.is_some(),
        status: status.as_u16(),
        latency_ms,
        models,
    })
}

/// The models in a model-list answer: `data[].id` (OpenAI, Mistral) or
/// `models[].name` (Ollama), with whatever metadata each row reports.
/// Rows without an id/name are skipped, as before.
fn model_list(api: ProviderApi, body: &Value) -> Option<Vec<ProbedModel>> {
    let (list, key) = match api {
        ProviderApi::Openai | ProviderApi::Mistral => (body.get("data")?, "id"),
        ProviderApi::Ollama => (body.get("models")?, "name"),
    };
    Some(
        list.as_array()?
            .iter()
            .filter_map(|m| {
                m.get(key)?.as_str().map(|id| {
                    let mut model = ProbedModel::bare(id.to_string());
                    enrich(&mut model, m);
                    model
                })
            })
            .collect(),
    )
}

/// Fill `model`'s metadata from one list row, only from fields the row
/// actually carries. The key spellings are the ones OpenAI-compatible
/// providers and Ollama use.
fn enrich(model: &mut ProbedModel, row: &Value) {
    model.context_window = first_u64(
        row,
        &[
            "context_length",
            "context_window",
            "max_context_length",
            "max_model_len",
            "context_size",
        ],
    );
    model.max_tokens = first_u64(
        row,
        &[
            "max_completion_tokens",
            "max_tokens",
            "max_output_tokens",
            "max_output_length",
            "max_output",
        ],
    );
    model.reasoning = bool_field(row, &["reasoning", "supports_reasoning"])
        || row
            .get("capabilities")
            .and_then(|c| c.get("reasoning"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
        || has_feature(row, "reasoning");
    model.vision = bool_field(row, &["vision", "supports_vision"])
        || has_modality(row, "image")
        || row
            .get("capabilities")
            .and_then(|c| c.get("image_input"))
            .and_then(|c| c.get("supported"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
    model.price = price(row);
    if let Some(details) = row.get("details") {
        let parts: Vec<&str> = ["parameter_size", "quantization_level"]
            .iter()
            .filter_map(|k| details.get(*k).and_then(Value::as_str))
            .filter(|s| !s.is_empty())
            .collect();
        if !parts.is_empty() {
            model.params = Some(parts.join(" · "));
        }
    }
}

/// The first positive integer among `keys`, if any.
fn first_u64(row: &Value, keys: &[&str]) -> Option<u64> {
    keys.iter()
        .filter_map(|k| row.get(*k).and_then(Value::as_u64))
        .find(|n| *n > 0)
}

/// The first boolean field among `keys` that is set.
fn bool_field(row: &Value, keys: &[&str]) -> bool {
    keys.iter()
        .any(|k| row.get(*k).and_then(Value::as_bool).unwrap_or(false))
}

/// Whether any of `input_modalities` (top-level or under `architecture`)
/// names `modality`, e.g. `image`.
fn has_modality(row: &Value, modality: &str) -> bool {
    let lists = [
        row.get("input_modalities"),
        row.get("architecture")
            .and_then(|a| a.get("input_modalities")),
    ];
    lists.into_iter().flatten().any(|list| {
        list.as_array()
            .is_some_and(|a| a.iter().any(|m| m.as_str() == Some(modality)))
    })
}

/// Whether `supported_features` names `feature`, e.g. `reasoning`.
fn has_feature(row: &Value, feature: &str) -> bool {
    row.get("supported_features")
        .and_then(Value::as_array)
        .is_some_and(|a| a.iter().any(|m| m.as_str() == Some(feature)))
}

/// Per-million input/output prices from a `pricing` object: rates quoted
/// per token are scaled up; `per_million_tokens` rates are taken as-is.
/// `None` unless both legs are present and finite.
fn price(row: &Value) -> Option<(f64, f64)> {
    let pricing = row.get("pricing")?;
    let per_million = pricing.get("unit").and_then(Value::as_str) == Some("per_million_tokens");
    let leg = |keys: &[&str]| {
        keys.iter()
            .filter_map(|k| {
                let v = pricing.get(*k)?;
                // OpenRouter quotes rates as strings ("0.000003"); others as numbers.
                v.as_f64()
                    .or_else(|| v.as_str().and_then(|s| s.trim().parse::<f64>().ok()))
            })
            .find(|n| n.is_finite())
            .map(|n| if per_million { n } else { n * 1_000_000.0 })
    };
    Some((leg(&["prompt", "input"])?, leg(&["completion", "output"])?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn model_lists_per_api() {
        let openai = json!({"object": "list", "data": [{"id": "a"}, {"id": "b"}]});
        assert_eq!(
            model_list(ProviderApi::Mistral, &openai)
                .map(|models| models.iter().map(|m| m.id.clone()).collect::<Vec<_>>()),
            Some(vec!["a".into(), "b".into()])
        );
        let ollama = json!({"models": [{"name": "qwen3:0.6b"}]});
        assert_eq!(
            model_list(ProviderApi::Ollama, &ollama)
                .map(|models| models.iter().map(|m| m.id.clone()).collect::<Vec<_>>()),
            Some(vec!["qwen3:0.6b".into()])
        );
        assert_eq!(model_list(ProviderApi::Openai, &ollama), None);
    }

    #[test]
    fn metadata_is_taken_only_from_what_the_row_reports() {
        // The OpenRouter-shaped row: context, pricing per token, modalities.
        let row = json!({
            "id": "vendor/big",
            "context_length": 200000,
            "architecture": {"input_modalities": ["text", "image"]},
            "reasoning": true,
            "pricing": {"prompt": "0.000003", "completion": "0.000015"}
        });
        let mut model = ProbedModel::bare("vendor/big".into());
        enrich(&mut model, &row);
        assert_eq!(model.context_window, Some(200_000));
        assert_eq!(model.max_tokens, None);
        assert!(model.reasoning && model.vision);
        assert_eq!(model.price, Some((3.0, 15.0)));

        // A per-million pricing object is not scaled, and an output cap
        // under another provider's spelling is still found.
        let row = json!({
            "id": "other/small",
            "max_completion_tokens": 4096,
            "pricing": {"prompt": 0.25, "completion": 1.25, "unit": "per_million_tokens"}
        });
        let mut model = ProbedModel::bare("other/small".into());
        enrich(&mut model, &row);
        assert_eq!(model.max_tokens, Some(4096));
        assert_eq!(model.price, Some((0.25, 1.25)));
        assert!(!model.reasoning && !model.vision);

        // Ollama's tags carry parameter size and quantization, not a window.
        let row = json!({
            "name": "llama3.2:7b",
            "details": {"parameter_size": "7B", "quantization_level": "Q4_K_M"}
        });
        let mut model = ProbedModel::bare("llama3.2:7b".into());
        enrich(&mut model, &row);
        assert_eq!(model.params.as_deref(), Some("7B · Q4_K_M"));
        assert_eq!(model.context_window, None);

        // A bare row stays bare.
        let mut model = ProbedModel::bare("plain".into());
        enrich(&mut model, &json!({"id": "plain"}));
        assert_eq!(model, ProbedModel::bare("plain".into()));
    }
}
