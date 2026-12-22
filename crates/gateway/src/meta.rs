//! Proxying the provider's own token limits onto the model list.
//!
//! `GET /v1/models` answers with the VM's aliases. For each alias the
//! gateway asks the alias's provider for its model list and copies the
//! token-limit fields the provider reports for the upstream model onto the
//! guest's row. The gateway has no opinion of its own about a model's
//! window — it proxies what the provider says, and a provider that is
//! offline, rejects the credential, or reports nothing leaves the row bare
//! (ADR-0020: this metadata is advisory, never enforced).
//!
//! Each provider's list is reused for [`CACHE_TTL`], so a client that polls
//! the list does not turn every call into an upstream request.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hyper::StatusCode;
use serde_json::{Map, Value};
use sodabox_common::policy::ModelAlias;
use sodabox_common::provider::{Provider, ProviderApi};

use crate::creds::Credentials;
use crate::probe::models_path;
use crate::{auth_header, http_client, Providers};

/// How long a provider's model list is reused. The limits are advisory
/// metadata clients use to size their context; a few minutes of staleness
/// after a provider-side change is fine.
const CACHE_TTL: Duration = Duration::from_secs(300);
/// How long one list fetch may take before it is given up on.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// The token-limit fields copied from a provider's model row onto the
/// guest's, when present and of a sane type: a number, or an object for
/// `limits`. These are the spellings clients such as omp read.
const LIMIT_FIELDS: [&str; 7] = [
    "max_model_len",
    "context_length",
    "context_window",
    "max_output_tokens",
    "max_completion_tokens",
    "max_tokens",
    "limits",
];

/// The token-limit fields of one upstream model, as they go onto the
/// guest's row. Empty when the provider reports none.
pub type TokenLimits = Map<String, Value>;

/// Provider name -> (fetched at, upstream model -> its limit fields).
type Cache = HashMap<String, (Instant, HashMap<String, TokenLimits>)>;

/// Fetches provider model lists and caches them for [`ModelMeta::limits_for`].
#[derive(Clone)]
pub struct ModelMeta {
    providers: Arc<dyn Providers>,
    /// Shared with the gateway, so a credential rejected while listing is
    /// dropped for inference requests too.
    creds: Credentials,
    cache: Arc<Mutex<Cache>>,
}

impl ModelMeta {
    pub fn new(providers: Arc<dyn Providers>, creds: Credentials) -> Self {
        Self {
            providers,
            creds,
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// The limit fields for each of `models`, keyed by alias. A provider
    /// that cannot be reached, rejects the credential or reports no limits
    /// contributes nothing: every alias is still listed, with a bare row.
    pub async fn limits_for(&self, models: &[ModelAlias]) -> HashMap<String, TokenLimits> {
        let mut out: HashMap<String, TokenLimits> = HashMap::new();
        let mut set = tokio::task::JoinSet::new();
        let mut seen: HashSet<&str> = HashSet::new();
        for m in models {
            // One fetch per provider, however many aliases use it. Only the
            // OpenAI-compatible list endpoint carries token limits.
            if !seen.insert(m.provider.as_str()) {
                continue;
            }
            let Ok(provider) = self.providers.get(&m.provider) else {
                continue;
            };
            if provider.spec.api == ProviderApi::Ollama {
                continue;
            }
            let meta = self.clone();
            set.spawn(async move { (provider.name.clone(), meta.fetch(&provider).await) });
        }
        while let Some(joined) = set.join_next().await {
            let Ok((provider_name, fetched)) = joined else {
                continue;
            };
            let Some(fetched) = fetched else {
                continue;
            };
            for m in models {
                if m.provider == provider_name {
                    if let Some(fields) = fetched.get(&m.model) {
                        out.insert(m.alias.clone(), fields.clone());
                    }
                }
            }
        }
        out
    }

    /// The provider's limits per upstream model, reusing a recent list.
    /// `None` when the list could not be fetched — not cached, so the next
    /// call tries again. A list that reports no limits is cached as empty:
    /// that is a fact about the provider, and re-asking every poll would
    /// waste requests.
    async fn fetch(&self, provider: &Provider) -> Option<HashMap<String, TokenLimits>> {
        if let Ok(cache) = self.cache.lock() {
            if let Some((at, limits)) = cache.get(&provider.name) {
                if at.elapsed() < CACHE_TTL {
                    return Some(limits.clone());
                }
            }
        }
        let limits = self.fetch_now(provider).await?;
        if let Ok(mut cache) = self.cache.lock() {
            cache.insert(provider.name.clone(), (Instant::now(), limits.clone()));
        }
        Some(limits)
    }

    async fn fetch_now(&self, provider: &Provider) -> Option<HashMap<String, TokenLimits>> {
        let secret = self.creds.get(provider).await.ok()?;
        let client = http_client().ok()?;
        let url = format!(
            "{}{}",
            provider.spec.base_url.trim_end_matches('/'),
            models_path(provider.spec.api)
        );
        let mut req = client.get(&url).timeout(FETCH_TIMEOUT);
        match auth_header(provider, secret.as_deref()) {
            Ok(Some((header, value))) => req = req.header(header, value),
            Ok(None) => {}
            Err(_) => return None,
        }
        let resp = req.send().await.ok()?;
        if !resp.status().is_success() {
            // Like inference requests: a rejected credential is dropped, so
            // the next call fetches a fresh one.
            if matches!(
                resp.status(),
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
            ) {
                self.creds.forget(&provider.name);
            }
            return None;
        }
        let body: Value = resp
            .bytes()
            .await
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())?;
        let list = body.get("data").and_then(Value::as_array)?;
        let mut out = HashMap::new();
        for row in list {
            let Some(id) = row.get("id").and_then(Value::as_str) else {
                continue;
            };
            let fields = limit_fields(row);
            if !fields.is_empty() {
                out.insert(id.to_string(), fields);
            }
        }
        Some(out)
    }
}

/// The token-limit fields of one provider model row, as they go onto the
/// guest's. Values that are not token counts (strings, booleans, nulls,
/// arrays) are dropped rather than passed on.
fn limit_fields(row: &Value) -> TokenLimits {
    let mut out = TokenLimits::new();
    let Some(obj) = row.as_object() else {
        return out;
    };
    for field in LIMIT_FIELDS {
        let Some(v) = obj.get(field) else {
            continue;
        };
        let keep = v.is_number() || (field == "limits" && v.is_object());
        if keep {
            out.insert(field.to_string(), v.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn copies_token_limits_and_drops_the_rest() {
        let row = json!({
            "id": "real-foo",
            "max_model_len": 131072,
            "context_window": "not a count",
            "max_output_tokens": 8192,
            "limits": {"max_input_tokens": 122880, "max_output_tokens": 8192},
            "owned_by": "up",
            "created": 0,
        });
        let fields = limit_fields(&row);
        assert_eq!(fields["max_model_len"], 131072);
        assert_eq!(fields["max_output_tokens"], 8192);
        assert_eq!(fields["limits"]["max_input_tokens"], 122880);
        // The string `context_window` and the non-limit fields are dropped.
        assert_eq!(fields.len(), 3);
    }

    #[test]
    fn a_row_without_limits_yields_nothing() {
        let row = json!({"id": "real-foo", "object": "model", "created": 0, "owned_by": "up"});
        assert!(limit_fields(&row).is_empty());
    }
}
