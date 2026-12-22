//! Reading token usage out of a provider's response as it streams through.
//!
//! The gateway forwards response bytes unchanged; the scanner looks at a copy
//! of them. Each API reports usage differently:
//!
//! - OpenAI-compatible SSE (`data: {…}` lines): a chunk with a non-null
//!   `usage` object, normally the last one. OpenAI only sends it when the
//!   request sets `stream_options.include_usage`; Mistral sends it anyway.
//! - OpenAI Responses SSE: the terminal `response.completed` (or
//!   `response.incomplete`) event carries the response with its `usage`; no
//!   request option makes the provider report it.
//! - Ollama NDJSON: the line with `"done": true` carries `prompt_eval_count`
//!   and `eval_count`.
//! - Non-streamed responses: the whole body is one JSON object with the same
//!   fields.
//!
//! All of these come at the very end, so a stream cut off early (the client
//! went away, or the provider sends no usage) has none. For that case the
//! scanner also counts the content chunks it saw: streaming APIs send about
//! one token per chunk, so the count is the gateway's estimate of the output
//! (ADR-0020).

use serde_json::Value;
use sodabox_common::event::Tokens;

/// Longest line kept while looking for usage. A usage line is small; longer
/// lines are content, and are skipped instead of buffered without bound.
const MAX_LINE: usize = 1 << 20;
/// Largest non-streamed body kept for parsing usage.
const MAX_BODY: usize = 16 << 20;

/// How the response is framed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// OpenAI-compatible server-sent events.
    OpenaiSse,
    /// One OpenAI-compatible JSON object.
    OpenaiJson,
    /// OpenAI Responses server-sent events (`response.*` events).
    ResponsesSse,
    /// One Responses API response object (non-streamed).
    ResponsesJson,
    /// Ollama newline-delimited JSON.
    OllamaNdjson,
    /// One Ollama JSON object.
    OllamaJson,
}

/// Collects usage from response bytes fed to it in arbitrary chunks.
#[derive(Debug)]
pub struct UsageScanner {
    framing: Framing,
    buf: Vec<u8>,
    /// The current line grew past [`MAX_LINE`]; skip until its end.
    skipping: bool,
    tokens: Option<Tokens>,
    /// Content chunks seen (streams only): the output estimate.
    chunks: u64,
}

impl UsageScanner {
    pub fn new(framing: Framing) -> Self {
        Self {
            framing,
            buf: Vec::new(),
            skipping: false,
            tokens: None,
            chunks: 0,
        }
    }

    /// Feed the next chunk of the response body.
    pub fn feed(&mut self, mut data: &[u8]) {
        if matches!(
            self.framing,
            Framing::OpenaiJson | Framing::ResponsesJson | Framing::OllamaJson
        ) {
            if self.buf.len() + data.len() <= MAX_BODY {
                self.buf.extend_from_slice(data);
            } else {
                self.skipping = true;
            }
            return;
        }
        while let Some(nl) = data.iter().position(|&b| b == b'\n') {
            if self.skipping {
                // Too long to parse: content, so it counts as a chunk.
                self.chunks += 1;
            } else {
                self.buf.extend_from_slice(&data[..nl]);
                let line = std::mem::take(&mut self.buf);
                self.line(&line);
            }
            self.buf.clear();
            self.skipping = false;
            data = &data[nl + 1..];
        }
        if !self.skipping {
            if self.buf.len() + data.len() > MAX_LINE {
                self.buf.clear();
                self.skipping = true;
            } else {
                self.buf.extend_from_slice(data);
            }
        }
    }

    /// The usage seen so far. Call after the body has ended (or was cut off);
    /// a final line without a trailing newline is still read.
    pub fn finish(&mut self) -> Option<Tokens> {
        let rest = std::mem::take(&mut self.buf);
        if !self.skipping && !rest.is_empty() {
            match self.framing {
                Framing::OpenaiJson => {
                    if let Ok(v) = serde_json::from_slice::<Value>(&rest) {
                        self.tokens = openai_usage(&v).or(self.tokens);
                    }
                }
                Framing::ResponsesJson => {
                    if let Ok(v) = serde_json::from_slice::<Value>(&rest) {
                        self.tokens = responses_usage(&v).or(self.tokens);
                    }
                }
                Framing::OllamaJson => {
                    if let Ok(v) = serde_json::from_slice::<Value>(&rest) {
                        self.tokens = ollama_usage(&v).or(self.tokens);
                    }
                }
                _ => self.line(&rest),
            }
        }
        self.skipping = false;
        self.tokens
    }

    /// Content chunks seen so far: about one token each. Used as the output
    /// estimate when the response carried no usage.
    pub fn chunks(&self) -> u64 {
        self.chunks
    }

    fn line(&mut self, line: &[u8]) {
        let line = trim(line);
        match self.framing {
            Framing::OpenaiSse => {
                let Some(payload) = line.strip_prefix(b"data:") else {
                    return;
                };
                let payload = trim(payload);
                if payload == b"[DONE]" {
                    return;
                }
                if let Ok(v) = serde_json::from_slice::<Value>(payload) {
                    // A chunk with choices carries content (or a tool call);
                    // the usage-only chunk has none.
                    if v.get("choices")
                        .and_then(Value::as_array)
                        .is_some_and(|c| !c.is_empty())
                    {
                        self.chunks += 1;
                    }
                    if let Some(t) = openai_usage(&v) {
                        self.tokens = Some(t);
                    }
                }
            }
            Framing::ResponsesSse => {
                let Some(payload) = line.strip_prefix(b"data:") else {
                    return;
                };
                let payload = trim(payload);
                if payload == b"[DONE]" {
                    return;
                }
                if let Ok(v) = serde_json::from_slice::<Value>(payload) {
                    // Every `*.delta` event carries a piece of the output;
                    // the terminal events carry the usage.
                    if v.get("type")
                        .and_then(Value::as_str)
                        .is_some_and(|t| t.ends_with(".delta"))
                    {
                        self.chunks += 1;
                    }
                    if let Some(t) = responses_usage(&v) {
                        self.tokens = Some(t);
                    }
                }
            }
            Framing::OllamaNdjson => {
                if let Ok(v) = serde_json::from_slice::<Value>(line) {
                    if v.get("done").and_then(Value::as_bool) == Some(false) {
                        self.chunks += 1;
                    }
                    if let Some(t) = ollama_usage(&v) {
                        self.tokens = Some(t);
                    }
                }
            }
            Framing::OpenaiJson | Framing::ResponsesJson | Framing::OllamaJson => {}
        }
    }
}

fn trim(mut b: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = b {
        if first.is_ascii_whitespace() {
            b = rest;
        } else {
            break;
        }
    }
    while let [rest @ .., last] = b {
        if last.is_ascii_whitespace() {
            b = rest;
        } else {
            break;
        }
    }
    b
}

fn count(v: &Value, path: &[&str]) -> u64 {
    path.iter()
        .try_fold(v, |v, k| v.get(k))
        .and_then(Value::as_u64)
        .unwrap_or(0)
}

/// `usage` of an OpenAI-compatible response or chunk, if present.
pub fn openai_usage(v: &Value) -> Option<Tokens> {
    let u = v.get("usage").filter(|u| u.is_object())?;
    Some(Tokens {
        input: count(u, &["prompt_tokens"]),
        output: count(u, &["completion_tokens"]),
        reasoning: count(u, &["completion_tokens_details", "reasoning_tokens"]),
        cache_read: count(u, &["prompt_tokens_details", "cached_tokens"]),
        estimated: false,
    })
}

/// `usage` of a Responses API response, if this is one. The terminal stream
/// events (`response.completed`, `response.incomplete`) nest it under
/// `response`; a non-streamed body carries it at the top level. The field
/// names differ from Chat Completions' (`input_tokens`, not `prompt_tokens`).
pub fn responses_usage(v: &Value) -> Option<Tokens> {
    let u = v
        .get("response")
        .and_then(|r| r.get("usage"))
        .or_else(|| v.get("usage"))
        .filter(|u| u.is_object())?;
    Some(Tokens {
        input: count(u, &["input_tokens"]),
        output: count(u, &["output_tokens"]),
        reasoning: count(u, &["output_tokens_details", "reasoning_tokens"]),
        cache_read: count(u, &["input_tokens_details", "cached_tokens"]),
        estimated: false,
    })
}

/// Usage of a final Ollama response object (`"done": true`), if this is one.
pub fn ollama_usage(v: &Value) -> Option<Tokens> {
    if v.get("done").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    Some(Tokens {
        input: count(v, &["prompt_eval_count"]),
        output: count(v, &["eval_count"]),
        ..Tokens::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Feed `body` in chunks of `n` bytes, to exercise line reassembly.
    fn scan(framing: Framing, body: &str, n: usize) -> Option<Tokens> {
        let mut s = UsageScanner::new(framing);
        for chunk in body.as_bytes().chunks(n) {
            s.feed(chunk);
        }
        s.finish()
    }

    const OPENAI_SSE: &str =
        "data: {\"choices\":[{\"delta\":{\"content\":\"Hi\"}}],\"usage\":null}\n\n\
data: {\"choices\":[],\"usage\":{\"prompt_tokens\":120,\"completion_tokens\":30,\
\"prompt_tokens_details\":{\"cached_tokens\":100},\
\"completion_tokens_details\":{\"reasoning_tokens\":10}}}\n\n\
data: [DONE]\n\n";

    // Mistral puts usage on the last content chunk, without stream_options.
    const MISTRAL_SSE: &str =
        "data: {\"id\":\"x\",\"choices\":[{\"delta\":{\"content\":\"Hi\"}}]}\n\n\
data: {\"id\":\"x\",\"choices\":[{\"delta\":{\"content\":\"\"},\"finish_reason\":\"stop\"}],\
\"usage\":{\"prompt_tokens\":9,\"total_tokens\":13,\"completion_tokens\":4}}\n\n\
data: [DONE]\n\n";

    const OLLAMA_NDJSON: &str = "{\"model\":\"m\",\"message\":{\"content\":\"Hi\"},\"done\":false}\n\
{\"model\":\"m\",\"message\":{\"content\":\"\"},\"done\":true,\"prompt_eval_count\":26,\"eval_count\":290}\n";

    const RESPONSES_SSE: &str = "event: response.created\n\
data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_1\",\"usage\":null}}\n\n\
event: response.output_text.delta\n\
data: {\"type\":\"response.output_text.delta\",\"delta\":\"Hi\"}\n\n\
event: response.completed\n\
data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\
\"usage\":{\"input_tokens\":100,\"input_tokens_details\":{\"cached_tokens\":40,\
\"cache_write_tokens\":0},\"output_tokens\":20,\
\"output_tokens_details\":{\"reasoning_tokens\":5},\"total_tokens\":120}}}\n\n";

    #[test]
    fn responses_usage_on_the_completed_event() {
        for n in [1, 7, 64, 4096] {
            let t = scan(Framing::ResponsesSse, RESPONSES_SSE, n).unwrap();
            assert_eq!(
                (t.input, t.output, t.cache_read, t.reasoning),
                (100, 20, 40, 5)
            );
            assert_eq!(t.metered(), 80);
        }
    }

    #[test]
    fn responses_delta_events_count_as_chunks() {
        let mut s = UsageScanner::new(Framing::ResponsesSse);
        s.feed(RESPONSES_SSE.as_bytes());
        s.finish();
        // One output_text delta; the created and completed events don't count.
        assert_eq!(s.chunks(), 1);
    }

    #[test]
    fn responses_non_streamed_body() {
        let body = r#"{"id":"resp_1","usage":{"input_tokens":5,"output_tokens":7,"input_tokens_details":{"cached_tokens":2},"output_tokens_details":{"reasoning_tokens":1}}}"#;
        let t = scan(Framing::ResponsesJson, body, 3).unwrap();
        assert_eq!((t.input, t.output, t.cache_read, t.reasoning), (5, 7, 2, 1));
    }

    #[test]
    fn embeddings_usage_is_the_chat_completions_shape() {
        let body = r#"{"data":[{"embedding":[0.1,0.2],"index":0,"object":"embedding"}],"usage":{"prompt_tokens":10,"total_tokens":10}}"#;
        let t = scan(Framing::OpenaiJson, body, 7).unwrap();
        assert_eq!((t.input, t.output), (10, 0));
    }

    #[test]
    fn openai_sse_usage_in_any_chunking() {
        for n in [1, 7, 64, 4096] {
            let t = scan(Framing::OpenaiSse, OPENAI_SSE, n).unwrap();
            assert_eq!(
                (t.input, t.output, t.cache_read, t.reasoning),
                (120, 30, 100, 10)
            );
            assert_eq!(t.metered(), 50);
        }
    }

    #[test]
    fn mistral_usage_without_stream_options() {
        let t = scan(Framing::OpenaiSse, MISTRAL_SSE, 5).unwrap();
        assert_eq!((t.input, t.output), (9, 4));
    }

    #[test]
    fn ollama_ndjson_usage_on_the_done_line() {
        for n in [1, 13, 4096] {
            let t = scan(Framing::OllamaNdjson, OLLAMA_NDJSON, n).unwrap();
            assert_eq!((t.input, t.output), (26, 290));
        }
        // A final line without a trailing newline still counts.
        let t = scan(Framing::OllamaNdjson, OLLAMA_NDJSON.trim_end(), 8).unwrap();
        assert_eq!(t.output, 290);
    }

    #[test]
    fn non_streamed_bodies() {
        let openai = r#"{"choices":[],"usage":{"prompt_tokens":5,"completion_tokens":7}}"#;
        let t = scan(Framing::OpenaiJson, openai, 3).unwrap();
        assert_eq!((t.input, t.output), (5, 7));
        let ollama = r#"{"done":true,"prompt_eval_count":3,"eval_count":4}"#;
        assert_eq!(scan(Framing::OllamaJson, ollama, 2).unwrap().output, 4);
    }

    #[test]
    fn no_usage_and_cut_off_streams() {
        assert_eq!(
            scan(Framing::OpenaiSse, "data: {\"choices\":[]}\n\n", 4),
            None
        );
        // Cut off before the usage chunk: no usage, so the gateway falls back
        // to the chunk count.
        let cut = &OPENAI_SSE[..OPENAI_SSE.find("data: {\"choices\":[],").unwrap()];
        assert_eq!(scan(Framing::OpenaiSse, cut, 16), None);
        assert_eq!(scan(Framing::OpenaiJson, "{not json", 4), None);
        // Same for a Responses stream cut off before its terminal event.
        let delta = "data: {\"type\":\"response.output_text.delta\",\"delta\":\"x\"}\n\n";
        assert_eq!(scan(Framing::ResponsesSse, delta, 4), None);
    }

    #[test]
    fn content_chunks_are_counted_but_not_the_usage_chunk() {
        let mut s = UsageScanner::new(Framing::OpenaiSse);
        s.feed(OPENAI_SSE.as_bytes());
        s.finish();
        // One content chunk; the usage-only chunk and [DONE] don't count.
        assert_eq!(s.chunks(), 1);

        let mut s = UsageScanner::new(Framing::OllamaNdjson);
        for _ in 0..5 {
            s.feed(b"{\"message\":{\"content\":\"x\"},\"done\":false}\n");
        }
        assert_eq!((s.finish(), s.chunks()), (None, 5));
    }

    #[test]
    fn huge_lines_are_skipped_not_buffered() {
        let mut s = UsageScanner::new(Framing::OllamaNdjson);
        s.feed(&vec![b'x'; MAX_LINE + 10]);
        assert!(s.buf.is_empty() && s.skipping);
        s.feed(b"\n{\"done\":true,\"prompt_eval_count\":1,\"eval_count\":2}\n");
        assert_eq!(s.finish().unwrap().output, 2);
    }
}
