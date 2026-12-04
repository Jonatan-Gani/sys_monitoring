pub mod bot;
pub mod format;

use anyhow::{anyhow, Context, Result};
use reqwest::multipart::{Form, Part};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt;
use std::time::Duration;

const DEFAULT_API_BASE: &str = "https://api.telegram.org";
const MAX_OUTBOX_ATTEMPTS: i32 = 20;
const MAX_OUTBOX_BACKOFF_SECS: i64 = 300;
const INLINE_RATE_LIMIT_RETRY_MAX_SECS: u64 = 10;

/// Structured Telegram API error for callers that want to inspect rate limits or error codes.
#[derive(Debug, thiserror::Error)]
pub enum TelegramApiError {
    #[error("Telegram rate limited (HTTP 429): retry after {retry_after_secs}s ({description})")]
    RateLimited {
        retry_after_secs: u64,
        description: String,
    },
    #[error("Telegram API error {code}: {description}")]
    Api { code: i64, description: String },
}

#[derive(Debug, Clone, Deserialize)]
pub struct ApiResponse<T> {
    pub ok: bool,
    pub result: Option<T>,
    pub description: Option<String>,
    pub error_code: Option<i64>,
    pub parameters: Option<ResponseParameters>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ResponseParameters {
    pub retry_after: Option<u64>,
    pub migrate_to_chat_id: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BotUser {
    pub id: i64,
    pub is_bot: bool,
    pub first_name: String,
    #[serde(default)]
    pub username: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: i64,
    #[serde(default)]
    pub is_bot: bool,
    #[serde(default)]
    pub first_name: String,
    #[serde(default)]
    pub last_name: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Chat {
    pub id: i64,
    #[serde(rename = "type", default)]
    pub chat_type: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub first_name: Option<String>,
    #[serde(default)]
    pub last_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub message_id: i64,
    #[serde(default)]
    pub from: Option<User>,
    pub chat: Chat,
    #[serde(default)]
    pub date: i64,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub caption: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallbackQuery {
    pub id: String,
    pub from: User,
    #[serde(default)]
    pub message: Option<Message>,
    #[serde(default)]
    pub data: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Update {
    pub update_id: i64,
    #[serde(default)]
    pub message: Option<Message>,
    #[serde(default)]
    pub callback_query: Option<CallbackQuery>,
}

/// Thin async Telegram Bot API client over `reqwest`.
#[derive(Clone)]
pub struct TelegramClient {
    http: reqwest::Client,
    api_base: String,
    token: String,
}

impl fmt::Debug for TelegramClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelegramClient")
            .field("api_base", &self.api_base)
            .field("token", &"<redacted>")
            .finish()
    }
}

impl TelegramClient {
    /// Creates a new Telegram Bot API client with sane connect and pool timeouts.
    pub fn new(token: String) -> Result<Self> {
        Self::with_base_url(token, DEFAULT_API_BASE.to_string())
    }

    /// Creates a client targeting a custom Bot API base URL (useful for testing or local API servers).
    pub fn with_base_url(token: String, api_base: String) -> Result<Self> {
        let trimmed = token.trim().to_string();
        if trimmed.is_empty() {
            return Err(anyhow!("Telegram bot token cannot be empty"));
        }

        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .pool_idle_timeout(Duration::from_secs(60))
            .pool_max_idle_per_host(4)
            .user_agent("sysmon/2.0")
            .build()
            .context("failed building HTTP client for Telegram API")?;

        Ok(Self {
            http,
            api_base: api_base.trim_end_matches('/').to_string(),
            token: trimmed,
        })
    }

    fn endpoint(&self, method: &str) -> String {
        format!("{}/bot{}/{}", self.api_base, self.token, method)
    }

    async fn post_json<T: DeserializeOwned>(
        &self,
        method: &str,
        body: &Value,
        timeout: Option<Duration>,
    ) -> Result<T> {
        let mut req = self.http.post(self.endpoint(method)).json(body);
        if let Some(t) = timeout {
            req = req.timeout(t);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| anyhow!("Telegram {method} request failed: {}", sanitize_reqwest_err(e)))?;

        parse_api_response(method, resp).await
    }

    pub async fn get_me(&self) -> Result<BotUser> {
        self.post_json("getMe", &json!({}), None).await
    }

    pub async fn get_chat(&self, chat_id: i64) -> Result<Value> {
        self.post_json("getChat", &json!({ "chat_id": chat_id }), None)
            .await
    }

    pub async fn get_updates(
        &self,
        offset: Option<i64>,
        timeout_secs: u64,
    ) -> Result<Vec<Update>> {
        let mut payload = json!({
            "timeout": timeout_secs,
            "allowed_updates": ["message", "callback_query"],
        });
        if let Some(off) = offset {
            if let Some(map) = payload.as_object_mut() {
                map.insert("offset".to_string(), json!(off));
            }
        }

        let http_timeout = Duration::from_secs(timeout_secs.saturating_add(15));
        self.post_json("getUpdates", &payload, Some(http_timeout))
            .await
    }

    /// Sends an HTML-formatted message and returns its `message_id`.
    /// Handles HTTP 429 rate limits by sleeping & retrying once if `retry_after <= 10s`,
    /// otherwise returning `TelegramApiError::RateLimited`.
    pub async fn send_message(
        &self,
        chat_id: i64,
        text_html: &str,
        reply_markup: Option<&Value>,
    ) -> Result<i64> {
        let mut payload = json!({
            "chat_id": chat_id,
            "text": text_html,
            "parse_mode": "HTML",
            "disable_web_page_preview": true,
        });
        if let Some(rm) = reply_markup {
            if let Some(map) = payload.as_object_mut() {
                map.insert("reply_markup".to_string(), rm.clone());
            }
        }

        match self.post_json::<Message>("sendMessage", &payload, None).await {
            Ok(msg) => Ok(msg.message_id),
            Err(err) => {
                if let Some(TelegramApiError::RateLimited {
                    retry_after_secs, ..
                }) = err.downcast_ref::<TelegramApiError>()
                {
                    if *retry_after_secs <= INLINE_RATE_LIMIT_RETRY_MAX_SECS {
                        let wait = (*retry_after_secs).max(1);
                        tracing::warn!(
                            chat_id,
                            wait_secs = wait,
                            "Telegram sendMessage hit 429; waiting and retrying once"
                        );
                        tokio::time::sleep(Duration::from_secs(wait)).await;
                        let msg: Message =
                            self.post_json("sendMessage", &payload, None).await?;
                        return Ok(msg.message_id);
                    }
                }
                Err(err)
            }
        }
    }

    /// Edits an existing message using HTML parse mode.
    /// Treats Telegram's 400 `"message is not modified"` response as `Ok(())`.
    pub async fn edit_message(
        &self,
        chat_id: i64,
        message_id: i64,
        text_html: &str,
        reply_markup: Option<&Value>,
    ) -> Result<()> {
        let mut payload = json!({
            "chat_id": chat_id,
            "message_id": message_id,
            "text": text_html,
            "parse_mode": "HTML",
            "disable_web_page_preview": true,
        });
        if let Some(rm) = reply_markup {
            if let Some(map) = payload.as_object_mut() {
                map.insert("reply_markup".to_string(), rm.clone());
            }
        }

        match self
            .post_json::<Value>("editMessageText", &payload, None)
            .await
        {
            Ok(_) => Ok(()),
            Err(err) => {
                if is_message_not_modified(&err) {
                    Ok(())
                } else {
                    Err(err)
                }
            }
        }
    }

    pub async fn answer_callback(
        &self,
        callback_id: &str,
        text: Option<&str>,
        show_alert: bool,
    ) -> Result<()> {
        let mut payload = json!({
            "callback_query_id": callback_id,
            "show_alert": show_alert,
        });
        if let Some(t) = text {
            if let Some(map) = payload.as_object_mut() {
                map.insert("text".to_string(), json!(t));
            }
        }

        let _: bool = self
            .post_json("answerCallbackQuery", &payload, None)
            .await?;
        Ok(())
    }

    pub async fn send_photo_png(
        &self,
        chat_id: i64,
        png_bytes: Vec<u8>,
        filename: &str,
        caption_html: Option<&str>,
        reply_markup: Option<&Value>,
    ) -> Result<i64> {
        let photo_part = Part::bytes(png_bytes)
            .file_name(filename.to_string())
            .mime_str("image/png")
            .context("failed creating PNG multipart part")?;

        let mut form = Form::new()
            .text("chat_id", chat_id.to_string())
            .part("photo", photo_part);

        if let Some(caption) = caption_html {
            form = form
                .text("caption", caption.to_string())
                .text("parse_mode", "HTML");
        }
        if let Some(rm) = reply_markup {
            let serialized =
                serde_json::to_string(rm).context("failed serializing reply_markup JSON")?;
            form = form.text("reply_markup", serialized);
        }

        let resp = self
            .http
            .post(self.endpoint("sendPhoto"))
            .timeout(Duration::from_secs(45))
            .multipart(form)
            .send()
            .await
            .map_err(|e| anyhow!("Telegram sendPhoto request failed: {}", sanitize_reqwest_err(e)))?;

        let msg: Message = parse_api_response("sendPhoto", resp).await?;
        Ok(msg.message_id)
    }

    pub async fn send_document_bytes(
        &self,
        chat_id: i64,
        bytes: Vec<u8>,
        filename: &str,
        mime: &str,
        caption_html: Option<&str>,
    ) -> Result<()> {
        let doc_part = Part::bytes(bytes)
            .file_name(filename.to_string())
            .mime_str(mime)
            .with_context(|| format!("failed creating document multipart part for mime {mime}"))?;

        let mut form = Form::new()
            .text("chat_id", chat_id.to_string())
            .part("document", doc_part);

        if let Some(caption) = caption_html {
            form = form
                .text("caption", caption.to_string())
                .text("parse_mode", "HTML");
        }

        let resp = self
            .http
            .post(self.endpoint("sendDocument"))
            .timeout(Duration::from_secs(60))
            .multipart(form)
            .send()
            .await
            .map_err(|e| {
                anyhow!(
                    "Telegram sendDocument request failed: {}",
                    sanitize_reqwest_err(e)
                )
            })?;

        let _: Value = parse_api_response("sendDocument", resp).await?;
        Ok(())
    }

    /// Registers the clean, strictly read-only command menu in Telegram.
    pub async fn set_my_commands(&self) -> Result<()> {
        let commands = json!({
            "commands": [
                { "command": "status",    "description": "Live system overview card" },
                { "command": "detail",    "description": "Full CPU, RAM, PSI & FD telemetry" },
                { "command": "top",       "description": "Top processes by CPU or memory" },
                { "command": "services",  "description": "Monitored systemd services status" },
                { "command": "probes",    "description": "HTTP/TCP endpoint probe status" },
                { "command": "disks",     "description": "Disk mounts, I/O rates & forecast" },
                { "command": "net",       "description": "Network throughput & interfaces" },
                { "command": "ports",     "description": "Listening TCP/UDP sockets" },
                { "command": "conns",     "description": "Active remote connections" },
                { "command": "overview",  "description": "4-panel PNG telemetry chart" },
                { "command": "chart",     "description": "Single metric PNG chart" },
                { "command": "summary",   "description": "Percentiles, 7d drift & stress episodes" },
                { "command": "stress",    "description": "Live contention & 7d p95 calibration" },
                { "command": "health",    "description": "Calibrated system health score (0-100)" },
                { "command": "dashboard", "description": "Auto-refreshing live status card" },
                { "command": "alerts",    "description": "Recent alert event history" },
                { "command": "settings",  "description": "Alert thresholds & active watches" },
                { "command": "watch",     "description": "Add or list custom metric watches" },
                { "command": "mute",      "description": "Temporarily silence alerts" },
                { "command": "export",    "description": "Export telemetry history as CSV" },
                { "command": "db",        "description": "SQLite database stats & retention" },
                { "command": "help",      "description": "Show all read-only commands" }
            ]
        });

        let _: bool = self.post_json("setMyCommands", &commands, None).await?;
        Ok(())
    }
}

async fn parse_api_response<T: DeserializeOwned>(
    method: &str,
    resp: reqwest::Response,
) -> Result<T> {
    let status = resp.status();
    let body = resp
        .text()
        .await
        .with_context(|| format!("failed reading Telegram {method} response body"))?;

    let parsed: ApiResponse<T> = serde_json::from_str(&body).map_err(|e| {
        anyhow!(
            "Telegram {method} returned HTTP {} with non-JSON body ({e}): {}",
            status.as_u16(),
            truncate_snippet(&body, 200)
        )
    })?;

    if parsed.ok {
        parsed
            .result
            .ok_or_else(|| anyhow!("Telegram {method} returned ok=true with missing result"))
    } else {
        let code = parsed.error_code.unwrap_or(status.as_u16() as i64);
        let description = parsed
            .description
            .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));

        if code == 429 || status.as_u16() == 429 {
            let retry_after_secs = parsed
                .parameters
                .and_then(|p| p.retry_after)
                .unwrap_or(5);
            return Err(anyhow::Error::new(TelegramApiError::RateLimited {
                retry_after_secs,
                description,
            }));
        }

        Err(anyhow::Error::new(TelegramApiError::Api {
            code,
            description,
        }))
    }
}

fn is_message_not_modified(err: &anyhow::Error) -> bool {
    if let Some(TelegramApiError::Api { code, description }) = err.downcast_ref::<TelegramApiError>()
    {
        return *code == 400
            && description
                .to_ascii_lowercase()
                .contains("message is not modified");
    }
    false
}

fn sanitize_reqwest_err(err: reqwest::Error) -> String {
    // Strip URL from error string so the bot token is never emitted into logs.
    err.without_url().to_string()
}

fn truncate_snippet(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars).collect();
        out.push_str("...");
        out
    }
}

/// Computes exponential backoff in seconds: `min(300, 5 * 2^attempts)`.
pub fn compute_outbox_backoff_secs(attempts: i32) -> i64 {
    let shift = (attempts.max(0) as u32).min(10);
    5_i64.saturating_mul(1_i64 << shift).min(MAX_OUTBOX_BACKOFF_SECS)
}

/// Flushes up to 20 due items from the persistent outbox table via Telegram.
/// Returns the number of messages successfully delivered.
pub async fn flush_outbox_once(
    client: &TelegramClient,
    storage: &crate::storage::Storage,
) -> usize {
    let now_ts = chrono::Utc::now().timestamp();
    let items = match storage.due_outbox(now_ts, 20) {
        Ok(items) => items,
        Err(e) => {
            tracing::warn!("failed querying due outbox items: {e}");
            return 0;
        }
    };

    let mut sent = 0usize;
    for item in items {
        let reply_markup: Option<Value> = item
            .reply_markup_json
            .as_deref()
            .and_then(|raw| match serde_json::from_str::<Value>(raw) {
                Ok(v) => Some(v),
                Err(e) => {
                    tracing::warn!(
                        outbox_id = item.id,
                        "ignoring malformed reply_markup_json in outbox: {e}"
                    );
                    None
                }
            });

        match client
            .send_message(item.chat_id, &item.text_html, reply_markup.as_ref())
            .await
        {
            Ok(_) => {
                if let Err(e) = storage.mark_outbox_sent(item.id) {
                    tracing::warn!(outbox_id = item.id, "failed marking outbox item sent: {e}");
                }
                sent += 1;
            }
            Err(e) => {
                let next_attempts = item.attempts.saturating_add(1);
                if next_attempts >= MAX_OUTBOX_ATTEMPTS {
                    tracing::warn!(
                        outbox_id = item.id,
                        chat_id = item.chat_id,
                        attempts = next_attempts,
                        "discarding outbox message after max retry attempts: {e}"
                    );
                    if let Err(se) = storage.mark_outbox_sent(item.id) {
                        tracing::warn!(
                            outbox_id = item.id,
                            "failed discarding expired outbox item: {se}"
                        );
                    }
                    continue;
                }

                let mut delay = compute_outbox_backoff_secs(item.attempts);
                if let Some(TelegramApiError::RateLimited {
                    retry_after_secs, ..
                }) = e.downcast_ref::<TelegramApiError>()
                {
                    delay = delay.max((*retry_after_secs as i64).min(600));
                }

                let next_ts = chrono::Utc::now().timestamp().saturating_add(delay);
                tracing::warn!(
                    outbox_id = item.id,
                    chat_id = item.chat_id,
                    attempts = next_attempts,
                    retry_in_secs = delay,
                    "outbox send failed; scheduling retry: {e}"
                );
                if let Err(se) = storage.mark_outbox_retry(item.id, next_ts) {
                    tracing::warn!(
                        outbox_id = item.id,
                        "failed scheduling outbox retry: {se}"
                    );
                }
            }
        }
    }

    sent
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_is_exponential_and_capped() {
        assert_eq!(compute_outbox_backoff_secs(0), 5);
        assert_eq!(compute_outbox_backoff_secs(1), 10);
        assert_eq!(compute_outbox_backoff_secs(2), 20);
        assert_eq!(compute_outbox_backoff_secs(3), 40);
        assert_eq!(compute_outbox_backoff_secs(4), 80);
        assert_eq!(compute_outbox_backoff_secs(5), 160);
        assert_eq!(compute_outbox_backoff_secs(6), 300);
        assert_eq!(compute_outbox_backoff_secs(19), 300);
        assert_eq!(compute_outbox_backoff_secs(-3), 5);
    }

    #[test]
    fn detects_message_not_modified() {
        let err = anyhow::Error::new(TelegramApiError::Api {
            code: 400,
            description: "Bad Request: message is not modified: specified new message content and reply markup are exactly the same".to_string(),
        });
        assert!(is_message_not_modified(&err));

        let other = anyhow::Error::new(TelegramApiError::Api {
            code: 400,
            description: "Bad Request: chat not found".to_string(),
        });
        assert!(!is_message_not_modified(&other));
    }

    #[test]
    fn client_debug_redacts_token() {
        let client = TelegramClient::new("123456:SECRET_TOKEN".to_string()).unwrap();
        let dbg = format!("{client:?}");
        assert!(!dbg.contains("SECRET_TOKEN"));
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn empty_token_rejected() {
        assert!(TelegramClient::new("   ".to_string()).is_err());
    }
}
