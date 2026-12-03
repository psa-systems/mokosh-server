//! Infisical API client with Universal Auth authentication.

use std::sync::Arc;
use std::time::{Duration, Instant};

use reqwest::Client;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use tracing::{debug, info, warn};

use crate::utils::error::AppError;

/// Default token expiry margin (refresh 5 minutes before expiry).
const TOKEN_EXPIRY_MARGIN: Duration = Duration::from_secs(300);

/// Authentication token with expiry tracking.
#[derive(Debug, Clone)]
struct AuthToken {
    access_token: String,
    expires_at: Instant,
}

impl AuthToken {
    fn is_valid(&self) -> bool {
        Instant::now() + TOKEN_EXPIRY_MARGIN < self.expires_at
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LoginResponse {
    access_token: String,
    expires_in: u64,
    #[allow(dead_code)]
    token_type: String,
    #[allow(dead_code)]
    access_token_max_ttl: Option<u64>,
}

/// Infisical API client.
///
/// Uses Universal Auth (machine identities) to authenticate with Infisical.
/// The client automatically manages token refresh when tokens expire.
pub struct InfisicalClient {
    base_url: String,
    client_id: String,
    client_secret: String,
    http: Client,
    token: Arc<RwLock<Option<AuthToken>>>,
}

impl InfisicalClient {
    /// Create a new Infisical client.
    ///
    /// This does not authenticate immediately; authentication happens
    /// on the first API call.
    // SPEC-3.26: new/connect perform no network I/O and do not
    // authenticate at construction; authentication happens on first use.
    pub async fn new(
        base_url: &str,
        client_id: &str,
        client_secret: &str,
    ) -> Result<Self, AppError> {
        Self::connect(base_url, client_id, client_secret)
    }

    /// The same construction without the `async`.
    ///
    /// Nothing here awaits: authentication happens on the first API call, so
    /// `new` was only ever async by signature. Callers in sync context need a client from
    /// `create_api_router`, which is sync, so the body moved here and `new`
    /// delegates rather than every existing caller changing.
    // SPEC-3.27: base_url has any trailing slash stripped exactly once at
    // construction, so route building never produces a doubled slash.
    pub fn connect(base_url: &str, client_id: &str, client_secret: &str) -> Result<Self, AppError> {
        let http = Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| {
                AppError::external_service(
                    "Infisical",
                    format!("Failed to create HTTP client: {}", e),
                )
            })?;

        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client_id: client_id.to_string(),
            client_secret: client_secret.to_string(),
            http,
            token: Arc::new(RwLock::new(None)),
        })
    }

    // SPEC-3.28: logs in with a form-urlencoded clientId/clientSecret
    // body, never JSON; a non-2xx response produces an error naming the
    // status and body.
    async fn authenticate(&self) -> Result<AuthToken, AppError> {
        info!("Authenticating with Infisical");

        let url = format!("{}/api/v1/auth/universal-auth/login", self.base_url);

        let response = self
            .http
            .post(&url)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(format!(
                "clientId={}&clientSecret={}",
                urlencoding::encode(&self.client_id),
                urlencoding::encode(&self.client_secret)
            ))
            .send()
            .await
            .map_err(|e| {
                AppError::external_service(
                    "Infisical",
                    format!("Infisical auth request failed: {}", e),
                )
            })?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(AppError::external_service(
                "Infisical",
                format!("Infisical authentication failed ({}): {}", status, body),
            ));
        }

        let login: LoginResponse = response.json().await.map_err(|e| {
            AppError::external_service("Infisical", format!("Failed to parse auth response: {}", e))
        })?;

        let expires_at = Instant::now() + Duration::from_secs(login.expires_in);

        debug!(
            "Infisical authentication successful, token expires in {} seconds",
            login.expires_in
        );

        Ok(AuthToken {
            access_token: login.access_token,
            expires_at,
        })
    }

    /// Ensure we have a valid token, refreshing if necessary.
    // SPEC-3.29: a token is treated as invalid, and refreshed, once
    // now + 300s >= expires_at; the validity check runs once under a
    // read lock and again after the write lock, so two concurrent callers
    // never both re-authenticate when one already found a valid token.
    pub async fn ensure_authenticated(&self) -> Result<String, AppError> {
        {
            let token = self.token.read().await;
            if let Some(ref t) = *token {
                if t.is_valid() {
                    return Ok(t.access_token.clone());
                }
            }
        }

        let mut token = self.token.write().await;

        if let Some(ref t) = *token {
            if t.is_valid() {
                return Ok(t.access_token.clone());
            }
        }

        let new_token = self.authenticate().await?;
        let access_token = new_token.access_token.clone();
        *token = Some(new_token);

        Ok(access_token)
    }

    /// Send a request built by `build`, transparently recovering from a
    /// single 401. `build` is a closure that takes the current bearer
    /// token and returns a ready-to-send `RequestBuilder`; it may be
    /// invoked twice (once per attempt), so it must not consume captured
    /// state. On a first-attempt 401 the cached token is cleared, a fresh
    /// token is minted via `ensure_authenticated`, and the request is
    /// replayed once. A second 401 falls through to `check_response`,
    /// which surfaces it as an authentication error.
    // SPEC-3.30: retries a request exactly once, and only when the first
    // attempt returns HTTP 401: clears the cached token, re-authenticates,
    // and resends the identical request; a 401 on the retry is not
    // retried again.
    async fn send_with_retry<F>(&self, build: F) -> Result<reqwest::Response, AppError>
    where
        F: Fn(&str) -> reqwest::RequestBuilder,
    {
        let token = self.ensure_authenticated().await?;
        let response = build(&token).send().await.map_err(|e| {
            AppError::external_service("Infisical", format!("Request failed: {}", e))
        })?;

        if response.status().as_u16() == 401 {
            // Token may be expired or revoked. Clear it, re-authenticate,
            // and retry once before giving up.
            warn!("Infisical returned 401, clearing token and retrying once");
            {
                let mut token = self.token.write().await;
                *token = None;
            }
            let token = self.ensure_authenticated().await?;
            let response = build(&token).send().await.map_err(|e| {
                AppError::external_service("Infisical", format!("Request failed: {}", e))
            })?;
            return self.check_response(response).await;
        }

        self.check_response(response).await
    }

    /// Make an authenticated GET request.
    pub async fn get(&self, path: &str) -> Result<reqwest::Response, AppError> {
        let url = format!("{}{}", self.base_url, path);
        debug!("GET {}", url);
        self.send_with_retry(|token| {
            self.http
                .get(&url)
                .header("Authorization", format!("Bearer {}", token))
        })
        .await
    }

    /// Make an authenticated POST request.
    pub async fn post<T: Serialize>(
        &self,
        path: &str,
        body: &T,
    ) -> Result<reqwest::Response, AppError> {
        let url = format!("{}{}", self.base_url, path);
        debug!("POST {}", url);
        self.send_with_retry(|token| {
            self.http
                .post(&url)
                .header("Authorization", format!("Bearer {}", token))
                .json(body)
        })
        .await
    }

    /// Make an authenticated PATCH request.
    pub async fn patch<T: Serialize>(
        &self,
        path: &str,
        body: &T,
    ) -> Result<reqwest::Response, AppError> {
        let url = format!("{}{}", self.base_url, path);
        debug!("PATCH {}", url);
        self.send_with_retry(|token| {
            self.http
                .patch(&url)
                .header("Authorization", format!("Bearer {}", token))
                .json(body)
        })
        .await
    }

    /// Make an authenticated DELETE request.
    pub async fn delete<T: Serialize>(
        &self,
        path: &str,
        body: &T,
    ) -> Result<reqwest::Response, AppError> {
        let url = format!("{}{}", self.base_url, path);
        debug!("DELETE {}", url);
        self.send_with_retry(|token| {
            self.http
                .delete(&url)
                .header("Authorization", format!("Bearer {}", token))
                .json(body)
        })
        .await
    }

    // SPEC-3.31: classifies a non-success status as exactly one of: 401
    // clears the cached token and returns a fixed message with no body
    // echoed; 403 returns a fixed access-denied message; 404 returns
    // AppError::NotFound naming the resource; any other status returns
    // AppError::external_service naming the status and body.
    async fn check_response(
        &self,
        response: reqwest::Response,
    ) -> Result<reqwest::Response, AppError> {
        let status = response.status();

        if status.is_success() {
            return Ok(response);
        }

        match status.as_u16() {
            401 => {
                // Token might be expired, clear it for next retry.
                warn!("Infisical returned 401, clearing token");
                let mut token = self.token.write().await;
                *token = None;
                Err(AppError::external_service(
                    "Infisical",
                    "Infisical authentication failed".to_string(),
                ))
            }
            403 => Err(AppError::external_service(
                "Infisical",
                "Infisical access denied: insufficient permissions".to_string(),
            )),
            404 => {
                let body = response.text().await.unwrap_or_default();
                Err(AppError::NotFound(format!(
                    "Infisical resource not found: {}",
                    body
                )))
            }
            _ => {
                let body = response.text().await.unwrap_or_default();
                Err(AppError::external_service(
                    "Infisical",
                    format!("Infisical API error ({}): {}", status, body),
                ))
            }
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    // ========================================================================
    // Secrets. Previously, the client could speak to Infisical about
    // anything EXCEPT the thing Infisical is for: `get`/`post`/`patch`/`delete`
    // were generic verbs used only by the first-run bootstrap, and no server
    // process ever constructed the client at all. The bootstrap has always
    // pre-created `/mokosh`, `/mokosh/tenants` and `/mokosh/integrations` and
    // granted the machine identity secret-write on them, described in its own
    // comment as "folders the runtime needs to write secrets into". This is the
    // runtime half that was never written.
    // ========================================================================

    /// Read one secret's value, or `None` when it does not exist.
    ///
    /// A 404 is `None` rather than an error: "this tenant has not configured
    /// the integration" is the ordinary case. Every other failure stays an
    /// error, because an unreachable backend must never read as an absent
    /// secret (see `crate::secrets`).
    // SPEC-3.32: treats HTTP 404 as Ok(None) and propagates every other
    // failure as Err, so an unreachable Infisical is never silently read
    // as an absent secret.
    pub async fn get_secret(
        &self,
        project_id: &str,
        environment: &str,
        path: &str,
        name: &str,
    ) -> Result<Option<String>, AppError> {
        // SPEC-3.1015: secrets route /api/v3/secrets/raw/{name}; name encoded; read in query, write
        // in JSON body.
        let query = format!(
            "workspaceId={}&environment={}&secretPath={}",
            urlencoding::encode(project_id),
            urlencoding::encode(environment),
            urlencoding::encode(path),
        );
        let route = format!(
            "/api/v3/secrets/raw/{}?{}",
            urlencoding::encode(name),
            query
        );
        match self.get(&route).await {
            Ok(response) => {
                let body: SecretEnvelope = response.json().await.map_err(|e| {
                    AppError::external_service(
                        "Infisical",
                        format!("Failed to parse secret response: {}", e),
                    )
                })?;
                Ok(Some(body.secret.secret_value))
            }
            Err(AppError::NotFound(_)) => Ok(None),
            Err(other) => Err(other),
        }
    }

    /// Create or replace a secret.
    ///
    /// Infisical separates create from update, so this updates and falls back
    /// to creating when there is nothing to update. That order rather than the
    /// reverse: replacing an existing secret is the common call once a tenant
    /// has connected an integration, and it keeps the create path off the hot
    /// path.
    // SPEC-3.32: attempts PATCH first and falls back to POST only on
    // AppError::NotFound; this ordering must not be reversed.
    pub async fn put_secret(
        &self,
        project_id: &str,
        environment: &str,
        path: &str,
        name: &str,
        value: &str,
    ) -> Result<(), AppError> {
        let body = SecretWrite {
            workspace_id: project_id,
            environment,
            secret_path: path,
            secret_value: Some(value),
        };
        let route = format!("/api/v3/secrets/raw/{}", urlencoding::encode(name));
        match self.patch(&route, &body).await {
            Ok(_) => Ok(()),
            Err(AppError::NotFound(_)) => self.post(&route, &body).await.map(|_| ()),
            Err(other) => Err(other),
        }
    }

    /// Remove a secret. A secret that is already gone is not an error.
    // SPEC-3.32: treats AppError::NotFound as success.
    pub async fn delete_secret(
        &self,
        project_id: &str,
        environment: &str,
        path: &str,
        name: &str,
    ) -> Result<(), AppError> {
        let body = SecretWrite {
            workspace_id: project_id,
            environment,
            secret_path: path,
            secret_value: None,
        };
        let route = format!("/api/v3/secrets/raw/{}", urlencoding::encode(name));
        match self.delete(&route, &body).await {
            Ok(_) => Ok(()),
            Err(AppError::NotFound(_)) => Ok(()),
            Err(other) => Err(other),
        }
    }
}

#[derive(Debug, Deserialize)]
struct SecretEnvelope {
    secret: SecretBody,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SecretBody {
    secret_value: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SecretWrite<'a> {
    workspace_id: &'a str,
    environment: &'a str,
    secret_path: &'a str,
    /// Absent on delete, where the body carries only the address.
    #[serde(skip_serializing_if = "Option::is_none")]
    secret_value: Option<&'a str>,
}

// SPEC-3.33: redacts client_secret as the literal string "[REDACTED]";
// no logging call in this file ever includes the client secret or a
// bearer token value.
impl std::fmt::Debug for InfisicalClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InfisicalClient")
            .field("base_url", &self.base_url)
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn client_creation() {
        let client = InfisicalClient::new(
            "https://app.infisical.com",
            "test-client-id",
            "test-client-secret",
        )
        .await
        .unwrap();

        assert_eq!(client.base_url(), "https://app.infisical.com");
    }

    #[tokio::test]
    async fn client_strips_trailing_slash() {
        let client = InfisicalClient::new(
            "https://app.infisical.com/",
            "test-client-id",
            "test-client-secret",
        )
        .await
        .unwrap();

        assert_eq!(client.base_url(), "https://app.infisical.com");
    }

    #[test]
    fn token_validity() {
        let valid = AuthToken {
            access_token: "test".to_string(),
            expires_at: Instant::now() + Duration::from_secs(3600),
        };
        assert!(valid.is_valid());

        let expired = AuthToken {
            access_token: "test".to_string(),
            expires_at: Instant::now() - Duration::from_secs(1),
        };
        assert!(!expired.is_valid());

        // Within the 5-minute refresh margin: treated as not valid so we refresh early.
        let expiring_soon = AuthToken {
            access_token: "test".to_string(),
            expires_at: Instant::now() + Duration::from_secs(60),
        };
        assert!(!expiring_soon.is_valid());
    }

    #[test]
    fn debug_redacts_client_secret() {
        let format = format!(
            "{:?}",
            InfisicalClient {
                base_url: "https://test.com".to_string(),
                client_id: "id".to_string(),
                client_secret: "super-secret".to_string(),
                http: Client::new(),
                token: Arc::new(RwLock::new(None)),
            }
        );
        assert!(format.contains("[REDACTED]"));
        assert!(!format.contains("super-secret"));
    }
}
