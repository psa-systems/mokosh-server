//! Error handling for Mokosh Server
//!
//! Provides a unified error type that works across server and client.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// Result type alias for application errors
pub type AppResult<T> = Result<T, AppError>;

/// Application error types
#[derive(Error, Debug, Clone, Serialize, Deserialize)]
pub enum AppError {
    /// Authentication error - user not logged in
    #[error("Authentication required")]
    Unauthorized,

    /// Authorization error - user doesn't have permission.
    /// The call site writes the whole sentence: the variant adds no copy, so a
    /// site passing "Access denied" cannot render "Access denied: Access
    /// denied".
    #[error("{0}")]
    Forbidden(String),

    /// Resource not found
    #[error("{0} not found")]
    NotFound(String),

    /// Validation error with field-level details
    #[error("Validation failed: {message}")]
    Validation {
        message: String,
        errors: Vec<FieldError>,
    },

    /// A rejected query parameter: the field-level body of [`Validation`],
    /// served at 400. A query parameter the client cannot spell
    /// correctly is a malformed request, not a well-formed one carrying an
    /// unacceptable value, and these sites answered 400 before they were given
    /// the structured shape, so the status stays where it was and only the body
    /// changes.
    ///
    /// [`Validation`]: AppError::Validation
    #[error("{message}")]
    QueryError {
        message: String,
        errors: Vec<FieldError>,
    },

    /// State conflict, of which a duplicate is only one kind. The call site
    /// writes the whole sentence: the old " already exists" suffix
    /// doubled itself on the sites that said it and contradicted the majority
    /// that report something else entirely.
    #[error("{0}")]
    Conflict(String),

    /// A contact create collided with an existing non-portal row under
    /// the same Company. Separate variant so the 409 envelope can carry
    /// the existing contact's id, letting the SPA offer "Open existing"
    /// instead of trapping the operator at the create screen.
    #[error("A contact with these details already exists.")]
    DuplicateContact { existing_contact_id: Uuid },

    /// Bad request with message. `code` is the machine half of the envelope,
    /// so the message carries no "Bad request:" protocol prefix.
    #[error("{0}")]
    BadRequest(String),

    /// Resource is gone - the target existed but is no longer usable
    /// (e.g. a one-time token that was already redeemed). 410 Gone.
    #[error("{0}")]
    Gone(String),

    /// The authenticated principal's user row is soft-deleted (Bunyip
    /// account_deleted webhook has tombstoned them). 410 Gone with the
    /// distinct code `ACCOUNT_DELETED` so the SPA can catch it in its
    /// shared fetch layer and render a terminal "your account has been
    /// deleted" modal instead of degrading to the generic offline banner
    /// on repeated 401s.
    #[error("Account has been deleted.")]
    AccountDeleted,

    /// A Bearer credential was presented and rejected because it had
    /// expired. 401 with the distinct code `TOKEN_EXPIRED` so a
    /// client can tell "renew your token" apart from "you sent no
    /// credential" without string-matching the message. Only the auth
    /// extractors raise it; every other 401 stays `Unauthorized`.
    #[error("Your session has expired.")]
    TokenExpired,

    /// Rate limit exceeded. `retry_after_seconds` carries the wait the
    /// limiter (or lockout window) already computed, when there is one;
    /// handlers on a rate-limited surface render it through
    /// [`rate_limited_response`] so the client gets `Retry-After` rather than
    /// the bare envelope.
    #[error("Rate limit exceeded. Please try again later.")]
    RateLimited { retry_after_seconds: Option<u64> },

    /// Database error
    #[error("Database error: {0}")]
    Database(String),

    /// External service error
    #[error("External service error: {service} - {message}")]
    ExternalService { service: String, message: String },

    /// Internal server error
    #[error("Internal error: {0}")]
    Internal(String),

    /// Configuration error
    #[error("Configuration error: {0}")]
    Configuration(String),

    /// Tenant-related errors (multi-tenant mode)
    #[error("Tenant error: {0}")]
    Tenant(String),

    /// File/attachment error
    #[error("File error: {0}")]
    File(String),

    /// Request body too large. 413 Payload Too Large; used by the
    /// Attachment upload surface to reject oversize blobs
    /// before they hit disk.
    #[error("Payload too large: {0}")]
    PayloadTooLarge(String),

    /// Email error
    #[error("Email error: {0}")]
    Email(String),

    /// Payment/billing error
    #[error("Payment error: {0}")]
    Payment(String),

    /// Integration error (RMM, etc.)
    #[error("Integration error: {0}")]
    Integration(String),
}

/// Field-level validation error
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FieldError {
    pub field: String,
    pub message: String,
    pub code: String,
}

impl FieldError {
    pub fn new(
        field: impl Into<String>,
        message: impl Into<String>,
        code: impl Into<String>,
    ) -> Self {
        Self {
            field: field.into(),
            message: message.into(),
            code: code.into(),
        }
    }
}

impl AppError {
    /// Create a validation error with field errors
    pub fn validation(message: impl Into<String>, errors: Vec<FieldError>) -> Self {
        Self::Validation {
            message: message.into(),
            errors,
        }
    }

    /// Create a rate-limit refusal. The only constructor of this variant
    ///: every call site names its wait through here rather than
    /// spelling `Self::RateLimited { .. }` itself, so `rg 'AppError::RateLimited'`
    /// finds nothing outside this file.
    pub fn rate_limited(retry_after_seconds: Option<u64>) -> Self {
        Self::RateLimited {
            retry_after_seconds,
        }
    }

    /// The wait a rate-limit refusal carries, when it is one and the wait is
    /// known. `None` for every other error, so a caller that wants to fall
    /// back to a custom message on a known wait (and propagate anything
    /// else unchanged) can match on this instead of the variant itself.
    pub fn known_retry_after(&self) -> Option<u64> {
        match self {
            Self::RateLimited {
                retry_after_seconds,
            } => *retry_after_seconds,
            _ => None,
        }
    }

    /// Create a validation error for a single field.
    ///
    /// # Message convention
    ///
    /// `field` and `message` are served as separate keys in the structured
    /// field-error body (`{"field": ..., "message": ..., "code": ...}`), never
    /// concatenated server-side into one sentence, so `message` has to read on
    /// its own. Called from 45+ sites with no shared wording before this, so a
    /// new call site follows these rules rather than inventing another shape:
    ///
    /// - starts with a lowercase letter and carries no trailing period (matches
    ///   the majority of existing call sites; a handful of older ones that
    ///   still read like sentences are pre-existing debt, not a second style)
    /// - never repeats `field`'s value verbatim in the message: the caller
    ///   already supplies it structurally, so restating it (e.g. `` "`name` is
    ///   required" `` for field `"name"`) is redundant rather than clearer
    /// - interpolates any value with `{}` (Display), never `{:?}` (Debug),
    ///   because the message is client-facing text and Debug output can carry
    ///   stray quoting or brace noise a customer should not see (CF-6)
    /// - reaches for [`AppError::validation_required`] or
    ///   [`AppError::validation_must_be`] before writing a bespoke sentence,
    ///   when the shape matches one of those templates
    // SPEC-4.1019: 422 with a fixed message and one FieldError of code invalid; query_error is the
    // 400 form.
    pub fn validation_field(field: impl Into<String>, message: impl Into<String>) -> Self {
        // The `Validation` Display prefixes "Validation failed: ", so this
        // message must not repeat that phrase.
        Self::Validation {
            message: "one or more fields are invalid".to_string(),
            errors: vec![FieldError::new(field, message, "invalid")],
        }
    }

    /// Reject a query parameter, with the same message convention and the same
    /// `{"field", "message", "code"}` body as [`validation_field`], at 400
    /// rather than 422.
    ///
    /// [`validation_field`]: AppError::validation_field
    pub fn query_error(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self::QueryError {
            message: "one or more query parameters are invalid".to_string(),
            errors: vec![FieldError::new(field, message, "invalid")],
        }
    }

    /// A query parameter with no value at all, the [`query_error`] twin of
    /// [`validation_required`].
    ///
    /// [`query_error`]: AppError::query_error
    /// [`validation_required`]: AppError::validation_required
    pub fn query_required(field: impl Into<String>) -> Self {
        Self::query_error(field, "is required")
    }

    /// A field with no value at all. Template for the [`validation_field`]
    /// convention's "is required" shape.
    ///
    /// [`validation_field`]: AppError::validation_field
    pub fn validation_required(field: impl Into<String>) -> Self {
        Self::validation_field(field, "is required")
    }

    /// A field whose value must equal `expected`. Template for the
    /// [`validation_field`] convention's "must be X" shape.
    ///
    /// [`validation_field`]: AppError::validation_field
    pub fn validation_must_be(field: impl Into<String>, expected: impl std::fmt::Display) -> Self {
        Self::validation_field(field, format!("must be {expected}"))
    }

    /// Create a not found error
    pub fn not_found(resource: impl Into<String>) -> Self {
        Self::NotFound(resource.into())
    }

    /// Create a forbidden error
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::Forbidden(message.into())
    }

    /// Create a conflict error
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::Conflict(message.into())
    }

    /// Create an internal error
    pub fn internal(message: impl Into<String>) -> Self {
        Self::Internal(message.into())
    }

    /// Create a database error
    pub fn database(message: impl Into<String>) -> Self {
        Self::Database(message.into())
    }

    /// Create an external service error
    pub fn external_service(service: impl Into<String>, message: impl Into<String>) -> Self {
        Self::ExternalService {
            service: service.into(),
            message: message.into(),
        }
    }

    /// Get the HTTP status code for this error
    // SPEC-4.53: one fixed HTTP status per variant.
    pub fn status_code(&self) -> u16 {
        match self {
            Self::Unauthorized => 401,
            Self::Forbidden(_) => 403,
            Self::NotFound(_) => 404,
            Self::Validation { .. } => 422,
            Self::QueryError { .. } => 400,
            Self::Conflict(_) => 409,
            Self::DuplicateContact { .. } => 409,
            Self::BadRequest(_) => 400,
            Self::Gone(_) => 410,
            // SPEC-2.92
            Self::AccountDeleted => 410,
            Self::TokenExpired => 401,
            Self::RateLimited { .. } => 429,
            Self::Database(_) => 500,
            Self::ExternalService { .. } => 502,
            Self::Internal(_) => 500,
            Self::Configuration(_) => 500,
            Self::Tenant(_) => 400,
            Self::File(_) => 400,
            Self::Email(_) => 500,
            Self::Payment(_) => 402,
            Self::Integration(_) => 502,
            Self::PayloadTooLarge(_) => 413,
        }
    }

    /// Get the error code for API responses
    // SPEC-4.53: one fixed machine code per variant.
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::Unauthorized => "UNAUTHORIZED",
            Self::Forbidden(_) => "FORBIDDEN",
            Self::NotFound(_) => "NOT_FOUND",
            Self::Validation { .. } => "VALIDATION_ERROR",
            // The code these sites already answered with, so only the body gains
            // `errors[]`; a new code would be a second contract change.
            Self::QueryError { .. } => "BAD_REQUEST",
            Self::Conflict(_) => "CONFLICT",
            Self::DuplicateContact { .. } => "DUPLICATE_CONTACT",
            Self::BadRequest(_) => "BAD_REQUEST",
            Self::Gone(_) => "GONE",
            Self::AccountDeleted => "ACCOUNT_DELETED",
            Self::TokenExpired => "TOKEN_EXPIRED",
            Self::RateLimited { .. } => "RATE_LIMITED",
            Self::Database(_) => "DATABASE_ERROR",
            Self::ExternalService { .. } => "EXTERNAL_SERVICE_ERROR",
            Self::Internal(_) => "INTERNAL_ERROR",
            Self::Configuration(_) => "CONFIGURATION_ERROR",
            Self::Tenant(_) => "TENANT_ERROR",
            Self::File(_) => "FILE_ERROR",
            Self::Email(_) => "EMAIL_ERROR",
            Self::Payment(_) => "PAYMENT_ERROR",
            Self::Integration(_) => "INTEGRATION_ERROR",
            Self::PayloadTooLarge(_) => "PAYLOAD_TOO_LARGE",
        }
    }
}

/// API error response format
#[derive(Debug, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub error: ErrorDetail,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ErrorDetail {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<FieldError>>,
    /// Set only when the server already resolved the row the caller
    /// would have landed on, so the SPA can offer "Open existing"
    /// without re-querying. Populated by `AppError::DuplicateContact`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_contact_id: Option<Uuid>,
}

// SPEC-4.54: Database and Internal always render a fixed generic message;
// errors[] only on Validation/QueryError.
impl From<AppError> for ErrorResponse {
    fn from(error: AppError) -> Self {
        let errors = match &error {
            AppError::Validation { errors, .. } | AppError::QueryError { errors, .. } => {
                Some(errors.clone())
            }
            _ => None,
        };
        let existing_contact_id = match &error {
            AppError::DuplicateContact {
                existing_contact_id,
            } => Some(*existing_contact_id),
            _ => None,
        };

        // The `AppError::Database` variant carries the raw sqlx cause on it so
        // panics and logs name what broke; the wire body stays generic so no
        // constraint / table / column names leak. `AppError::Internal` is the
        // catch-all for "should not normally happen" and every call site
        // (storage faults included) passes it a raw diagnostic string on the
        // assumption that it never reaches an HTTP client; scrub it here the
        // same way, logging the full text server-side first so the
        // diagnostic is not lost, only kept off the wire.
        let message = match &error {
            AppError::Database(_) => "Database operation failed".to_string(),
            AppError::Internal(msg) => {
                tracing::error!(error = %msg, "internal error (scrubbed from response)");
                "Internal error".to_string()
            }
            _ => error.to_string(),
        };

        Self {
            error: ErrorDetail {
                code: error.error_code().to_string(),
                message,
                errors,
                existing_contact_id,
            },
        }
    }
}

// Server-side conversions
#[cfg(feature = "server")]
pub use server_impl::{normalize_error_envelope, rate_limited_response};

#[cfg(feature = "server")]
mod server_impl {
    use super::*;
    use axum::http::{header, HeaderValue, StatusCode};
    use axum::response::{IntoResponse, Response};
    use axum::Json;

    /// Build the 429 every rate-limited handler returns: a `rate_limited`
    /// JSON body plus a `Retry-After` header and a `no-store` cache
    /// directive. `retry_after` is the wait in seconds the limiter (or
    /// lockout window) computed.
    ///
    /// The single definition. It lives beside the envelope it emits
    /// so route files import it instead of hand-rolling a fourth variant of
    /// the same thirteen lines.
    // SPEC-4.1015: 429 with Retry-After, no-store and a flat {error, message, retry_after_seconds}
    // body.
    pub fn rate_limited_response(retry_after: u64, message: &str) -> Response {
        let mut resp = (
            // SPEC-2.90
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({
                "error": "rate_limited",
                "message": message,
                "retry_after_seconds": retry_after,
            })),
        )
            .into_response();
        let h = resp.headers_mut();
        if let Ok(v) = HeaderValue::from_str(&retry_after.to_string()) {
            h.insert(header::RETRY_AFTER, v);
        }
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        resp
    }

    /// A `RateLimited` refusal with no computed wait falls back to this many
    /// seconds, so the field is never missing even from a caller that
    /// genuinely does not know when the window lifts.
    const DEFAULT_RATE_LIMIT_RETRY_AFTER_SECONDS: u64 = 60;

    // SPEC-4.55: every RateLimited value renders through rate_limited_response.
    impl IntoResponse for AppError {
        fn into_response(self) -> Response {
            // Every `RateLimited` error renders through
            // `rate_limited_response`, however it was constructed, so a
            // bypass that returns one straight out of an `AppResult` handler
            // (via `?`) still carries `retry_after_seconds`, the
            // `Retry-After` header and `Cache-Control: no-store`.
            if let AppError::RateLimited {
                retry_after_seconds,
            } = &self
            {
                let retry_after =
                    // SPEC-2.91
                    retry_after_seconds.unwrap_or(DEFAULT_RATE_LIMIT_RETRY_AFTER_SECONDS);
                return rate_limited_response(retry_after, &self.to_string());
            }

            let status = StatusCode::from_u16(self.status_code())
                .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);

            let body = ErrorResponse::from(self);

            (status, Json(body)).into_response()
        }
    }

    /// Map an extractor-rejection status to the canonical `{error:{code,message}}`
    /// envelope. The original rejection body (raw axum/serde plaintext) is
    /// discarded so internal serde detail, field names, and line/column offsets
    /// never leak.
    // SPEC-4.1017: fixed code and message for 400/415/413/411/422/405; other 4xx is BAD_REQUEST.
    fn envelope_for_rejection(status: StatusCode) -> ErrorResponse {
        let (code, message) = match status {
            StatusCode::BAD_REQUEST => (
                "BAD_REQUEST",
                "The request was malformed or could not be read.",
            ),
            StatusCode::UNSUPPORTED_MEDIA_TYPE => (
                "UNSUPPORTED_MEDIA_TYPE",
                "Content-Type must be application/json.",
            ),
            StatusCode::PAYLOAD_TOO_LARGE => {
                ("PAYLOAD_TOO_LARGE", "The request body is too large.")
            }
            StatusCode::LENGTH_REQUIRED => {
                ("LENGTH_REQUIRED", "A Content-Length header is required.")
            }
            // axum returns 422 when a JSON body fails to deserialize into the
            // target type (missing field, wrong type, unknown enum variant).
            StatusCode::UNPROCESSABLE_ENTITY => (
                "BAD_REQUEST",
                "The request body did not match the expected format.",
            ),
            StatusCode::METHOD_NOT_ALLOWED => (
                "METHOD_NOT_ALLOWED",
                "This method is not allowed for this resource.",
            ),
            _ => ("BAD_REQUEST", "The request could not be processed."),
        };
        ErrorResponse {
            error: ErrorDetail {
                code: code.to_string(),
                message: message.to_string(),
                errors: None,
                existing_contact_id: None,
            },
        }
    }

    /// Axum middleware that rewrites raw extractor-rejection responses (which
    /// arrive as `text/plain`) into the standard JSON error envelope so every
    /// 4xx the API surface emits shares the `{error:{code,message}}` shape and
    /// no raw "Failed to deserialize the JSON body..." plaintext is ever
    /// returned to a client. Responses that are already JSON (every
    /// `AppError`, including structured validation errors) pass through
    /// untouched.
    // SPEC-4.56: rewrite a non-JSON 4xx into the canonical envelope; leave all else unchanged.
    pub async fn normalize_error_envelope(
        request: axum::extract::Request,
        next: axum::middleware::Next,
    ) -> Response {
        let response = next.run(request).await;
        let status = response.status();
        // SPEC-2.87
        if !status.is_client_error() {
            return response;
        }
        let is_json = response
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(|value| value.starts_with("application/json"))
            .unwrap_or(false);
        if is_json {
            return response;
        }
        // SPEC-2.86
        // Non-JSON 4xx: an extractor rejection (or similar) leaked
        // through. Replace it with the canonical envelope but preserve
        // extractor-set headers (WWW-Authenticate on 401, Allow on 405,
        // Retry-After on 429); drop Content-Type / Content-Length since
        // the body is being replaced.
        let (mut parts, _body) = response.into_parts();
        parts.headers.remove(axum::http::header::CONTENT_TYPE);
        parts.headers.remove(axum::http::header::CONTENT_LENGTH);
        let mut rebuilt = (status, Json(envelope_for_rejection(status))).into_response();
        for (name, value) in parts.headers.iter() {
            rebuilt.headers_mut().insert(name.clone(), value.clone());
        }
        rebuilt
    }

    // SPEC-4.57: RowNotFound -> NotFound; 23505 -> Conflict; else Database, logged at error.
    impl From<sqlx::Error> for AppError {
        fn from(err: sqlx::Error) -> Self {
            match err {
                sqlx::Error::RowNotFound => Self::NotFound("Record".to_string()),
                sqlx::Error::Database(db_err) => {
                    // Check for unique constraint violations. Deliberate
                    // suppression (`docs/invariants/error-visibility.md`
                    // section 4): a 23505 is the caller re-sending a row
                    // that already exists, which the 409 states in full, so
                    // it is logged at `debug` and not `error`. Every other
                    // code is a real fault.
                    if let Some(code) = db_err.code() {
                        if code == "23505" {
                            tracing::debug!("Unique violation: {:?}", db_err);
                            return Self::Conflict("That record already exists".to_string());
                        }
                    }
                    // The client always sees the generic message via
                    // `ErrorResponse::from`; the raw Postgres cause rides
                    // along on the variant so a panicking test's `.expect()`
                    // and the log line both name what actually broke.
                    tracing::error!("Database error: {:?}", db_err);
                    Self::Database(format!("Database operation failed: {db_err:?}"))
                }
                _ => {
                    tracing::error!("Database error: {:?}", err);
                    Self::Database(format!("Database operation failed: {err:?}"))
                }
            }
        }
    }

    // SPEC-4.1016: non-sqlx From mappings: JWT->Unauthorized, Argon2->Internal, mail->Email,
    // reqwest->ExternalService.
    impl From<jsonwebtoken::errors::Error> for AppError {
        fn from(err: jsonwebtoken::errors::Error) -> Self {
            tracing::warn!("JWT error: {:?}", err);
            Self::Unauthorized
        }
    }

    impl From<argon2::password_hash::Error> for AppError {
        fn from(err: argon2::password_hash::Error) -> Self {
            tracing::error!("Password hash error: {:?}", err);
            Self::Internal("Password operation failed".to_string())
        }
    }

    impl From<lettre::error::Error> for AppError {
        fn from(err: lettre::error::Error) -> Self {
            tracing::error!("Email error: {:?}", err);
            Self::Email(format!("Failed to send email: {}", err))
        }
    }

    impl From<lettre::transport::smtp::Error> for AppError {
        fn from(err: lettre::transport::smtp::Error) -> Self {
            tracing::error!("SMTP error: {:?}", err);
            Self::Email(format!("SMTP error: {}", err))
        }
    }

    impl From<reqwest::Error> for AppError {
        fn from(err: reqwest::Error) -> Self {
            tracing::error!("HTTP client error: {:?}", err);
            Self::ExternalService {
                service: "HTTP".to_string(),
                message: err.to_string(),
            }
        }
    }
}

/// Render a `serde_json::Value` constraint bound (min/max/equal) as a plain
/// number string. `validator` stores these params as JSON numbers (often
/// `f64`), so an integer bound like `255` would otherwise print as `255.0`.
fn format_bound(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(u) = n.as_u64() {
                u.to_string()
            } else if let Some(f) = n.as_f64() {
                if f.fract() == 0.0 {
                    (f as i64).to_string()
                } else {
                    f.to_string()
                }
            } else {
                n.to_string()
            }
        }
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Build a human-readable message for a single `validator` field error.
///
/// `validator` leaves `message` as `None` unless the field carries an explicit
/// `message = "..."` attribute, which is why the raw conversion previously
/// emitted an empty per-field `message`. When no explicit message is
/// present we synthesise one from the failing constraint's code and params so
/// the response states what was wrong and includes the constraint bound (e.g.
/// the max length).
// SPEC-4.1018: wording for built-in validator codes; unknown code reads failed the '{code}'
// validation.
fn humanize_field_error(error: &validator::ValidationError) -> String {
    if let Some(message) = &error.message {
        return message.to_string();
    }

    let bound = |key: &str| error.params.get(key).map(format_bound);
    let (min, max, equal) = (bound("min"), bound("max"), bound("equal"));

    match error.code.as_ref() {
        "length" => match (equal, min, max) {
            (Some(equal), _, _) => format!("must be exactly {equal} characters"),
            (_, Some(min), Some(max)) => {
                format!("must be between {min} and {max} characters")
            }
            (_, Some(min), None) => format!("must be at least {min} characters"),
            (_, None, Some(max)) => format!("must be at most {max} characters"),
            _ => "has an invalid length".to_string(),
        },
        "range" => match (min, max) {
            (Some(min), Some(max)) => format!("must be between {min} and {max}"),
            (Some(min), None) => format!("must be at least {min}"),
            (None, Some(max)) => format!("must be at most {max}"),
            _ => "is out of range".to_string(),
        },
        "email" => "must be a valid email address".to_string(),
        "url" => "must be a valid URL".to_string(),
        "required" | "required_nested" => "is required".to_string(),
        "must_match" => "does not match the expected value".to_string(),
        "contains" => "is missing required content".to_string(),
        "does_not_contain" => "contains a disallowed value".to_string(),
        "regex" => "is not in the expected format".to_string(),
        "credit_card" => "must be a valid credit card number".to_string(),
        "phone" => "must be a valid phone number".to_string(),
        "non_control_character" => "must not contain control characters".to_string(),
        other => format!("failed the '{other}' validation"),
    }
}

/// Extract the form field a schema-level (cross-field) validation error should
/// attach to, if the rule recorded one via `validation::cross_field_error`.
///
/// validator-crate keys schema rules under the `__all__` bucket; this lets the
/// conversion re-key the error onto the named field so the client can render it
/// inline. Returns `None` for ordinary single-field errors, which are
/// already keyed on their field.
fn cross_field_target(error: &validator::ValidationError) -> Option<String> {
    error
        .params
        .get(crate::utils::validation::CROSS_FIELD_TARGET_PARAM)
        .and_then(|value| value.as_str())
        .map(str::to_string)
}

// SPEC-4.58: flatten nested errors to dotted paths, re-key cross-field targets, humanize messages.
impl From<validator::ValidationErrors> for AppError {
    fn from(errors: validator::ValidationErrors) -> Self {
        let mut field_errors = Vec::new();
        flatten_validation_errors(&errors, "", &mut field_errors);

        // The `Validation` Display already prefixes "Validation failed: ", so
        // the message here must not repeat it (the old "Validation
        // failed" value produced "Validation failed: Validation failed").
        Self::Validation {
            message: "one or more fields are invalid".to_string(),
            errors: field_errors,
        }
    }
}

/// Recursively flatten a `validator::ValidationErrors` tree into a flat list of
/// `FieldError`s. Nested struct/list errors produced by `#[validate(nested)]`
/// land under `ValidationErrorsKind::Struct` / `::List`, which the old top-level
/// `field_errors()` flatten silently dropped, so a 422 for a bad nested field
/// (e.g. `address.country`) arrived with an empty `errors[]`. Each
/// child field path is prefixed with the dotted (and `[index]`-suffixed for
/// list elements) path accumulated in `prefix` so clients can map the error to
/// the offending input. `prefix` is "" at the root.
fn flatten_validation_errors(
    errors: &validator::ValidationErrors,
    prefix: &str,
    out: &mut Vec<FieldError>,
) {
    for (field, kind) in errors.errors() {
        match kind {
            validator::ValidationErrorsKind::Field(errs) => {
                for e in errs {
                    // Schema-level (cross-field) rules are keyed under
                    // validator-crate's `__all__` bucket, which the client
                    // cannot bind to a form field. When the rule recorded a
                    // target field (see `validation::cross_field_error`),
                    // re-key the error onto that field so the form renders it
                    // inline instead of as a generic banner.
                    let target = cross_field_target(e).unwrap_or_else(|| field.to_string());
                    let path = join_field_path(prefix, &target);
                    out.push(FieldError::new(
                        path,
                        humanize_field_error(e),
                        e.code.to_string(),
                    ));
                }
            }
            validator::ValidationErrorsKind::Struct(nested) => {
                let path = join_field_path(prefix, field);
                flatten_validation_errors(nested, &path, out);
            }
            validator::ValidationErrorsKind::List(items) => {
                let base = join_field_path(prefix, field);
                for (index, nested) in items {
                    let path = format!("{base}[{index}]");
                    flatten_validation_errors(nested, &path, out);
                }
            }
        }
    }
}

/// Join a dotted field path. Returns `field` unchanged at the root (empty
/// `prefix`), otherwise `prefix.field`.
fn join_field_path(prefix: &str, field: &str) -> String {
    if prefix.is_empty() {
        field.to_string()
    } else {
        format!("{prefix}.{field}")
    }
}

impl From<serde_json::Error> for AppError {
    fn from(err: serde_json::Error) -> Self {
        Self::BadRequest(format!("JSON error: {}", err))
    }
}

impl From<std::io::Error> for AppError {
    fn from(err: std::io::Error) -> Self {
        Self::File(err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_app_error_status_codes() {
        assert_eq!(AppError::Unauthorized.status_code(), 401);
        assert_eq!(AppError::Forbidden("test".to_string()).status_code(), 403);
        assert_eq!(AppError::NotFound("test".to_string()).status_code(), 404);
        assert_eq!(
            AppError::Validation {
                message: "test".to_string(),
                errors: vec![]
            }
            .status_code(),
            422
        );
        assert_eq!(AppError::Conflict("test".to_string()).status_code(), 409);
        assert_eq!(AppError::BadRequest("test".to_string()).status_code(), 400);
        assert_eq!(
            AppError::RateLimited {
                retry_after_seconds: None
            }
            .status_code(),
            429
        );
        assert_eq!(AppError::Payment("test".to_string()).status_code(), 402);
        assert_eq!(AppError::AccountDeleted.status_code(), 410);
        // RFC 6750 puts an expired bearer at 401, not 403.
        assert_eq!(AppError::TokenExpired.status_code(), 401);
    }

    #[test]
    fn test_app_error_codes() {
        assert_eq!(AppError::Unauthorized.error_code(), "UNAUTHORIZED");
        assert_eq!(
            AppError::Forbidden("test".to_string()).error_code(),
            "FORBIDDEN"
        );
        assert_eq!(
            AppError::NotFound("test".to_string()).error_code(),
            "NOT_FOUND"
        );
        assert_eq!(
            AppError::RateLimited {
                retry_after_seconds: Some(42)
            }
            .error_code(),
            "RATE_LIMITED"
        );
        assert_eq!(AppError::AccountDeleted.error_code(), "ACCOUNT_DELETED");
        // The stable machine-readable code the SPA branches on.
        assert_eq!(AppError::TokenExpired.error_code(), "TOKEN_EXPIRED");
        assert_eq!(
            AppError::TokenExpired.to_string(),
            "Your session has expired."
        );
    }

    /// The RFC 6750 challenge is attached by the auth extractors'
    /// `AuthRejection`, never by `AppError` itself. The webhook HMAC gates
    /// (`bunyip_webhook.rs`, `billing/webhook.rs`) and the portal password
    /// checks (`portal/service.rs`) return `AppError::Unauthorized` straight
    /// out of an `AppResult` handler, so this is the exact response they
    /// render: a plain `UNAUTHORIZED` envelope with no `WWW-Authenticate`.
    #[cfg(feature = "server")]
    #[tokio::test]
    async fn unauthorized_response_carries_no_bearer_challenge() {
        use axum::response::IntoResponse;

        for error in [AppError::Unauthorized, AppError::TokenExpired] {
            let response = error.into_response();
            assert_eq!(response.status(), 401);
            assert!(
                response.headers().get("www-authenticate").is_none(),
                "AppError must not attach a bearer challenge on its own"
            );
        }
    }

    /// The contract every rate-limited surface now shares. The body
    /// shape is pinned field by field because four call sites already ship it
    /// and a client parses `retry_after_seconds`.
    #[cfg(feature = "server")]
    #[tokio::test]
    async fn rate_limited_response_carries_the_wait() {
        let response = rate_limited_response(37, "Too many requests, please try again shortly");
        assert_eq!(response.status(), 429);
        assert_eq!(
            response
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok()),
            Some("37"),
            "the computed wait reaches the client as a header"
        );
        assert_eq!(
            response
                .headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("no-store"),
            "a refusal must never be cached"
        );

        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .expect("read the 429 body");
        let body: serde_json::Value = serde_json::from_slice(&bytes).expect("429 body is JSON");
        assert_eq!(body["error"], "rate_limited");
        assert_eq!(
            body["message"],
            "Too many requests, please try again shortly"
        );
        assert_eq!(body["retry_after_seconds"], 37);
    }

    /// A bare `AppError::RateLimited` returned through `?` (no
    /// explicit `rate_limited_response` call at the site) still renders the
    /// exact same shape, so a bypass site cannot ship a 429 missing
    /// `retry_after_seconds` or the `Retry-After` header ever again.
    #[cfg(feature = "server")]
    #[tokio::test]
    async fn a_bare_rate_limited_error_still_renders_through_the_helper() {
        use axum::response::IntoResponse;

        let response = AppError::rate_limited(Some(42)).into_response();
        assert_eq!(response.status(), 429);
        assert_eq!(
            response
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok()),
            Some("42")
        );
        assert_eq!(
            response
                .headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .expect("read the 429 body");
        let body: serde_json::Value = serde_json::from_slice(&bytes).expect("429 body is JSON");
        assert_eq!(body["error"], "rate_limited");
        assert_eq!(body["retry_after_seconds"], 42);

        // No known wait: falls back to the default rather than omitting the
        // field or reporting a bogus zero-second wait.
        let response = AppError::rate_limited(None).into_response();
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .expect("read the 429 body");
        let body: serde_json::Value = serde_json::from_slice(&bytes).expect("429 body is JSON");
        assert_eq!(body["retry_after_seconds"], 60);
    }

    #[test]
    fn test_field_error_creation() {
        let error = FieldError::new("email", "Invalid email", "invalid_email");
        assert_eq!(error.field, "email");
        assert_eq!(error.message, "Invalid email");
        assert_eq!(error.code, "invalid_email");
    }

    #[test]
    fn test_validation_error_creation() {
        let error = AppError::validation(
            "Form validation failed",
            vec![FieldError::new("email", "Required", "required")],
        );

        match error {
            AppError::Validation { message, errors } => {
                assert_eq!(message, "Form validation failed");
                assert_eq!(errors.len(), 1);
                assert_eq!(errors[0].field, "email");
            }
            _ => panic!("Expected Validation error"),
        }
    }

    #[test]
    fn test_validation_field_error() {
        let error = AppError::validation_field("username", "Username is required");

        match error {
            AppError::Validation { message, errors } => {
                // No longer the literal "Validation failed": the Display impl
                // prefixes that phrase, so storing it here doubled it.
                assert_eq!(message, "one or more fields are invalid");
                assert_eq!(errors.len(), 1);
                assert_eq!(errors[0].field, "username");
                assert_eq!(errors[0].message, "Username is required");
            }
            _ => panic!("Expected Validation error"),
        }
    }

    #[test]
    fn test_validation_message_not_doubled() {
        // The top-level message must not read "Validation failed:
        // Validation failed".
        let error = AppError::validation_field("username", "Username is required");
        assert_eq!(
            error.to_string(),
            "Validation failed: one or more fields are invalid"
        );
    }

    #[test]
    fn test_humanize_length_includes_bound() {
        // A `length(max = 255)` failure with no explicit message must
        // produce a non-empty, human-readable message that names the bound.
        let mut err = validator::ValidationError::new("length");
        err.add_param("max".into(), &255u64);
        let message = humanize_field_error(&err);
        assert!(message.contains("255"), "message was {message:?}");
        assert!(message.contains("at most"), "message was {message:?}");
        assert!(!message.is_empty());
    }

    #[test]
    fn test_humanize_respects_explicit_message() {
        let mut err = validator::ValidationError::new("length");
        err.message = Some("Name is too long".into());
        assert_eq!(humanize_field_error(&err), "Name is too long");
    }

    #[test]
    fn test_validation_errors_conversion_populates_messages() {
        // Round-trip a real `validator` failure (length max on `name`) and
        // confirm the per-field message is non-empty.
        use validator::Validate;

        #[derive(Validate)]
        struct Demo {
            #[validate(length(max = 3))]
            name: String,
        }

        let errs = Demo {
            name: "too long".to_string(),
        }
        .validate()
        .unwrap_err();

        let app_error = AppError::from(errs);
        match app_error {
            AppError::Validation { message, errors } => {
                assert_eq!(message, "one or more fields are invalid");
                assert_eq!(errors.len(), 1);
                assert_eq!(errors[0].field, "name");
                assert_eq!(errors[0].code, "length");
                assert!(!errors[0].message.is_empty(), "per-field message was empty");
                assert!(
                    errors[0].message.contains('3'),
                    "bound missing: {:?}",
                    errors[0].message
                );
            }
            other => panic!("Expected Validation error, got {other:?}"),
        }
    }

    #[test]
    fn test_cross_field_error_rekeyed_to_named_field() {
        // A schema-level rule built via `cross_field_error` lands in
        // validator-crate's `__all__` bucket, but the conversion must re-key
        // it onto the named field so the client can render it inline.
        use validator::Validate;

        fn check_range(req: &Demo) -> Result<(), validator::ValidationError> {
            if req.end < req.start {
                return Err(crate::utils::validation::cross_field_error(
                    "invalid_date_range",
                    "end",
                    "end must be on or after start",
                ));
            }
            Ok(())
        }

        #[derive(Validate)]
        #[validate(schema(function = check_range))]
        struct Demo {
            start: i32,
            end: i32,
        }

        let errs = Demo { start: 5, end: 1 }.validate().unwrap_err();
        // Sanity: validator keyed it under `__all__`, not the target field.
        assert!(errs.field_errors().contains_key("__all__"));

        match AppError::from(errs) {
            AppError::Validation { errors, .. } => {
                assert_eq!(errors.len(), 1);
                // Re-keyed onto the named field, not left as `__all__`.
                assert_eq!(errors[0].field, "end");
                assert_eq!(errors[0].code, "invalid_date_range");
                assert_eq!(errors[0].message, "end must be on or after start");
            }
            other => panic!("Expected Validation error, got {other:?}"),
        }
    }

    #[test]
    fn test_single_field_error_not_rekeyed() {
        // A plain single-field error has no target param and must keep its own
        // field key (no regression on the phone-validator pattern).
        use validator::Validate;

        #[derive(Validate)]
        struct Demo {
            #[validate(length(max = 3))]
            name: String,
        }

        let errs = Demo {
            name: "too long".to_string(),
        }
        .validate()
        .unwrap_err();

        match AppError::from(errs) {
            AppError::Validation { errors, .. } => {
                assert_eq!(errors.len(), 1);
                assert_eq!(errors[0].field, "name");
            }
            other => panic!("Expected Validation error, got {other:?}"),
        }
    }

    #[test]
    fn test_nested_validation_errors_surface_with_dotted_path() {
        // A `#[validate(nested)]` struct field lands under
        // `ValidationErrorsKind::Struct`, which the old top-level flatten
        // dropped (empty `errors[]`). The recursion must surface each offending
        // nested field with a dotted path, while a `#[validate(nested)]` list
        // field uses an `[index]`-suffixed path.
        use validator::Validate;

        #[derive(Validate)]
        struct Address {
            #[validate(length(max = 2))]
            country: String,
            #[validate(length(max = 5))]
            postal_code: String,
        }

        #[derive(Validate)]
        struct Company {
            #[validate(length(max = 3))]
            name: String,
            #[validate(nested)]
            address: Address,
            #[validate(nested)]
            sites: Vec<Address>,
        }

        let errs = Company {
            name: "ok".to_string(),
            address: Address {
                country: "USA".to_string(),
                postal_code: "way-too-long".to_string(),
            },
            sites: vec![Address {
                country: "ok".to_string(),
                postal_code: "also-too-long".to_string(),
            }],
        }
        .validate()
        .unwrap_err();

        match AppError::from(errs) {
            AppError::Validation { errors, .. } => {
                let fields: Vec<&str> = errors.iter().map(|e| e.field.as_str()).collect();
                assert!(
                    fields.contains(&"address.country"),
                    "missing dotted nested path: {fields:?}"
                );
                assert!(
                    fields.contains(&"address.postal_code"),
                    "missing dotted nested path: {fields:?}"
                );
                assert!(
                    fields.contains(&"sites[0].postal_code"),
                    "missing indexed list path: {fields:?}"
                );
                // Nested messages are populated, not empty.
                for e in &errors {
                    assert!(!e.message.is_empty(), "empty nested message: {:?}", e.field);
                }
            }
            other => panic!("Expected Validation error, got {other:?}"),
        }
    }

    #[test]
    fn test_format_bound_trims_trailing_zero() {
        let value = serde_json::json!(255.0);
        assert_eq!(format_bound(&value), "255");
    }

    /// A 404 names the thing a user would recognise ("KB article"),
    /// never the type or table behind it. The identifier shapes are an
    /// interior capital after a lowercase letter and an underscore; a single
    /// capitalised word ("Ticket") and an uppercased acronym ("SLA policy")
    /// are the canonical human form and must pass.
    fn is_identifier_shaped(noun: &str) -> bool {
        // A brand spells itself lowercase-then-uppercase ("iCloud",
        // "QuickBooks"), which is exactly the shape a camelCase identifier
        // has. Removed before the test rather than exempting the whole
        // message, so the heuristic still reads the rest of it.
        const BRANDS: &[&str] = &["iCloud", "QuickBooks"];
        let mut noun = noun.to_string();
        for brand in BRANDS {
            noun = noun.replace(brand, "");
        }
        noun.contains('_')
            || noun
                .chars()
                .zip(noun.chars().skip(1))
                .any(|(a, b)| a.is_lowercase() && b.is_uppercase())
    }

    /// The `not_found` template is `"{0} not found"`, so an
    /// argument that already ends in those words renders doubled
    /// ("object not found not found"). Case-insensitive because the
    /// template lowercases nothing and a caller might title-case it;
    /// trailing punctuation (periods, exclamation marks) is stripped
    /// before the suffix check so a literal like `"Saved view not found."`
    /// is caught too (PMS-1817).
    fn ends_with_not_found(noun: &str) -> bool {
        noun.trim_end()
            .trim_end_matches(|c: char| c == '.' || c == '!' || c == '?')
            .trim_end()
            .to_ascii_lowercase()
            .ends_with("not found")
    }

    /// Recursively collect every `.rs` file under `dir`.
    fn rust_sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("read source dir") {
            let path = entry.expect("read dir entry").path();
            if path.is_dir() {
                rust_sources(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                out.push(path);
            }
        }
    }

    /// Pull the string-literal argument of every `AppError::<variant>`
    /// construction out of `source`, with its 1-based line number. Call sites
    /// passing a variable are skipped: only a literal is checkable statically.
    fn variant_literals(source: &str, variant: &str) -> Vec<(usize, String)> {
        let marker = format!("{variant}(");
        let marker = marker.as_str();
        let bytes = source.as_bytes();
        let mut found = Vec::new();
        let mut search = 0usize;
        while let Some(offset) = source[search..].find(marker) {
            let mut i = search + offset + marker.len();
            search = i;
            let skip_space = |i: &mut usize| {
                while bytes.get(*i).is_some_and(|c| c.is_ascii_whitespace()) {
                    *i += 1;
                }
            };
            skip_space(&mut i);
            if source[i..].starts_with("format!(") {
                i += "format!(".len();
                skip_space(&mut i);
            }
            if bytes.get(i) != Some(&b'"') {
                continue;
            }
            i += 1;
            let start = i;
            while let Some(&c) = bytes.get(i) {
                match c {
                    b'\\' => i += 2,
                    b'"' => break,
                    _ => i += 1,
                }
            }
            found.push((
                source[..start].lines().count(),
                source[start..i].to_string(),
            ));
        }
        found
    }

    #[test]
    fn identifier_shape_detects_type_names_not_human_nouns() {
        for identifier in ["KbArticle", "RmmDeviceMapping", "block_hours", "timeOff"] {
            assert!(is_identifier_shaped(identifier), "{identifier:?}");
        }
        for noun in [
            "Ticket",
            "KB article",
            "SLA policy",
            "On-call schedule",
            "API key",
            "Report {other}",
            // A brand's own spelling, which is not an identifier
            // however much it looks like one.
            "iCloud Contacts connection",
        ] {
            assert!(!is_identifier_shaped(noun), "{noun:?}");
        }
    }

    /// The enforcement. Every literal handed to `AppError::NotFound`
    /// anywhere in the crate must be a human noun, so a new call site cannot
    /// reintroduce a type or table name in a user-facing 404. The second half
    /// bans a `Debug` placeholder, which quotes the interpolated value inside
    /// the sentence (`report "widgets" not found`).
    #[test]
    fn not_found_arguments_are_human_nouns() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        rust_sources(&src, &mut files);
        assert!(
            !files.is_empty(),
            "no sources found under {}",
            src.display()
        );

        let mut offenders = Vec::new();
        let mut debug_quoted = Vec::new();
        for file in files {
            let source = std::fs::read_to_string(&file).expect("read source file");
            for (line, literal) in variant_literals(&source, "NotFound") {
                let site = format!("{}:{line}: {literal:?}", file.display());
                if is_identifier_shaped(&literal) {
                    offenders.push(site.clone());
                }
                if literal.contains(":?}") {
                    debug_quoted.push(site);
                }
            }
        }
        assert!(
            debug_quoted.is_empty(),
            "AppError::NotFound must interpolate with Display, not Debug, so the \
             value is not quoted inside the message:\n{}",
            debug_quoted.join("\n")
        );
        assert!(
            offenders.is_empty(),
            "AppError::NotFound must name the thing a user would recognise \
             (\"KB article\"), not the type or table behind it:\n{}",
            offenders.join("\n")
        );
    }

    /// The enforcement for the doubled-suffix defect. The
    /// `not_found` template appends " not found" itself, so a call site
    /// (whether it constructs `AppError::NotFound(...)` directly or goes
    /// through the `AppError::not_found(...)` helper) must never pass an
    /// argument that already ends in those words, case-insensitive, or the
    /// rendered message doubles it.
    #[test]
    fn not_found_arguments_do_not_already_say_not_found() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        rust_sources(&src, &mut files);
        assert!(
            !files.is_empty(),
            "no sources found under {}",
            src.display()
        );

        let mut offenders = Vec::new();
        for file in files {
            let source = std::fs::read_to_string(&file).expect("read source file");
            for variant in ["NotFound", "not_found"] {
                for (line, literal) in variant_literals(&source, variant) {
                    if ends_with_not_found(&literal) {
                        offenders.push(format!("{}:{line}: {literal:?}", file.display()));
                    }
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "the not_found template already appends \" not found\"; a call site \
             must not pass an argument that ends with those words too:\n{}",
            offenders.join("\n")
        );
    }

    /// PMS-1817: `ends_with_not_found` has to catch a literal that ends in
    /// `not found` followed by trailing punctuation, which `trim_end()` alone
    /// does not strip. The two saved-view call sites passed `"Saved view not
    /// found."` (trailing period) and rendered the doubled message in prod
    /// because the un-punctuated suffix check saw `"found."`, not `"found"`.
    //
    // The inputs are stored in variables rather than passed as string literals
    // so the `not_found_arguments_do_not_already_say_not_found` scanner (which
    // greps this file for the exact pattern `not_found("...")`) does not
    // mistake them for real call sites and flag their contents on itself.
    #[test]
    fn ends_with_not_found_ignores_trailing_punctuation() {
        let positive: &[&str] = &[
            "Saved view not found",
            "Saved view not found.",
            "Saved view not found!",
            "Saved view not found?",
            "Saved view NOT FOUND.",
            "Saved view not found . ",
        ];
        for literal in positive {
            assert!(
                ends_with_not_found(literal),
                "expected to catch {literal:?}"
            );
        }
        let negative: &[&str] = &["Saved view", "not found yet"];
        for literal in negative {
            assert!(
                !ends_with_not_found(literal),
                "expected to allow {literal:?}"
            );
        }
    }

    /// Find every call to a `::<method>(` (the `::` excludes the method's
    /// own `fn` definition in this file, which is never preceded by `::`)
    /// and return its 1-based line number together with the byte offset of
    /// the call's opening `(`.
    fn find_calls(source: &str, method: &str) -> Vec<(usize, usize)> {
        let marker = format!("::{method}(");
        let mut out = Vec::new();
        let mut search = 0;
        while let Some(offset) = source[search..].find(marker.as_str()) {
            let marker_start = search + offset;
            let open_paren = marker_start + marker.len() - 1;
            let line = source[..marker_start].matches('\n').count() + 1;
            out.push((line, open_paren));
            search = open_paren + 1;
        }
        out
    }

    /// Split the top-level, comma-separated arguments of a call whose `(`
    /// sits at `open_paren`, honoring nesting (parens/brackets/braces) and
    /// string literals (with `\`-escapes) so a nested `format!(...)` or a
    /// comma inside a string never splits an argument early. Every skip
    /// below lands on an ASCII delimiter, which is always a char boundary,
    /// so slicing `source` at these byte offsets is safe even with non-ASCII
    /// message text.
    fn parse_call_args(source: &str, open_paren: usize) -> Vec<String> {
        let bytes = source.as_bytes();
        let mut i = open_paren + 1;
        let mut depth = 0i32;
        let mut arg_start = i;
        let mut args = Vec::new();
        while let Some(&b) = bytes.get(i) {
            match b {
                b'"' => {
                    i += 1;
                    while let Some(&c) = bytes.get(i) {
                        i += if c == b'\\' { 2 } else { 1 };
                        if c == b'"' {
                            break;
                        }
                    }
                }
                b'(' | b'[' | b'{' => {
                    depth += 1;
                    i += 1;
                }
                b')' | b']' | b'}' if depth > 0 => {
                    depth -= 1;
                    i += 1;
                }
                b')' => {
                    let text = source[arg_start..i].trim();
                    if !text.is_empty() {
                        args.push(text.to_string());
                    }
                    break;
                }
                b',' if depth == 0 => {
                    args.push(source[arg_start..i].trim().to_string());
                    i += 1;
                    arg_start = i;
                }
                _ => i += 1,
            }
        }
        args
    }

    /// The raw text between the quotes of a plain string-literal argument,
    /// or of the first argument to a `format!(...)` argument, escapes left
    /// as-is (the same convention `variant_literals` already uses). `None`
    /// for anything else (a variable, a `.to_string()` on one, etc.), which
    /// a scanner reads as "not statically checkable here" rather than "ok".
    fn call_literal_content(arg: &str) -> Option<String> {
        fn raw_string_literal(arg: &str) -> Option<String> {
            let bytes = arg.as_bytes();
            if bytes.first() != Some(&b'"') {
                return None;
            }
            let mut i = 1;
            while let Some(&b) = bytes.get(i) {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == b'"' {
                    return Some(arg[1..i].to_string());
                }
                i += 1;
            }
            None
        }

        let arg = arg.trim();
        raw_string_literal(arg)
            .or_else(|| raw_string_literal(arg.strip_prefix("format!(")?.trim_start()))
    }

    /// Whether any `{...}` format placeholder in a literal carries a `:?`
    /// (Debug) spec, e.g. `{:?}` or a named/positional capture like
    /// `{other:?}` or `{0:?}`. A plain `.contains("{:?}")` misses every
    /// named or positional case, which is most of them in practice.
    fn debug_formats_a_placeholder(literal: &str) -> bool {
        let mut in_brace = false;
        let mut brace_start = 0;
        for (i, c) in literal.char_indices() {
            match c {
                '{' => {
                    in_brace = true;
                    brace_start = i;
                }
                '}' if in_brace => {
                    in_brace = false;
                    if literal[brace_start..i].contains(":?") {
                        return true;
                    }
                }
                _ => {}
            }
        }
        false
    }

    /// A `validation_field`/`validation_required` literal opens with a
    /// lowercase letter, or with a fragment that is not English prose at
    /// all: an interpolated value (`{`), a backtick-quoted term, an
    /// identifier (`_`), an index (`[`), or a qualified path (`.`). Mirrors
    /// `opens_with_a_fragment`'s allowance for the same reason: a message
    /// that opens with a submitted value rather than a word has no case to
    /// police.
    fn validation_message_opens_correctly(literal: &str) -> bool {
        if literal
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase())
        {
            return true;
        }
        let first_word = literal.split(' ').next().unwrap_or_default();
        ['{', '`', '_', '[', '.']
            .iter()
            .any(|c| first_word.contains(*c))
    }

    /// The message-convention enforcement the doc comment on
    /// `AppError::validation_field` describes but nothing checked. Every
    /// literal argument passed to `validation_field` or `validation_required`
    /// in shipping code (the test module is cut away, same as
    /// `without_test_module`'s other users) must open lowercase-or-a-value,
    /// never end with a trailing period, and never carry `{:?}` (a Debug
    /// leak into a 422 body). `validation_must_be`'s only literal is the
    /// `expected` value plugged into its own "must be {expected}" template,
    /// which is compliant by construction, so it is not scanned here.
    #[test]
    fn validation_field_messages_follow_the_convention() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        rust_sources(&src, &mut files);
        assert!(
            !files.is_empty(),
            "no sources found under {}",
            src.display()
        );

        let mut offenders = Vec::new();
        for file in files {
            let source = std::fs::read_to_string(&file).expect("read source file");
            let source = without_test_module(&source);

            let mut check = |label: &str, line: usize, literal: &str| {
                if debug_formats_a_placeholder(literal) {
                    offenders.push(format!(
                        "{}:{line}: {label} argument {literal:?} interpolates a placeholder \
                         with :? (Debug), not {{}} (Display)",
                        file.display()
                    ));
                }
                if literal.ends_with('.') {
                    offenders.push(format!(
                        "{}:{line}: {label} argument {literal:?} ends with a trailing period",
                        file.display()
                    ));
                }
                if !validation_message_opens_correctly(literal) {
                    offenders.push(format!(
                        "{}:{line}: {label} argument {literal:?} does not open with a \
                         lowercase letter or an interpolated/identifier fragment",
                        file.display()
                    ));
                }
            };

            for (line, open_paren) in find_calls(source, "validation_field") {
                let args = parse_call_args(source, open_paren);
                if let Some(field) = args.first().and_then(|a| call_literal_content(a)) {
                    check("field", line, &field);
                }
                if let Some(message) = args.get(1).and_then(|a| call_literal_content(a)) {
                    check("message", line, &message);
                }
            }
            for (line, open_paren) in find_calls(source, "validation_required") {
                let args = parse_call_args(source, open_paren);
                if let Some(field) = args.first().and_then(|a| call_literal_content(a)) {
                    check("field", line, &field);
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "a validation_field/validation_required call site does not follow the message \
             convention documented on AppError::validation_field:\n{}",
            offenders.join("\n")
        );
    }

    /// Cut a file at its top-level `#[cfg(test)]` module so a scanner sees
    /// only shipping call sites. Every `#[cfg(test)]` in `src/` is at column 0
    /// and no file has two, so the first one is the boundary.
    fn without_test_module(source: &str) -> &str {
        match source.find("\n#[cfg(test)]") {
            Some(offset) => &source[..offset],
            None => source,
        }
    }

    /// The four variants whose Display template used to prepend or
    /// append copy of its own. They now render the call site's string verbatim,
    /// so the message can neither double itself ("... already exists already
    /// exists") nor contradict it, and no message carries a protocol prefix
    /// that `error.code` already states.
    const VERBATIM_VARIANTS: [&str; 4] = ["Conflict", "Forbidden", "BadRequest", "Gone"];

    #[test]
    fn verbatim_variants_add_no_copy_of_their_own() {
        let sentence = "A company with this name already exists";
        assert_eq!(
            AppError::Conflict(sentence.to_string()).to_string(),
            sentence
        );
        assert_eq!(
            AppError::Forbidden("Access denied".to_string()).to_string(),
            "Access denied"
        );
        assert_eq!(
            AppError::BadRequest("Invalid or expired request link".to_string()).to_string(),
            "Invalid or expired request link"
        );
        assert_eq!(
            AppError::Gone("This request link has already been used.".to_string()).to_string(),
            "This request link has already been used."
        );

        // The codes are the machine half and are untouched by all of this.
        assert_eq!(AppError::Conflict(String::new()).error_code(), "CONFLICT");
        assert_eq!(AppError::Forbidden(String::new()).error_code(), "FORBIDDEN");
        assert_eq!(
            AppError::BadRequest(String::new()).error_code(),
            "BAD_REQUEST"
        );
        assert_eq!(AppError::Gone(String::new()).error_code(), "GONE");
    }

    /// The rendered envelope must never repeat itself. Driven off the
    /// real call-site strings of the sites the old templates completed.
    #[test]
    fn rendered_messages_never_double_a_phrase() {
        for error in [
            AppError::Conflict("A company with this name already exists".to_string()),
            AppError::Conflict("That record already exists".to_string()),
            AppError::Conflict("Invoice in status 'paid' cannot be edited".to_string()),
            AppError::Forbidden("Access denied".to_string()),
            AppError::Forbidden("You do not have permission to do that".to_string()),
        ] {
            let message = ErrorResponse::from(error).error.message;
            assert!(
                !message.contains("already exists already exists"),
                "doubled message: {message:?}"
            );
            assert!(
                !message.contains("Access denied: Access denied"),
                "doubled message: {message:?}"
            );
            assert!(
                !message.starts_with("Bad request:") && !message.starts_with("Gone:"),
                "message carries a protocol prefix `code` already states: {message:?}"
            );
        }
    }

    /// A message may open in lower case only when its first word is the field
    /// or parameter it is about (`end_time must be after start_time`,
    /// `columns[0].field is required`, `{slug} is not a form`). Any other
    /// lower-case opener is an English fragment written to sit after the
    /// removed "Bad request: " / "Access denied: " colon.
    fn opens_with_a_fragment(literal: &str) -> bool {
        let first = literal
            .split([' ', ':'])
            .next()
            .unwrap_or_default()
            .trim_end_matches(',');
        let identifier_shaped = first.contains('_')
            || first.contains('{')
            || first.contains('[')
            || first.contains('.');
        first.starts_with(|c: char| c.is_ascii_lowercase()) && !identifier_shaped
    }

    #[test]
    fn fragment_detector_spares_field_named_openers() {
        for fragment in [
            "the uploaded file is empty",
            "multipart parse: {e}",
            "unknown company {company_id}",
            "config serialise: {e}",
        ] {
            assert!(opens_with_a_fragment(fragment), "{fragment:?}");
        }
        for sentence in [
            "end_time must be after start_time",
            "columns[{idx}].field is required",
            "saved_reports.columns must be a JSON array",
            "{slug} is not a known form",
            "A company with this name already exists",
        ] {
            assert!(!opens_with_a_fragment(sentence), "{sentence:?}");
        }
    }

    /// The enforcement. Every literal handed to one of the four
    /// verbatim variants anywhere in the crate must read as a complete sentence
    /// on its own, because nothing completes it any more. An English fragment
    /// opener or a protocol prefix is copy written to sit inside a template
    /// that no longer exists.
    #[test]
    fn verbatim_variant_arguments_are_whole_sentences() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        rust_sources(&src, &mut files);
        assert!(
            !files.is_empty(),
            "no sources found under {}",
            src.display()
        );

        let mut offenders = Vec::new();
        for file in files {
            let source = std::fs::read_to_string(&file).expect("read source file");
            for variant in VERBATIM_VARIANTS {
                for (line, literal) in variant_literals(without_test_module(&source), variant) {
                    let site = format!("{}:{line}: {variant}({literal:?})", file.display());
                    if opens_with_a_fragment(&literal) {
                        offenders.push(format!("{site} -- opens with a sentence fragment"));
                    }
                    for prefix in ["Access denied", "Bad request:", "Gone:"] {
                        if literal.starts_with(prefix) {
                            offenders.push(format!("{site} -- repeats the old {prefix:?} prefix"));
                        }
                    }
                    if literal.ends_with(" already exists") && variant != "Conflict" {
                        offenders.push(format!("{site} -- duplicate copy on a non-409"));
                    }
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "these variants render the call-site string verbatim, so each \
             string must be a complete sentence and must not restate the code:\n{}",
            offenders.join("\n")
        );
    }

    /// A `BadRequest` message reaches the client verbatim (the
    /// same verbatim-variant contract `verbatim_variant_arguments_are_whole_sentences`
    /// enforces above), so an interpolated value in it must go through
    /// Display (`{}`), never Debug (`{:?}`, `{other:?}`, ...): Debug leaks
    /// Rust's own quoting and braces into a 400 body a caller has to parse.
    #[test]
    fn bad_request_messages_never_debug_format_a_value() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        rust_sources(&src, &mut files);
        assert!(
            !files.is_empty(),
            "no sources found under {}",
            src.display()
        );

        let mut offenders = Vec::new();
        for file in files {
            let source = std::fs::read_to_string(&file).expect("read source file");
            for (line, literal) in variant_literals(without_test_module(&source), "BadRequest") {
                if debug_formats_a_placeholder(&literal) {
                    offenders.push(format!(
                        "{}:{line}: BadRequest({literal:?}) interpolates a placeholder with \
                         :? (Debug), not {{}} (Display)",
                        file.display()
                    ));
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "a BadRequest argument renders verbatim in the 400 response body, so it must \
             never Debug-format an interpolated value:\n{}",
            offenders.join("\n")
        );
    }

    #[test]
    fn test_not_found_error() {
        let error = AppError::not_found("User");
        match error {
            AppError::NotFound(resource) => assert_eq!(resource, "User"),
            _ => panic!("Expected NotFound error"),
        }
    }

    #[test]
    fn test_error_display() {
        let error = AppError::NotFound("Ticket".to_string());
        assert_eq!(error.to_string(), "Ticket not found");

        // The variant adds no copy; the call site's sentence is it.
        let forbidden = AppError::Forbidden("You cannot access this resource".to_string());
        assert_eq!(forbidden.to_string(), "You cannot access this resource");
    }

    #[test]
    fn test_error_response_from_app_error() {
        let error = AppError::Validation {
            message: "Validation failed".to_string(),
            errors: vec![FieldError::new("email", "Invalid", "invalid")],
        };
        let response = ErrorResponse::from(error);

        assert_eq!(response.error.code, "VALIDATION_ERROR");
        assert!(response.error.errors.is_some());
        assert_eq!(response.error.errors.unwrap().len(), 1);
    }

    #[test]
    fn test_error_response_without_field_errors() {
        let error = AppError::Unauthorized;
        let response = ErrorResponse::from(error);

        assert_eq!(response.error.code, "UNAUTHORIZED");
        assert!(response.error.errors.is_none());
    }

    /// The wire body for an `AppError::Database` stays generic even when the
    /// variant carries a raw sqlx cause on it. The raw cause is what a
    /// panicking test's `.expect()` and the error log line print; the client
    /// gets only "Database operation failed" so no constraint / table /
    /// column name leaks.
    #[test]
    fn database_error_response_never_leaks_the_underlying_cause() {
        let error = AppError::Database(
            "Database operation failed: DatabaseError { code: \"23503\", constraint: \
             \"ticket_notes_created_by_id_fkey\", detail: \"Key (created_by_id)=(...) is \
             not present in table \\\"users\\\".\" }"
                .to_string(),
        );
        let wire = ErrorResponse::from(error);
        assert_eq!(wire.error.code, "DATABASE_ERROR");
        assert_eq!(wire.error.message, "Database operation failed");
        assert!(!wire.error.message.contains("constraint"));
        assert!(!wire.error.message.contains("ticket_notes"));
        assert!(!wire.error.message.contains("created_by_id"));
    }

    #[test]
    fn test_external_service_error() {
        let error = AppError::external_service("Stripe", "Payment failed");
        match error {
            AppError::ExternalService { service, message } => {
                assert_eq!(service, "Stripe");
                assert_eq!(message, "Payment failed");
            }
            _ => panic!("Expected ExternalService error"),
        }
    }
}
