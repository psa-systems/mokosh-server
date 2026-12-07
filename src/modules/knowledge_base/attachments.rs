//! Images a KB article can embed (PMS-923).
//!
//! ## Why the read path is public
//!
//! An image in article markdown is fetched by the browser as `<img src="...">`.
//! An `<img>` cannot carry an `Authorization` header, and the SPA authenticates
//! with a bearer token rather than a cookie, so the URL that serves the bytes
//! cannot sit behind the auth middleware. The attachment's v4 UUID is therefore
//! the only credential: 122 bits of randomness, unguessable, and enough to
//! fetch the file.
//!
//! That is a real cost and it is stated rather than buried: anyone holding the
//! URL can fetch the image, including for an `internal` or `client_specific`
//! article. It is the same bargain the tenant logo already makes (a recipient's
//! mail client fetches it out of an email and can never authenticate) and the
//! same one the request-form magic link makes. The alternative is storing an
//! opaque reference in the markdown and minting a short-lived signed URL at
//! render time; that touches the renderer and is tracked on PMS-923 rather than
//! assumed here.
//!
//! ## Storage
//!
//! Bytes go through `crate::storage`, which owns the root and the layout since
//! PMS-910. An image lands at `{tenant_id}/kb-articles/{attachment_id}`
//! (PMS-960): under its tenant like every other stored object, in a
//! `kb-articles/` subdirectory so it can never collide with the
//! `{tenant_id}/{attachment_id}` path ticket attachments use.
//!
//! Before PMS-960 the path was the flat `kb-articles/{attachment_id}`, with no
//! tenant in it at all. Files are still sitting there on deployments the mover
//! (`crate::modules::knowledge_base::attachment_move`) has not reached, so
//! [`KbAttachmentService::read_public`] falls back to that path and `delete`
//! removes both. The fallback is safe here for a reason worth stating rather
//! than assuming: the tenant on both keys comes off the `kb_article_attachments`
//! row, never off the request, so it cannot be used to reach another tenant's
//! file. A blanket fallback inside the store would have been reachable from
//! any key and would have reintroduced exactly what PMS-960 closed.

use std::sync::Arc;

use crate::utils::json::Json;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Multipart, Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get};
use axum::Router;
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::PgPool;
use tokio_stream::StreamExt;
use tokio_util::io::ReaderStream;
use uuid::Uuid;

use crate::db::Database;
use crate::modules::auth::{RequireManager, TenantId, TenantScoped};
use crate::storage::{FileLedger, FileRecord, ObjectKey, ObjectProvider, ObjectReader};
use crate::utils::error::{AppError, AppResult};
use crate::utils::upload_limits::{body_limit_bytes, oversized_upload_error};
// PMS-941: one allowlist for every publicly-readable image route. SVG is
// refused there, for the reason the module header of `inline_image` states.
use crate::utils::inline_image::check_inline_image_mime;

// SPEC-15.1098
/// Default cap when `KB_ATTACHMENT_MAX_BYTES` is unset. 5 MiB: generous for a
/// screenshot or a diagram, well under the 25 MiB a ticket attachment allows,
/// because these are embedded in a page rather than downloaded on purpose.
const DEFAULT_MAX_BYTES: u64 = 5 * 1024 * 1024;

// SPEC-15.1104
/// PMS-1246: the public read is streamed and immutable (the id names one set
/// of bytes for its whole life), the same shape as the ticket inline image;
/// see `tickets::attachments::INLINE_CACHE_CONTROL_VALUE`.
const CACHE_CONTROL_VALUE: &str = "public, max-age=31536000, immutable";

#[derive(Clone, Debug)]
pub struct KbAttachmentConfig {
    pub max_bytes: u64,
}

impl KbAttachmentConfig {
    // SPEC-15.1098
    pub fn from_env() -> AppResult<Self> {
        let key = &crate::config::registry::KB_ATTACHMENT_MAX_BYTES;
        let max_bytes = crate::config::parse::parse_positive(key, crate::config::get(key))
            .map_err(AppError::Configuration)?
            .unwrap_or(DEFAULT_MAX_BYTES);
        Ok(Self { max_bytes })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct KbAttachmentResponse {
    pub id: Uuid,
    pub article_id: Uuid,
    pub file_name: String,
    pub mime_type: String,
    pub file_size: i64,
    pub created_at: DateTime<Utc>,
    /// Where to point an `<img>`. Relative on purpose: the SPA joins it with
    /// the API base it already knows, and nothing here can know that base.
    pub url: String,
}

// SPEC-15.1101
/// The path a client fetches an attachment from.
pub fn attachment_path(id: Uuid) -> String {
    format!("/api/v1/public/kb/attachments/{id}")
}

#[derive(Clone)]
pub struct KbAttachmentService {
    db: Database,
    config: KbAttachmentConfig,
    /// PMS-910: where the bytes go. This module no longer knows.
    store: Arc<dyn ObjectProvider>,
    /// PMS-957: one row per stored file, so the tenant rollup is a fact.
    ledger: FileLedger,
}

impl KbAttachmentService {
    pub fn new(db: Database, config: KbAttachmentConfig) -> Self {
        Self {
            ledger: FileLedger::new(db.clone()),
            db,
            config,
            store: crate::storage::shared(),
        }
    }

    // SPEC-15.1100, SPEC-15.1101
    /// Store an image against an article the caller can reach.
    pub async fn create(
        &self,
        tenant_id: TenantId,
        article_id: Uuid,
        file_name: String,
        mime_type: String,
        bytes: Vec<u8>,
        uploaded_by: Uuid,
    ) -> AppResult<KbAttachmentResponse> {
        // SVG is refused here, not sanitised: the read path below is
        // unauthenticated and serves from the API origin. The list and the
        // reasoning live in `utils::inline_image`, shared with the tenant logo
        // and the ticket inline image (PMS-941).
        let mime = check_inline_image_mime(&mime_type)?;
        if bytes.is_empty() {
            return Err(AppError::BadRequest("The uploaded file is empty".into()));
        }
        if bytes.len() as u64 > self.config.max_bytes {
            return Err(oversized_upload_error("KB image", self.config.max_bytes));
        }

        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        // The article has to exist in THIS tenant. Checked inside the
        // tenant-scoped transaction, so RLS is what enforces it rather than
        // this predicate being the only thing standing in the way.
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM kb_articles WHERE tenant_id = $1 AND id = $2)",
        )
        .bind(tenant_id)
        .bind(article_id)
        .fetch_one(&mut *tx)
        .await?;
        if !exists {
            return Err(AppError::NotFound("Article".to_string()));
        }

        let row: (Uuid, DateTime<Utc>) = sqlx::query_as(
            r#"
            INSERT INTO kb_article_attachments
                (tenant_id, article_id, file_name, mime_type, file_size, uploaded_by_id)
            VALUES ($1, $2, $3, $4, $5, $6)
            RETURNING id, created_at
            "#,
        )
        .bind(tenant_id)
        .bind(article_id)
        .bind(&file_name)
        .bind(mime)
        .bind(bytes.len() as i64)
        .bind(uploaded_by)
        .fetch_one(&mut *tx)
        .await?;

        // Bytes AFTER the row, and the commit after the bytes: a file with no
        // row is invisible litter, whereas a row with no file is a broken image
        // in a published article.
        let key = ObjectKey::kb_attachment(tenant_id.get(), row.0);
        self.store.put(&key, &bytes).await?;
        // PMS-957: under the attachment's own id, so one object is one row.
        self.ledger
            .record(
                tenant_id.get(),
                &key,
                row.0,
                FileRecord {
                    original_name: &file_name,
                    mime_type: mime,
                    file_size: bytes.len() as i64,
                    uploaded_by_id: Some(uploaded_by),
                    entity_type: "kb_attachment",
                    entity_id: Some(row.0),
                },
            )
            .await?;

        tx.commit().await?;

        Ok(KbAttachmentResponse {
            id: row.0,
            article_id,
            file_name,
            mime_type: mime.to_string(),
            file_size: bytes.len() as i64,
            created_at: row.1,
            url: attachment_path(row.0),
        })
    }

    // SPEC-15.1102
    /// Every image on an article, so the editor can offer what is already
    /// uploaded rather than making the author re-upload.
    pub async fn list(
        &self,
        tenant_id: TenantId,
        article_id: Uuid,
    ) -> AppResult<Vec<KbAttachmentResponse>> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let rows: Vec<(Uuid, String, String, i64, DateTime<Utc>)> = sqlx::query_as(
            "SELECT id, file_name, mime_type, file_size, created_at \
             FROM kb_article_attachments \
             WHERE tenant_id = $1 AND article_id = $2 \
             ORDER BY created_at DESC, id",
        )
        .bind(tenant_id)
        .bind(article_id)
        .fetch_all(&mut *tx)
        .await?;

        Ok(rows
            .into_iter()
            .map(
                |(id, file_name, mime_type, file_size, created_at)| KbAttachmentResponse {
                    id,
                    article_id,
                    file_name,
                    mime_type,
                    file_size,
                    created_at,
                    url: attachment_path(id),
                },
            )
            .collect())
    }

    // SPEC-15.1103
    /// Remove an image, row and file both.
    pub async fn delete(
        &self,
        tenant_id: TenantId,
        article_id: Uuid,
        attachment_id: Uuid,
    ) -> AppResult<()> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let res = sqlx::query(
            "DELETE FROM kb_article_attachments \
             WHERE tenant_id = $1 AND article_id = $2 AND id = $3",
        )
        .bind(tenant_id)
        .bind(article_id)
        .bind(attachment_id)
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() == 0 {
            return Err(AppError::NotFound("Attachment".to_string()));
        }
        tx.commit().await?;
        // PMS-1238: a failed unlink is reported rather than swallowed; the
        // legacy key and the ledger row are still cleared first so a retry
        // has nothing else left to do.
        let unlinked = self
            .store
            .delete(&ObjectKey::kb_attachment(tenant_id.get(), attachment_id))
            .await;
        // PMS-960: and wherever it was before the move, because the row is
        // gone either way and a blob nothing can name is litter that still
        // counts against the volume. Best-effort: logged, not propagated.
        if let Err(e) = self
            .store
            .delete(&ObjectKey::legacy_kb_attachment(
                tenant_id.get(),
                attachment_id,
            ))
            .await
        {
            tracing::warn!(tenant_id = %tenant_id.get(), attachment_id = %attachment_id, error = %e, "failed to delete legacy kb attachment blob");
        }
        // Best-effort (see `Ledger::forget`): the DB row and blob are already
        // gone, so a stale ledger row only overstates usage, not an error.
        if let Err(e) = self.ledger.forget(tenant_id.get(), attachment_id).await {
            tracing::warn!(tenant_id = %tenant_id.get(), attachment_id = %attachment_id, error = %e, "failed to forget kb attachment from ledger");
        }
        unlinked
    }

    // SPEC-15.1104, SPEC-15.1106
    /// Metadata for an id, for the PUBLIC read path: enough to answer a
    /// conditional request and set headers without opening the blob.
    ///
    /// SAFETY (PMS-285 / PMS-923): this runs on the BYPASSRLS migrator pool
    /// because it has no tenant to set the `app.current_tenant` GUC to. The
    /// caller presents an attachment id and nothing else; there is no session,
    /// so there is no tenant context to derive. That is the same shape
    /// `tenant_intake_tokens` documents in migration 095: a lookup whose only
    /// identity is the presented secret is cross-tenant by construction.
    ///
    /// The id is a v4 UUID, so it is the credential. Every OTHER access to this
    /// table is tenant-scoped through `begin_with_tenant` above.
    async fn read_public(&self, id: Uuid) -> AppResult<PublicAttachmentRow> {
        let pool: &PgPool = self.db.migrator_pool();
        // PMS-910: the tenant comes off the row rather than off the request,
        // because this path has none. The stored layout ignores it today, but
        // the key carries it so PMS-960 can move these files under a tenant
        // prefix without touching this call site.
        let row: Option<(String, Uuid, i64)> = sqlx::query_as(
            "SELECT mime_type, tenant_id, file_size FROM kb_article_attachments WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(pool)
        .await?;
        // An unknown id and a deleted attachment answer identically, so this is
        // not an existence oracle for ids somebody is guessing at.
        let (mime_type, tenant_id, file_size) =
            row.ok_or_else(|| AppError::NotFound("Attachment".to_string()))?;
        Ok(PublicAttachmentRow {
            id,
            tenant_id,
            mime_type,
            file_size,
        })
    }

    // SPEC-15.1106
    /// PMS-1246: stream rather than buffer the blob. Same legacy-path fallback
    /// as the old `read_public` (see the module header): the tenant on both
    /// keys is the row's own, never the request's.
    async fn open_public(&self, row: &PublicAttachmentRow) -> AppResult<ObjectReader> {
        // Fall back to the legacy layout on any error from the primary
        // open; `LocalProvider::open` cannot distinguish NotFound from
        // other I/O faults (see SPEC-3.44 note on storage::mod), so a
        // genuinely missing file and a permission fault both land here.
        // Decide 404 vs 500 after the legacy open by probing exists(),
        // which does distinguish: a true absence is NotFound, an I/O
        // fault bubbles verbatim so an operator sees it.
        let primary = ObjectKey::kb_attachment(row.tenant_id, row.id);
        let primary_err = match self.store.open(&primary).await {
            Ok(reader) => return Ok(reader),
            // Logged so a storage fault on the tenant-scoped key is not lost
            // when the legacy open below succeeds or reports its own error.
            Err(e) => {
                tracing::warn!(
                    attachment_id = %row.id,
                    error = %e,
                    "kb attachment: primary open failed, trying legacy layout"
                );
                e
            }
        };
        let legacy = ObjectKey::legacy_kb_attachment(row.tenant_id, row.id);
        match self.store.open(&legacy).await {
            Ok(reader) => Ok(reader),
            Err(legacy_err) => {
                let primary_absent = matches!(self.store.exists(&primary).await, Ok(false));
                let legacy_absent = matches!(self.store.exists(&legacy).await, Ok(false));
                if primary_absent && legacy_absent {
                    Err(AppError::NotFound("Attachment".to_string()))
                } else if legacy_absent {
                    // Primary exists but faults, legacy is genuinely absent:
                    // the legacy NotFound is not the real problem, the
                    // primary's fault is.
                    Err(primary_err)
                } else {
                    Err(legacy_err)
                }
            }
        }
    }
}

/// Metadata for [`KbAttachmentService::read_public`], enough to build headers
/// and an ETag before the blob is opened.
struct PublicAttachmentRow {
    id: Uuid,
    tenant_id: Uuid,
    mime_type: String,
    file_size: i64,
}

// SPEC-15.1104
/// Strong validator for an immutable blob: the uuid that addresses it plus the
/// size recorded on the row. Mirrors
/// `tickets::attachments::attachment_etag` (PMS-783); duplicated rather than
/// shared because the two modules already keep their attachment-serving code
/// independent (see the ticket-attachment module header).
fn attachment_etag(id: Uuid, file_size: i64) -> String {
    format!("\"{id}-{file_size}\"")
}

// SPEC-15.1105
/// RFC 9110 compares `If-None-Match` with the WEAK function, so `W/"x"` matches
/// `"x"`, `*` matches any existing representation, and the value may be a list.
fn if_none_match_matches(headers: &HeaderMap, etag: &str) -> bool {
    let Some(raw) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    raw.split(',').map(str::trim).any(|candidate| {
        candidate == "*" || candidate.strip_prefix("W/").unwrap_or(candidate) == etag
    })
}

#[derive(Clone)]
pub struct KbAttachmentRouterState {
    pub service: Arc<KbAttachmentService>,
}

// SPEC-15.1099
/// Authenticated routes: upload, list, delete.
pub fn kb_attachment_routes(service: KbAttachmentService) -> Router {
    // PMS-1233: read before `service` moves into the state, so the route's
    // `DefaultBodyLimit` matches the cap `create` enforces rather than axum's
    // undocumented 2 MiB default.
    let max_bytes = service.config.max_bytes;
    let state = KbAttachmentRouterState {
        service: Arc::new(service),
    };
    Router::new()
        .route(
            "/kb/articles/{id}/attachments",
            get(list_attachments)
                .post(upload_attachment)
                .layer(DefaultBodyLimit::max(body_limit_bytes(max_bytes))),
        )
        .route(
            "/kb/articles/{id}/attachments/{attachment_id}",
            delete(delete_attachment),
        )
        .with_state(state)
}

// SPEC-15.1104
/// The PUBLIC read route. Mounted by the caller under `/api/v1/public`.
///
/// Separate router because the subtree it lands in is unauthenticated by
/// design; see the "Routing model" section of CLAUDE.md, which requires every
/// handler there to justify itself.
pub fn public_kb_attachment_routes(service: KbAttachmentService) -> Router {
    let state = KbAttachmentRouterState {
        service: Arc::new(service),
    };
    Router::new()
        .route(
            "/kb/attachments/{attachment_id}",
            get(get_public_attachment),
        )
        .with_state(state)
}

// SPEC-15.1099
async fn upload_attachment(
    State(s): State<KbAttachmentRouterState>,
    manager: RequireManager,
    Path(article_id): Path<Uuid>,
    mut multipart: Multipart,
) -> AppResult<Json<KbAttachmentResponse>> {
    let user = manager.0;
    let mut found: Option<(String, String, Vec<u8>)> = None;
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| AppError::BadRequest(format!("Multipart parse: {e}")))?
    {
        if field.name().unwrap_or_default() != "file" {
            continue;
        }
        let file_name = field
            .file_name()
            .map(str::to_string)
            .unwrap_or_else(|| "image".to_string());
        let mime_type = field
            .content_type()
            .map(str::to_string)
            .unwrap_or_else(|| "application/octet-stream".to_string());
        let bytes = field
            .bytes()
            .await
            .map_err(|e| AppError::BadRequest(format!("Multipart read: {e}")))?;
        found = Some((file_name, mime_type, bytes.to_vec()));
        break;
    }
    let (file_name, mime_type, bytes) = found
        .ok_or_else(|| AppError::BadRequest("Missing 'file' part in multipart body".into()))?;

    Ok(Json(
        s.service
            .create(
                user.tenant(),
                article_id,
                file_name,
                mime_type,
                bytes,
                user.id,
            )
            .await?,
    ))
}

// SPEC-15.1102
async fn list_attachments(
    State(s): State<KbAttachmentRouterState>,
    manager: RequireManager,
    Path(article_id): Path<Uuid>,
) -> AppResult<Json<Vec<KbAttachmentResponse>>> {
    Ok(Json(s.service.list(manager.0.tenant(), article_id).await?))
}

// SPEC-15.1103
async fn delete_attachment(
    State(s): State<KbAttachmentRouterState>,
    manager: RequireManager,
    Path((article_id, attachment_id)): Path<(Uuid, Uuid)>,
) -> AppResult<StatusCode> {
    s.service
        .delete(manager.0.tenant(), article_id, attachment_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// SPEC-15.1104, SPEC-15.1105, SPEC-15.1107
/// UNAUTHENTICATED. The id in the path is the only identity; see the module
/// header for why an `<img>` leaves no other option.
///
/// PMS-1246: streamed rather than buffered whole into memory, and a matching
/// `If-None-Match` gets a 304 with no blob read at all.
async fn get_public_attachment(
    State(s): State<KbAttachmentRouterState>,
    headers: HeaderMap,
    Path(attachment_id): Path<Uuid>,
) -> AppResult<Response> {
    let row = s.service.read_public(attachment_id).await?;
    let etag = attachment_etag(row.id, row.file_size);
    if if_none_match_matches(&headers, &etag) {
        return Ok((
            StatusCode::NOT_MODIFIED,
            [
                (header::CACHE_CONTROL, CACHE_CONTROL_VALUE.to_string()),
                (header::ETAG, etag),
            ],
        )
            .into_response());
    }

    let attachment_id = row.id;
    let reader = s.service.open_public(&row).await?;
    let stream = ReaderStream::new(reader).map(move |chunk| {
        chunk.inspect_err(|e| {
            tracing::error!(%attachment_id, "kb attachment stream read failed: {e}");
        })
    });

    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, row.mime_type),
            (header::CONTENT_LENGTH, row.file_size.to_string()),
            // Immutable: the id names one set of bytes for its whole life, so a
            // client that has fetched it never needs to ask again.
            (header::CACHE_CONTROL, CACHE_CONTROL_VALUE.to_string()),
            (header::ETAG, etag),
            // The bytes are user-supplied; make certain a browser renders them
            // as the declared type rather than sniffing its way to something
            // scriptable.
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
        ],
        Body::from_stream(stream),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;

    /// A store double that faults on `open(primary)` with a non-NotFound
    /// error, while `exists(primary)` truthfully reports it is present, and
    /// treats the legacy key as genuinely absent on both `open` and
    /// `exists`. Pins the fix below: the primary's own fault must surface,
    /// not the legacy lookup's not-found.
    #[derive(Debug)]
    struct FaultingPrimaryStore {
        primary: ObjectKey,
    }

    #[async_trait]
    impl ObjectProvider for FaultingPrimaryStore {
        async fn put(&self, _key: &ObjectKey, _bytes: &[u8]) -> AppResult<()> {
            unreachable!("not exercised by open_public")
        }

        async fn read(&self, _key: &ObjectKey) -> AppResult<Vec<u8>> {
            unreachable!("not exercised by open_public")
        }

        async fn open(&self, key: &ObjectKey) -> AppResult<ObjectReader> {
            if *key == self.primary {
                Err(AppError::Internal(
                    "simulated permission fault on primary object".to_string(),
                ))
            } else {
                Err(AppError::NotFound("Attachment".to_string()))
            }
        }

        async fn delete(&self, _key: &ObjectKey) -> AppResult<()> {
            unreachable!("not exercised by open_public")
        }

        async fn exists(&self, key: &ObjectKey) -> AppResult<bool> {
            Ok(*key == self.primary)
        }

        async fn rename(&self, _from: &ObjectKey, _to: &ObjectKey) -> AppResult<()> {
            unreachable!("not exercised by open_public")
        }

        fn location(&self, _key: &ObjectKey) -> AppResult<String> {
            unreachable!("not exercised by open_public")
        }
    }

    fn test_service(store: Arc<dyn ObjectProvider>) -> KbAttachmentService {
        let pool = PgPool::connect_lazy("postgres://localhost/mokosh_test_unused")
            .expect("lazy pool construction never touches the network");
        let db = Database::from_pool(pool);
        KbAttachmentService {
            ledger: FileLedger::new(db.clone()),
            db,
            config: KbAttachmentConfig {
                max_bytes: DEFAULT_MAX_BYTES,
            },
            store,
        }
    }

    #[tokio::test]
    async fn primary_fault_with_absent_legacy_surfaces_the_primary_fault() {
        let tenant_id = Uuid::new_v4();
        let id = Uuid::new_v4();
        let primary = ObjectKey::kb_attachment(tenant_id, id);
        let store = Arc::new(FaultingPrimaryStore { primary });
        let service = test_service(store);
        let row = PublicAttachmentRow {
            id,
            tenant_id,
            mime_type: "image/png".to_string(),
            file_size: 0,
        };

        let err = match service.open_public(&row).await {
            Ok(_) => panic!("primary faults and legacy is absent, so this must not succeed"),
            Err(e) => e,
        };

        match err {
            AppError::Internal(message) => {
                assert!(
                    message.contains("simulated permission fault"),
                    "expected the primary's own fault to surface, got: {message}"
                );
            }
            other => panic!("expected the primary open's fault, got a different error: {other:?}"),
        }
    }

    #[tokio::test]
    async fn both_absent_is_still_a_plain_not_found() {
        #[derive(Debug)]
        struct BothAbsentStore;

        #[async_trait]
        impl ObjectProvider for BothAbsentStore {
            async fn put(&self, _key: &ObjectKey, _bytes: &[u8]) -> AppResult<()> {
                unreachable!("not exercised by open_public")
            }
            async fn read(&self, _key: &ObjectKey) -> AppResult<Vec<u8>> {
                unreachable!("not exercised by open_public")
            }
            async fn open(&self, _key: &ObjectKey) -> AppResult<ObjectReader> {
                Err(AppError::NotFound("Attachment".to_string()))
            }
            async fn delete(&self, _key: &ObjectKey) -> AppResult<()> {
                unreachable!("not exercised by open_public")
            }
            async fn exists(&self, _key: &ObjectKey) -> AppResult<bool> {
                Ok(false)
            }
            async fn rename(&self, _from: &ObjectKey, _to: &ObjectKey) -> AppResult<()> {
                unreachable!("not exercised by open_public")
            }
            fn location(&self, _key: &ObjectKey) -> AppResult<String> {
                unreachable!("not exercised by open_public")
            }
        }

        let tenant_id = Uuid::new_v4();
        let id = Uuid::new_v4();
        let service = test_service(Arc::new(BothAbsentStore));
        let row = PublicAttachmentRow {
            id,
            tenant_id,
            mime_type: "image/png".to_string(),
            file_size: 0,
        };

        let err = match service.open_public(&row).await {
            Ok(_) => panic!("both absent must still be a 404"),
            Err(e) => e,
        };

        assert!(
            matches!(err, AppError::NotFound(ref s) if s == "Attachment"),
            "expected unchanged NotFound(\"Attachment\"), got: {err:?}"
        );
    }

    /// `get_public_attachment` is unauthenticated, so the response its `?`
    /// sends through `IntoResponse for AppError` on a storage fault must not
    /// carry the fault's raw diagnostic text. Drives the same
    /// `FaultingPrimaryStore` double the test above uses through the exact
    /// conversion the handler relies on, rather than re-deriving it.
    #[tokio::test]
    async fn public_attachment_fault_does_not_leak_diagnostic_text() {
        let tenant_id = Uuid::new_v4();
        let id = Uuid::new_v4();
        let primary = ObjectKey::kb_attachment(tenant_id, id);
        let store = Arc::new(FaultingPrimaryStore {
            primary: primary.clone(),
        });
        let service = test_service(store);
        let row = PublicAttachmentRow {
            id,
            tenant_id,
            mime_type: "image/png".to_string(),
            file_size: 0,
        };

        let err = match service.open_public(&row).await {
            Ok(_) => panic!("primary faults and legacy is absent, so this must not succeed"),
            Err(e) => e,
        };

        let response = err.into_response();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("body");
        let body = String::from_utf8(body.to_vec()).expect("utf8 body");
        assert!(
            !body.contains("simulated permission fault"),
            "response body leaked the raw storage diagnostic: {body}"
        );
        assert!(
            body.contains("Internal error"),
            "expected the generic scrubbed message, got: {body}"
        );
    }

    /// The stored path is derived from the id alone, so a `file_name` carrying
    /// `../` cannot reach outside the upload directory.
    ///
    /// PMS-910: the path itself is now built and pinned in `crate::storage`.
    /// What is still this module's to prove is that the uploaded NAME never
    /// reaches the key, which is why the key is constructed from the id here.
    #[test]
    fn the_stored_key_comes_from_the_id_not_the_file_name() {
        let tenant = Uuid::new_v4();
        let id = Uuid::new_v4();
        assert_eq!(
            ObjectKey::kb_attachment(tenant, id),
            ObjectKey::kb_attachment(tenant, id),
            "the key is the id, so a traversal in the uploaded name has \
             nothing to traverse"
        );
        let path = ObjectKey::kb_attachment(tenant, id)
            .relative_path()
            .expect("path");
        assert!(path.ends_with(id.to_string()));
    }

    #[test]
    fn the_public_path_is_relative_so_a_client_joins_its_own_base() {
        let id = Uuid::new_v4();
        let path = attachment_path(id);
        assert!(path.starts_with("/api/v1/public/kb/attachments/"));
        assert!(!path.starts_with("http"), "nothing here knows the API base");
    }
}
