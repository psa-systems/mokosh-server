//! A personal API key's granted scopes bound what it can do on mutating
//! ticket and billing routes, not only the handful that already called
//! `CallerScopes::require` before this change.
//!
//! `tickets:read` and `invoices:read` used to authenticate every route
//! their resource owns, mutations included, because only
//! `list_tickets`/`create_ticket`/`list_invoices`/`create_invoice` checked
//! scopes at all. A key scoped `tickets:read` could `DELETE` a ticket; a
//! key scoped `invoices:read` could record a payment. These pin the 403.
//!
//! The 5 ticket-note-attachment agent handlers in
//! `tickets/attachments.rs` took `RequireAuth` alone and never consulted
//! `CallerScopes`, so a `psa_` key scoped down to `invoices:read` still had
//! full read/write access to every ticket's attachments. These pin the 403
//! on every route with a key that holds no `tickets:*` scope at all, and the
//! read/write split with a key scoped only `tickets:read`.

use crate::common::{self, TestApp};

use reqwest::multipart::{Form, Part};
use reqwest::StatusCode;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

async fn app_with_session(pool: PgPool) -> (TestApp, String, Uuid) {
    let (admin_id, email, password) = common::seed_admin(&pool).await;
    let app = common::boot(pool).await;
    let token = common::login(&app, &email, &password).await;
    (app, token, admin_id)
}

async fn create_key(app: &TestApp, session: &str, scopes: &[&str]) -> String {
    let resp = app
        .client
        .post(app.url("/api/v1/auth/me/api-keys"))
        .bearer_auth(session)
        .json(&json!({ "name": "scoped", "scopes": scopes }))
        .send()
        .await
        .expect("send create api key");
    assert_eq!(resp.status(), StatusCode::OK, "create api key");
    let created: Value = resp.json().await.expect("create api key JSON");
    created["key"].as_str().expect("key").to_string()
}

#[mokosh_test::mokosh_test]
async fn a_tickets_read_key_is_forbidden_from_every_ticket_mutation(pool: PgPool) {
    let (app, session, admin_id) = app_with_session(pool).await;
    let company_id = common::seed_company(&app.pool).await;
    let (ticket_id, _note_id) = common::seed_ticket_and_note(&app.pool, admin_id, company_id).await;

    let reader = create_key(&app, &session, &["tickets:read"]).await;

    let delete = app
        .client
        .delete(app.url(&format!("/api/v1/tickets/{ticket_id}")))
        .bearer_auth(&reader)
        .send()
        .await
        .expect("send delete ticket");
    assert_eq!(delete.status(), StatusCode::FORBIDDEN);

    let patch = app
        .client
        .patch(app.url(&format!("/api/v1/tickets/{ticket_id}")))
        .bearer_auth(&reader)
        .json(&json!({ "title": "Renamed by a reader key" }))
        .send()
        .await
        .expect("send patch ticket");
    assert_eq!(patch.status(), StatusCode::FORBIDDEN);

    let assign = app
        .client
        .post(app.url(&format!("/api/v1/tickets/{ticket_id}/assign")))
        .bearer_auth(&reader)
        .json(&json!({ "assigned_to_id": admin_id }))
        .send()
        .await
        .expect("send assign ticket");
    assert_eq!(assign.status(), StatusCode::FORBIDDEN);

    // The ticket survived every attempt: still present, same title.
    let still_there: String = sqlx::query_scalar("SELECT title FROM tickets WHERE id = $1")
        .bind(ticket_id)
        .fetch_one(&app.pool)
        .await
        .expect("ticket still exists");
    assert_eq!(still_there, "Attachment ticket");
}

#[mokosh_test::mokosh_test]
async fn an_invoices_read_key_is_forbidden_from_every_invoice_mutation(pool: PgPool) {
    let (app, session, _admin_id) = app_with_session(pool).await;
    let company_id = common::seed_company(&app.pool).await;

    let invoice = app
        .client
        .post(app.url("/api/v1/invoices"))
        .bearer_auth(&session)
        .json(&json!({
            "company_id": company_id,
            "invoice_date": "2026-06-05",
            "due_date": "2026-07-05",
            "lines": [{
                "line_type": "service",
                "description": "Managed services",
                "quantity": "1",
                "unit_price": "100.00",
            }],
        }))
        .send()
        .await
        .expect("send create invoice");
    assert_eq!(invoice.status(), StatusCode::OK, "create invoice");
    let invoice: Value = invoice.json().await.expect("invoice JSON");
    let invoice_id = invoice["id"].as_str().expect("invoice id").to_string();

    let reader = create_key(&app, &session, &["invoices:read"]).await;

    let pay = app
        .client
        .post(app.url("/api/v1/payments"))
        .bearer_auth(&reader)
        .json(&json!({
            "invoice_id": invoice_id,
            "company_id": company_id,
            "payment_date": "2026-06-10",
            "amount": "100.00",
            "payment_method": "check",
        }))
        .send()
        .await
        .expect("send create payment");
    assert_eq!(pay.status(), StatusCode::FORBIDDEN);

    let void = app
        .client
        .post(app.url(&format!("/api/v1/invoices/{invoice_id}/void")))
        .bearer_auth(&reader)
        .json(&json!({ "reason": "Voided by a reader key" }))
        .send()
        .await
        .expect("send void invoice");
    assert_eq!(void.status(), StatusCode::FORBIDDEN);

    let update = app
        .client
        .put(app.url(&format!("/api/v1/invoices/{invoice_id}")))
        .bearer_auth(&reader)
        .json(&json!({ "due_date": "2026-08-05" }))
        .send()
        .await
        .expect("send update invoice");
    assert_eq!(update.status(), StatusCode::FORBIDDEN);

    // Nothing landed: still draft, no payment recorded.
    let status: String = sqlx::query_scalar("SELECT status FROM invoices WHERE id = $1")
        .bind(Uuid::parse_str(&invoice_id).expect("invoice id uuid"))
        .fetch_one(&app.pool)
        .await
        .expect("invoice still exists");
    assert_eq!(status, "draft");

    let payment_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM payments WHERE invoice_id = $1")
            .bind(Uuid::parse_str(&invoice_id).expect("invoice id uuid"))
            .fetch_one(&app.pool)
            .await
            .expect("count payments");
    assert_eq!(payment_count, 0);
}

#[mokosh_test::mokosh_test]
async fn an_invoices_read_key_is_forbidden_from_every_ticket_attachment_route(pool: PgPool) {
    common::storage_root();
    let (app, session, admin_id) = app_with_session(pool).await;
    let company_id = common::seed_company(&app.pool).await;
    let (ticket_id, note_id) = common::seed_ticket_and_note(&app.pool, admin_id, company_id).await;

    // Seed one attachment with the session so the download/delete paths have
    // something to 403 on before any scoped key touches them.
    let part = Part::bytes(b"hello".to_vec())
        .file_name("hello.txt")
        .mime_str("text/plain")
        .expect("mime");
    let seeded: Value = app
        .client
        .post(app.url(&format!(
            "/api/v1/tickets/{ticket_id}/notes/{note_id}/attachments"
        )))
        .bearer_auth(&session)
        .multipart(Form::new().part("file", part))
        .send()
        .await
        .expect("seed upload")
        .json()
        .await
        .expect("seed upload json");
    let attachment_id = Uuid::parse_str(seeded["id"].as_str().unwrap()).unwrap();

    let reader = create_key(&app, &session, &["invoices:read"]).await;

    let list = app
        .client
        .get(app.url(&format!(
            "/api/v1/tickets/{ticket_id}/notes/{note_id}/attachments"
        )))
        .bearer_auth(&reader)
        .send()
        .await
        .expect("send list attachments");
    assert_eq!(list.status(), StatusCode::FORBIDDEN);

    let upload = app
        .client
        .post(app.url(&format!(
            "/api/v1/tickets/{ticket_id}/notes/{note_id}/attachments"
        )))
        .bearer_auth(&reader)
        .multipart(
            Form::new().part(
                "file",
                Part::bytes(b"nope".to_vec())
                    .file_name("nope.txt")
                    .mime_str("text/plain")
                    .unwrap(),
            ),
        )
        .send()
        .await
        .expect("send upload attachment");
    assert_eq!(upload.status(), StatusCode::FORBIDDEN);

    let upload_inline = app
        .client
        .post(app.url(&format!("/api/v1/tickets/{ticket_id}/attachments/inline")))
        .bearer_auth(&reader)
        .multipart(
            Form::new().part(
                "file",
                Part::bytes(b"\x89PNG".to_vec())
                    .file_name("nope.png")
                    .mime_str("image/png")
                    .unwrap(),
            ),
        )
        .send()
        .await
        .expect("send upload inline attachment");
    assert_eq!(upload_inline.status(), StatusCode::FORBIDDEN);

    let download = app
        .client
        .get(app.url(&format!(
            "/api/v1/tickets/{ticket_id}/notes/{note_id}/attachments/{attachment_id}"
        )))
        .bearer_auth(&reader)
        .send()
        .await
        .expect("send download attachment");
    assert_eq!(download.status(), StatusCode::FORBIDDEN);

    let delete = app
        .client
        .delete(app.url(&format!(
            "/api/v1/tickets/{ticket_id}/notes/{note_id}/attachments/{attachment_id}"
        )))
        .bearer_auth(&reader)
        .send()
        .await
        .expect("send delete attachment");
    assert_eq!(delete.status(), StatusCode::FORBIDDEN);

    // The seeded attachment survived every attempt.
    let still_there: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM ticket_attachments WHERE id = $1")
            .bind(attachment_id)
            .fetch_one(&app.pool)
            .await
            .expect("attachment still exists");
    assert_eq!(still_there, 1);
}

#[mokosh_test::mokosh_test]
async fn a_tickets_read_key_may_read_but_not_write_ticket_attachments(pool: PgPool) {
    common::storage_root();
    let (app, session, admin_id) = app_with_session(pool).await;
    let company_id = common::seed_company(&app.pool).await;
    let (ticket_id, note_id) = common::seed_ticket_and_note(&app.pool, admin_id, company_id).await;

    let part = Part::bytes(b"hello".to_vec())
        .file_name("hello.txt")
        .mime_str("text/plain")
        .expect("mime");
    let seeded: Value = app
        .client
        .post(app.url(&format!(
            "/api/v1/tickets/{ticket_id}/notes/{note_id}/attachments"
        )))
        .bearer_auth(&session)
        .multipart(Form::new().part("file", part))
        .send()
        .await
        .expect("seed upload")
        .json()
        .await
        .expect("seed upload json");
    let attachment_id = Uuid::parse_str(seeded["id"].as_str().unwrap()).unwrap();

    let reader = create_key(&app, &session, &["tickets:read"]).await;

    let upload = app
        .client
        .post(app.url(&format!(
            "/api/v1/tickets/{ticket_id}/notes/{note_id}/attachments"
        )))
        .bearer_auth(&reader)
        .multipart(
            Form::new().part(
                "file",
                Part::bytes(b"nope".to_vec())
                    .file_name("nope.txt")
                    .mime_str("text/plain")
                    .unwrap(),
            ),
        )
        .send()
        .await
        .expect("send upload attachment");
    assert_eq!(upload.status(), StatusCode::FORBIDDEN);

    let upload_inline = app
        .client
        .post(app.url(&format!("/api/v1/tickets/{ticket_id}/attachments/inline")))
        .bearer_auth(&reader)
        .multipart(
            Form::new().part(
                "file",
                Part::bytes(b"\x89PNG".to_vec())
                    .file_name("nope.png")
                    .mime_str("image/png")
                    .unwrap(),
            ),
        )
        .send()
        .await
        .expect("send upload inline attachment");
    assert_eq!(upload_inline.status(), StatusCode::FORBIDDEN);

    let delete = app
        .client
        .delete(app.url(&format!(
            "/api/v1/tickets/{ticket_id}/notes/{note_id}/attachments/{attachment_id}"
        )))
        .bearer_auth(&reader)
        .send()
        .await
        .expect("send delete attachment");
    assert_eq!(delete.status(), StatusCode::FORBIDDEN);

    let list = app
        .client
        .get(app.url(&format!(
            "/api/v1/tickets/{ticket_id}/notes/{note_id}/attachments"
        )))
        .bearer_auth(&reader)
        .send()
        .await
        .expect("send list attachments");
    assert_eq!(list.status(), StatusCode::OK);

    let download = app
        .client
        .get(app.url(&format!(
            "/api/v1/tickets/{ticket_id}/notes/{note_id}/attachments/{attachment_id}"
        )))
        .bearer_auth(&reader)
        .send()
        .await
        .expect("send download attachment");
    assert_eq!(download.status(), StatusCode::OK);

    // Nothing was written: still exactly the one attachment the session seeded.
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM ticket_attachments WHERE ticket_id = $1 AND note_id = $2",
    )
    .bind(ticket_id)
    .bind(note_id)
    .fetch_one(&app.pool)
    .await
    .expect("count attachments");
    assert_eq!(count, 1);
}
