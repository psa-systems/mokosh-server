//! Integration test: tickets create / list / get / update / assign / add note happy path.
//!
//! The seed migration populates the default tenant with ticket statuses,
//! priorities, and types, so `CreateTicketRequest` can omit those FKs and
//! the service layer fills them from the defaults. We seed a company
//! directly via SQL because the contacts CRUD path is covered in its own
//! test file - this one keeps its assertions on the tickets surface.
//!
//! Beyond the happy path, this pins the fix: every ticket
//! response must carry its JOINed name/color fields populated from the
//! database, not the empty strings the route layer used to emit. Each
//! returned DTO is run through `assert_joined_fields_populated`, and the
//! assign step additionally asserts `assigned_to_name` resolves once an
//! assignee is set.

use crate::common;

use chrono::DateTime;
use mokosh_test::mokosh_test;
use sqlx::PgPool;

/// Assert a ticket DTO carries its JOINed name/color fields populated from
/// the database. This is the F3 regression guard: the route layer used to
/// build `TicketResponse` with `String::new()` for these, returning `200`
/// with blank names that any name-rendering client showed empty. `label`
/// identifies which endpoint's response is under test in failure output.
fn assert_joined_fields_populated(t: &serde_json::Value, label: &str) {
    let non_empty = |path: &str, v: Option<&str>| {
        assert!(
            v.is_some_and(|s| !s.is_empty()),
            "{label}: joined field {path} must be populated, got {v:?}"
        );
    };
    non_empty("status.name", t["status"]["name"].as_str());
    non_empty("status.color", t["status"]["color"].as_str());
    non_empty("priority.name", t["priority"]["name"].as_str());
    non_empty("priority.color", t["priority"]["color"].as_str());
    non_empty("queue_name", t["queue_name"].as_str());
    non_empty("company_name", t["company_name"].as_str());
    non_empty("created_by_name", t["created_by_name"].as_str());
}

#[mokosh_test]
async fn ticket_lifecycle_happy_path(pool: PgPool) {
    let (admin_id, email, password) = common::seed_admin(&pool).await;
    let company_id = common::seed_company(&pool).await;
    let app = common::boot(pool).await;
    let token = common::login(&app, &email, &password).await;

    // CREATE
    //
    // `custom_fields` is sent as `{}` (not omitted) because
    // `CreateTicketRequest.custom_fields` defaults to `serde_json::Value::Null`,
    // and sqlx encodes `Value::Null` as SQL NULL, which trips the
    // `custom_fields JSONB NOT NULL DEFAULT '{}'` constraint on `tickets`.
    let create_body = serde_json::json!({
        "title": "Server is on fire",
        "company_id": company_id,
        "description": "Smoke coming out of rack 3.",
        "custom_fields": {},
    });
    let create_resp = app
        .client
        .post(app.url("/api/v1/tickets"))
        .bearer_auth(&token)
        .json(&create_body)
        .send()
        .await
        .expect("send create ticket");
    let create_status = create_resp.status();
    let create_text = create_resp.text().await.expect("create ticket body");
    assert!(
        create_status.is_success(),
        "create ticket should 2xx, got {create_status} body={create_text}"
    );
    let created: serde_json::Value =
        serde_json::from_str(&create_text).expect("create ticket JSON");
    let ticket_id = created["id"]
        .as_str()
        .expect("created ticket has id")
        .to_string();
    assert_eq!(created["title"].as_str(), Some("Server is on fire"));
    assert_eq!(
        created["company_name"].as_str(),
        Some("Acme Co"),
        "create response must resolve the company name from the JOIN"
    );
    assert_joined_fields_populated(&created, "create");

    // LIST
    let list_resp = app
        .client
        .get(app.url("/api/v1/tickets"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("send list tickets");
    assert_eq!(list_resp.status(), reqwest::StatusCode::OK);
    let list: serde_json::Value = list_resp.json().await.expect("list tickets JSON");
    let items = list["data"].as_array().expect("tickets list has data");
    let listed = items
        .iter()
        .find(|t| t["id"].as_str() == Some(&ticket_id))
        .expect("list should contain the ticket we just created");
    assert_joined_fields_populated(listed, "list");

    // GET
    let get_resp = app
        .client
        .get(app.url(&format!("/api/v1/tickets/{ticket_id}")))
        .bearer_auth(&token)
        .send()
        .await
        .expect("send get ticket");
    assert_eq!(get_resp.status(), reqwest::StatusCode::OK);
    let got: serde_json::Value = get_resp.json().await.expect("get ticket JSON");
    assert_eq!(got["title"].as_str(), Some("Server is on fire"));
    assert_joined_fields_populated(&got, "get");

    // UPDATE
    let update_resp = app
        .client
        .put(app.url(&format!("/api/v1/tickets/{ticket_id}")))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "title": "Server is now smouldering" }))
        .send()
        .await
        .expect("send update ticket");
    assert_eq!(update_resp.status(), reqwest::StatusCode::OK);
    let updated: serde_json::Value = update_resp.json().await.expect("update ticket JSON");
    assert_eq!(
        updated["title"].as_str(),
        Some("Server is now smouldering"),
        "PUT must change the title"
    );
    assert_joined_fields_populated(&updated, "update");

    // ASSIGN
    //
    // Assign to the seeded admin (the only user in the tenant). The handler
    // returns the freshly re-fetched DTO, so `assigned_to_id` must echo the
    // assignee and `assigned_to_name` must resolve via the users JOIN that
    // F3 left blank.
    let assign_resp = app
        .client
        .post(app.url(&format!("/api/v1/tickets/{ticket_id}/assign")))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "assigned_to_id": admin_id }))
        .send()
        .await
        .expect("send assign ticket");
    assert_eq!(assign_resp.status(), reqwest::StatusCode::OK);
    let assigned: serde_json::Value = assign_resp.json().await.expect("assign ticket JSON");
    assert_eq!(
        assigned["assigned_to_id"].as_str(),
        Some(admin_id.to_string().as_str()),
        "assign must set assigned_to_id to the requested user"
    );
    assert!(
        assigned["assigned_to_name"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "assign response must resolve assigned_to_name from the users JOIN, got {:?}",
        assigned["assigned_to_name"]
    );
    assert_joined_fields_populated(&assigned, "assign");

    // ADD NOTE
    let note_resp = app
        .client
        .post(app.url(&format!("/api/v1/tickets/{ticket_id}/notes")))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "content": "Operator on-site, found wet wires." }))
        .send()
        .await
        .expect("send add note");
    assert!(
        note_resp.status().is_success(),
        "add note should 2xx, got {}",
        note_resp.status()
    );
}

/// `PUT /tickets/{id}` with `company_id` moves the ticket to the target
/// company and persists it: the response echoes the new `company_id` and
/// `company_name`, and a subsequent GET reads the same value. Also
/// FK-validates the id against the tenant's companies.
#[mokosh_test]
async fn update_ticket_persists_company_id(pool: PgPool) {
    let (_admin_id, email, password) = common::seed_admin(&pool).await;
    let origin_company_id = common::seed_company_named(&pool, "Origin Co").await;
    let target_company_id = common::seed_company_named(&pool, "Target Co").await;
    let app = common::boot(pool).await;
    let token = common::login(&app, &email, &password).await;

    let created: serde_json::Value = app
        .client
        .post(app.url("/api/v1/tickets"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "title": "Printer swap",
            "company_id": origin_company_id,
            "description": "Move the LaserJet to the north office.",
            "custom_fields": {},
        }))
        .send()
        .await
        .expect("create ticket")
        .json()
        .await
        .expect("create ticket JSON");
    let ticket_id = created["id"].as_str().expect("ticket id").to_string();
    assert_eq!(
        created["company_id"].as_str(),
        Some(origin_company_id.to_string().as_str()),
    );

    // PUT body carries both company_id and contact_id: null, the exact
    // shape the SPA sends on a Company edit when the current contact is
    // not owned by the target company (invariant 1 of the editable
    // Company row).
    let update_resp = app
        .client
        .put(app.url(&format!("/api/v1/tickets/{ticket_id}")))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "company_id": target_company_id,
            "contact_id": null,
        }))
        .send()
        .await
        .expect("send update ticket");
    assert_eq!(update_resp.status(), reqwest::StatusCode::OK);
    let updated: serde_json::Value = update_resp.json().await.expect("update ticket JSON");
    assert_eq!(
        updated["company_id"].as_str(),
        Some(target_company_id.to_string().as_str()),
        "PUT must change company_id in the response DTO"
    );
    assert_eq!(
        updated["company_name"].as_str(),
        Some("Target Co"),
        "JOIN must resolve the new company_name"
    );

    let got: serde_json::Value = app
        .client
        .get(app.url(&format!("/api/v1/tickets/{ticket_id}")))
        .bearer_auth(&token)
        .send()
        .await
        .expect("get ticket")
        .json()
        .await
        .expect("get ticket JSON");
    assert_eq!(
        got["company_id"].as_str(),
        Some(target_company_id.to_string().as_str()),
        "subsequent GET must read the same new company_id"
    );
    assert_eq!(got["company_name"].as_str(), Some("Target Co"));

    // FK validation: an unknown company id is rejected, not silently kept.
    let unknown = uuid::Uuid::new_v4();
    let bad_resp = app
        .client
        .put(app.url(&format!("/api/v1/tickets/{ticket_id}")))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "company_id": unknown }))
        .send()
        .await
        .expect("send bad update");
    assert!(
        bad_resp.status().is_client_error(),
        "unknown company_id must be a 4xx, got {}",
        bad_resp.status()
    );

    // And the ticket still points at target_company_id after the failed PUT.
    let after: serde_json::Value = app
        .client
        .get(app.url(&format!("/api/v1/tickets/{ticket_id}")))
        .bearer_auth(&token)
        .send()
        .await
        .expect("get ticket after bad update")
        .json()
        .await
        .expect("after JSON");
    assert_eq!(
        after["company_id"].as_str(),
        Some(target_company_id.to_string().as_str()),
    );
}

/// editing a ticket's description records a change-history entry,
/// and the per-record history endpoint exposes it to a normal tenant member
/// with the changed field surfaced. Also pins that an unknown entity type is
/// a 404 (the whitelist guard) rather than an empty 200.
#[mokosh_test]
async fn ticket_history_records_description_edit(pool: PgPool) {
    let (_admin_id, email, password) = common::seed_admin(&pool).await;
    let company_id = common::seed_company(&pool).await;
    let app = common::boot(pool).await;
    let token = common::login(&app, &email, &password).await;

    let created: serde_json::Value = app
        .client
        .post(app.url("/api/v1/tickets"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "title": "Printer jammed",
            "company_id": company_id,
            "description": "Paper stuck in tray 2.",
            "custom_fields": {},
        }))
        .send()
        .await
        .expect("create ticket")
        .json()
        .await
        .expect("create ticket JSON");
    let ticket_id = created["id"].as_str().expect("ticket id").to_string();

    // Edit the description.
    let update_status = app
        .client
        .put(app.url(&format!("/api/v1/tickets/{ticket_id}")))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "description": "Paper stuck in tray 2 and toner low." }))
        .send()
        .await
        .expect("update ticket")
        .status();
    assert!(update_status.is_success(), "PUT description should 2xx");

    // History endpoint must surface the edit, attributing the changed field.
    let hist: serde_json::Value = app
        .client
        .get(app.url(&format!("/api/v1/audit-log/entity/tickets/{ticket_id}")))
        .bearer_auth(&token)
        .send()
        .await
        .expect("get ticket history")
        .json()
        .await
        .expect("history JSON");
    let entries = hist["data"].as_array().expect("history has data");
    let edit = entries
        .iter()
        .find(|e| {
            e["action"].as_str() == Some("update")
                && e["changed_fields"]
                    .as_array()
                    .is_some_and(|f| f.iter().any(|v| v.as_str() == Some("description")))
        })
        .expect("history must contain the description edit with changed_fields");
    assert!(
        edit["timestamp"].as_str().is_some(),
        "history entry must carry a timestamp"
    );
    // the entry must carry the before/after content of the change,
    // not just the field name.
    let desc_change = edit["changes"]
        .as_array()
        .expect("entry has a changes array")
        .iter()
        .find(|c| c["field"].as_str() == Some("description"))
        .expect("changes must include the description field");
    assert_eq!(
        desc_change["old"].as_str(),
        Some("Paper stuck in tray 2."),
        "change must carry the old description"
    );
    assert_eq!(
        desc_change["new"].as_str(),
        Some("Paper stuck in tray 2 and toner low."),
        "change must carry the new description"
    );

    // Unknown entity type is rejected by the whitelist, not silently emptied.
    let bad = app
        .client
        .get(app.url(&format!("/api/v1/audit-log/entity/secrets/{ticket_id}")))
        .bearer_auth(&token)
        .send()
        .await
        .expect("send bad-entity history");
    assert_eq!(
        bad.status(),
        reqwest::StatusCode::NOT_FOUND,
        "non-whitelisted entity type must 404"
    );
}

/// `EntityHistoryEntry.user_name` is resolved server-side by a
/// tenant-scoped JOIN on `users`, covering a named user, a user whose
/// profile name is still blank (falls back to email), a user id that no
/// longer resolves to any row ("deleted"), a NULL user id, and a user who
/// exists but in a different tenant (never resolved, even though the id
/// matches). The rows are inserted directly into `audit_log` rather than
/// produced by API calls, since the write path (which user_id lands on a
/// row) is already covered by other tests; this test is only about the read
/// side's name resolution.
#[mokosh_test]
async fn ticket_history_resolves_actor_name(pool: PgPool) {
    let (_admin_id, email, password) = common::seed_admin(&pool).await;
    let company_id = common::seed_company(&pool).await;
    let app = common::boot(pool.clone()).await;
    let token = common::login(&app, &email, &password).await;

    let created: serde_json::Value = app
        .client
        .post(app.url("/api/v1/tickets"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "title": "Actor name resolution",
            "company_id": company_id,
            "custom_fields": {},
        }))
        .send()
        .await
        .expect("create ticket")
        .json()
        .await
        .expect("create ticket JSON");
    let ticket_id: Uuid = created["id"].as_str().expect("ticket id").parse().unwrap();

    // Named user: first_name/last_name populated.
    let (named_id, _, _) = common::seed_user(
        &pool,
        common::DEFAULT_TENANT_ID,
        "named@example.com",
        "technician",
    )
    .await;

    // Empty-name user: profile name still blank (JIT-provisioned), falls
    // back to email.
    let empty_name_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, tenant_id, email, password_hash, first_name, last_name, role, status) \
         VALUES ($1, $2, $3, 'x', '', '', 'technician', 'active')",
    )
    .bind(empty_name_id)
    .bind(common::DEFAULT_TENANT_ID)
    .bind("blank-profile@example.com")
    .execute(&pool)
    .await
    .expect("seed empty-name user");

    // Another tenant's user: id exists, but not in this tenant, so the
    // tenant-scoped join must never resolve it.
    let (_other_tenant_id, other_tenant_user_id, _, _) =
        common::seed_tenant_with_admin(&pool, "tkt-1478-other-tenant").await;

    // "Deleted" user: an id that resolves to no `users` row at all. The FK
    // on `audit_log.user_id` is RESTRICT, so a real row can never go stale
    // in production (an earlier change's invariant assumes the id is trustworthy);
    // drop it here, test-DB only, to exercise the defensive `None` fallback.
    let fk_name: String = sqlx::query_scalar(
        "SELECT conname FROM pg_constraint WHERE conrelid = 'audit_log'::regclass \
         AND contype = 'f' AND conname LIKE '%user_id%'",
    )
    .fetch_one(&pool)
    .await
    .expect("find audit_log user_id FK");
    sqlx::query(&format!("ALTER TABLE audit_log DROP CONSTRAINT {fk_name}"))
        .execute(&pool)
        .await
        .expect("drop audit_log user_id FK for this test DB");
    let deleted_user_id = Uuid::new_v4();

    for (user_id, label) in [
        (Some(named_id), "named"),
        (Some(empty_name_id), "empty-name"),
        (Some(other_tenant_user_id), "other-tenant"),
        (Some(deleted_user_id), "deleted"),
        (None, "null"),
    ] {
        sqlx::query(
            "INSERT INTO audit_log (tenant_id, user_id, action, entity_type, entity_id, new_values) \
             VALUES ($1, $2, 'update', 'tickets', $3, $4)",
        )
        .bind(common::DEFAULT_TENANT_ID)
        .bind(user_id)
        .bind(ticket_id)
        .bind(serde_json::json!({ "label": label }))
        .execute(&pool)
        .await
        .expect("insert audit_log row");
    }

    let hist: serde_json::Value = app
        .client
        .get(app.url(&format!("/api/v1/audit-log/entity/tickets/{ticket_id}")))
        .bearer_auth(&token)
        .send()
        .await
        .expect("get ticket history")
        .json()
        .await
        .expect("history JSON");
    let entries = hist["data"].as_array().expect("history has data");
    let find_by_user = |id: Option<Uuid>| {
        entries
            .iter()
            .find(|e| e["user_id"].as_str().and_then(|s| s.parse::<Uuid>().ok()) == id)
            .unwrap_or_else(|| panic!("no history entry for user_id {id:?}"))
    };

    assert_eq!(
        find_by_user(Some(named_id))["user_name"].as_str(),
        Some("Test User"),
        "named user resolves to first + last name"
    );
    assert_eq!(
        find_by_user(Some(empty_name_id))["user_name"].as_str(),
        Some("blank-profile@example.com"),
        "a user with no profile name falls back to their email"
    );
    assert_eq!(
        find_by_user(Some(other_tenant_user_id))["user_name"].as_str(),
        None,
        "a user who exists only in another tenant is never resolved"
    );
    assert_eq!(
        find_by_user(Some(deleted_user_id))["user_name"].as_str(),
        None,
        "a user id with no matching row resolves to None, not an error"
    );
    assert_eq!(
        find_by_user(None)["user_name"].as_str(),
        None,
        "a NULL user_id resolves to None by contract"
    );
}

/// (an earlier change follow-up): a Status edit via the inline editor must show
/// up in the change history with the humanised field name `status`, not the
/// raw column `status_id`. The SPA capitalises for display, so a leaked `_id`
/// suffix renders as `Updated: Status id`; stripping it server-side at the
/// history read boundary gives `Updated: Status`. The stored audit row is
/// unaffected; only the rendered field label is cleaned up.
#[mokosh_test]
async fn ticket_history_humanises_status_id_field(pool: PgPool) {
    let (_admin_id, email, password) = common::seed_admin(&pool).await;
    let company_id = common::seed_company(&pool).await;
    let app = common::boot(pool).await;
    let token = common::login(&app, &email, &password).await;

    let created: serde_json::Value = app
        .client
        .post(app.url("/api/v1/tickets"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "title": "Printer jammed",
            "company_id": company_id,
            "custom_fields": {},
        }))
        .send()
        .await
        .expect("create ticket")
        .json()
        .await
        .expect("create ticket JSON");
    let ticket_id = created["id"].as_str().expect("ticket id").to_string();

    // A second status to switch the ticket to (distinct from the seeded default).
    let new_status: serde_json::Value = app
        .client
        .post(app.url("/api/v1/tickets/statuses"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "name": "Escalated",
            "color": "#ff0000",
            "is_closed": false,
            "sort_order": 99,
        }))
        .send()
        .await
        .expect("create status")
        .json()
        .await
        .expect("create status JSON");
    let new_status_id = new_status["id"].as_str().expect("status id").to_string();

    // Inline-editor Status change.
    let update_status = app
        .client
        .put(app.url(&format!("/api/v1/tickets/{ticket_id}")))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "status_id": new_status_id }))
        .send()
        .await
        .expect("update ticket status")
        .status();
    assert!(update_status.is_success(), "PUT status_id should 2xx");

    let hist: serde_json::Value = app
        .client
        .get(app.url(&format!("/api/v1/audit-log/entity/tickets/{ticket_id}")))
        .bearer_auth(&token)
        .send()
        .await
        .expect("get ticket history")
        .json()
        .await
        .expect("history JSON");
    let entries = hist["data"].as_array().expect("history has data");
    let edit = entries
        .iter()
        .find(|e| {
            e["action"].as_str() == Some("update")
                && e["changed_fields"]
                    .as_array()
                    .is_some_and(|f| f.iter().any(|v| v.as_str() == Some("status")))
        })
        .expect("history must surface the status edit under the humanised field `status`");

    // The raw column name must NOT leak into the rendered field labels.
    assert!(
        edit["changed_fields"]
            .as_array()
            .expect("changed_fields array")
            .iter()
            .all(|v| v.as_str() != Some("status_id")),
        "changed_fields must not carry the raw column `status_id`"
    );
    let status_change = edit["changes"]
        .as_array()
        .expect("entry has a changes array")
        .iter()
        .find(|c| c["field"].as_str() == Some("status"))
        .expect("changes must include the humanised `status` field");
    assert_eq!(
        status_change["field"].as_str(),
        Some("status"),
        "change field must be the humanised `status`, not `status_id`"
    );
    assert!(
        edit["timestamp"].as_str().is_some(),
        "history entry must carry a timestamp"
    );
}

/// Fetch a seeded lookup row by name from a paginated lookup endpoint and
/// return its id as a string. Panics if the named row is absent.
async fn lookup_id_by_name(app: &common::TestApp, token: &str, path: &str, name: &str) -> String {
    let body: serde_json::Value = app
        .client
        .get(app.url(path))
        .bearer_auth(token)
        .send()
        .await
        .expect("fetch lookups")
        .json()
        .await
        .expect("lookups JSON");
    body["data"]
        .as_array()
        .expect("lookups data")
        .iter()
        .find(|row| row["name"].as_str() == Some(name))
        .and_then(|row| row["id"].as_str())
        .unwrap_or_else(|| panic!("seeded lookup {name} not found at {path}"))
        .to_string()
}

/// the ticket detail page edits status / priority / assignee inline
/// by PUTting each change to `PUT /api/v1/tickets/{id}`. This pins the
/// server side of that workflow end to end:
///
///   - each field edit persists and is echoed back on the re-fetched DTO
///     (AC: "controls persist on change"),
///   - the per-record change-history feed records a distinct entry for the
///     status, priority, and assignee change with the actor's timestamp
///     (AC: "change-history feed shows entries for status / priority /
///     assignee changes"),
///   - changing priority recalculates the SLA due date (AC: "SLA
///     recalculation triggers when priority changes"). The seed's default
///     "Standard SLA" policy targets 24h resolution for Medium and 8h for
///     High (migrations/023_seed_data.sql), so promoting Medium -> High must
///     pull the due date earlier,
///   - the write is gated on authentication (AC: "must be logged in"); an
///     unauthenticated PUT is rejected.
#[mokosh_test]
async fn ticket_inline_status_priority_assignee_edits_persist_audit_and_recalc_sla(pool: PgPool) {
    let (admin_id, email, password) = common::seed_admin(&pool).await;
    let company_id = common::seed_company(&pool).await;
    let app = common::boot(pool).await;
    let token = common::login(&app, &email, &password).await;

    // CREATE: defaults to the seeded "Medium" priority, whose default-SLA
    // target is 24h resolution, so the create response carries a non-null
    // sla_due_date we can later assert shrinks.
    let created: serde_json::Value = app
        .client
        .post(app.url("/api/v1/tickets"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "title": "Mailbox migration stuck",
            "company_id": company_id,
            "description": "Cutover paused at 80%.",
            "custom_fields": {},
        }))
        .send()
        .await
        .expect("create ticket")
        .json()
        .await
        .expect("create ticket JSON");
    let ticket_id = created["id"].as_str().expect("ticket id").to_string();
    assert_eq!(created["priority"]["name"].as_str(), Some("Medium"));
    let initial_sla_due = created["sla_due_date"]
        .as_str()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .expect("create must set an SLA due date from the seeded Medium target");

    // Resolve the target lookup ids by name from the seeded lookups.
    let in_progress_id =
        lookup_id_by_name(&app, &token, "/api/v1/tickets/statuses", "In Progress").await;
    let high_priority_id =
        lookup_id_by_name(&app, &token, "/api/v1/tickets/priorities", "High").await;

    // EDIT 1: status -> In Progress.
    let after_status: serde_json::Value = app
        .client
        .put(app.url(&format!("/api/v1/tickets/{ticket_id}")))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "status_id": in_progress_id }))
        .send()
        .await
        .expect("PUT status")
        .json()
        .await
        .expect("status PUT JSON");
    assert_eq!(
        after_status["status"]["name"].as_str(),
        Some("In Progress"),
        "status edit must persist"
    );

    // EDIT 2: priority -> High. This must recalculate the SLA due date down
    // from the 24h Medium target to the 8h High target.
    let after_priority: serde_json::Value = app
        .client
        .put(app.url(&format!("/api/v1/tickets/{ticket_id}")))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "priority_id": high_priority_id }))
        .send()
        .await
        .expect("PUT priority")
        .json()
        .await
        .expect("priority PUT JSON");
    assert_eq!(
        after_priority["priority"]["name"].as_str(),
        Some("High"),
        "priority edit must persist"
    );
    let new_sla_due = after_priority["sla_due_date"]
        .as_str()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .expect("priority edit must leave an SLA due date set");
    assert!(
        new_sla_due < initial_sla_due,
        "raising priority Medium -> High must shorten the SLA due date: \
         was {initial_sla_due}, now {new_sla_due}"
    );

    // EDIT 3: assignee -> the seeded admin.
    let after_assign: serde_json::Value = app
        .client
        .put(app.url(&format!("/api/v1/tickets/{ticket_id}")))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "assigned_to_id": admin_id }))
        .send()
        .await
        .expect("PUT assignee")
        .json()
        .await
        .expect("assignee PUT JSON");
    assert_eq!(
        after_assign["assigned_to_id"].as_str(),
        Some(admin_id.to_string().as_str()),
        "assignee edit must persist"
    );
    assert!(
        after_assign["assigned_to_name"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "assignee edit must resolve assigned_to_name from the users JOIN"
    );

    // CHANGE HISTORY: the feed must carry a distinct update entry for each of
    // the three field changes, each with a timestamp.
    let hist: serde_json::Value = app
        .client
        .get(app.url(&format!("/api/v1/audit-log/entity/tickets/{ticket_id}")))
        .bearer_auth(&token)
        .send()
        .await
        .expect("get ticket history")
        .json()
        .await
        .expect("history JSON");
    let entries = hist["data"].as_array().expect("history has data");
    let has_field_entry = |field: &str| {
        entries.iter().any(|e| {
            e["action"].as_str() == Some("update")
                && e["timestamp"].as_str().is_some()
                && e["changed_fields"]
                    .as_array()
                    .is_some_and(|f| f.iter().any(|v| v.as_str() == Some(field)))
        })
    };
    assert!(
        has_field_entry("status"),
        "history must record the status change"
    );
    assert!(
        has_field_entry("priority"),
        "history must record the priority change"
    );
    assert!(
        has_field_entry("assigned to"),
        "history must record the assignee change"
    );

    // PERMISSION GATE: an unauthenticated edit is rejected (must be logged in).
    let unauth = app
        .client
        .put(app.url(&format!("/api/v1/tickets/{ticket_id}")))
        .json(&serde_json::json!({ "status_id": in_progress_id }))
        .send()
        .await
        .expect("send unauthenticated PUT");
    assert_eq!(
        unauth.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "an unauthenticated ticket edit must be 401"
    );
}

// ============================================================================
// ticket lookup management CRUD (statuses, priorities, types,
// queues, categories).
// ============================================================================

/// Full create/list/update/delete cycle for a ticket status, plus the
/// re-delete 404. Exercises the admin-gated mutation routes end to end.
#[mokosh_test]
async fn lookup_status_crud_lifecycle(pool: PgPool) {
    let (_admin_id, email, password) = common::seed_admin(&pool).await;
    let app = common::boot(pool).await;
    let token = common::login(&app, &email, &password).await;

    // CREATE
    let create_resp = app
        .client
        .post(app.url("/api/v1/tickets/statuses"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "name": "Escalated",
            "color": "#ff0000",
            "is_closed": false,
            "sort_order": 42,
        }))
        .send()
        .await
        .expect("send create status");
    assert_eq!(
        create_resp.status(),
        reqwest::StatusCode::OK,
        "create status should 2xx"
    );
    let created: serde_json::Value = create_resp.json().await.expect("create status JSON");
    let status_id = created["id"].as_str().expect("status id").to_string();
    assert_eq!(created["name"].as_str(), Some("Escalated"));
    assert_eq!(created["sort_order"].as_i64(), Some(42));

    // LIST contains it
    let list_resp = app
        .client
        .get(app.url("/api/v1/tickets/statuses?per_page=100"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("send list statuses");
    let list: serde_json::Value = list_resp.json().await.expect("list statuses JSON");
    assert!(
        list["data"]
            .as_array()
            .expect("statuses data")
            .iter()
            .any(|s| s["id"].as_str() == Some(&status_id)),
        "list must contain the created status"
    );

    // UPDATE
    let update_resp = app
        .client
        .put(app.url(&format!("/api/v1/tickets/statuses/{status_id}")))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "name": "Escalated (P1)",
            "color": "#cc0000",
            "is_closed": true,
            "sort_order": 7,
        }))
        .send()
        .await
        .expect("send update status");
    assert_eq!(update_resp.status(), reqwest::StatusCode::OK);
    let updated: serde_json::Value = update_resp.json().await.expect("update status JSON");
    assert_eq!(updated["name"].as_str(), Some("Escalated (P1)"));
    assert_eq!(updated["is_closed"].as_bool(), Some(true));

    // DELETE
    let del_resp = app
        .client
        .delete(app.url(&format!("/api/v1/tickets/statuses/{status_id}")))
        .bearer_auth(&token)
        .send()
        .await
        .expect("send delete status");
    assert!(
        del_resp.status().is_success(),
        "delete status should 2xx, got {}",
        del_resp.status()
    );

    // Re-delete is 404
    let redel_resp = app
        .client
        .delete(app.url(&format!("/api/v1/tickets/statuses/{status_id}")))
        .bearer_auth(&token)
        .send()
        .await
        .expect("send re-delete status");
    assert_eq!(
        redel_resp.status(),
        reqwest::StatusCode::NOT_FOUND,
        "deleting an absent status must 404"
    );
}

/// Setting a new default status clears the previously-seeded default, so a
/// tenant never carries two defaults at once.
#[mokosh_test]
async fn setting_new_default_status_clears_prior(pool: PgPool) {
    let (_admin_id, email, password) = common::seed_admin(&pool).await;
    let app = common::boot(pool).await;
    let token = common::login(&app, &email, &password).await;

    // Create a fresh status flagged default.
    let create_resp = app
        .client
        .post(app.url("/api/v1/tickets/statuses"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "name": "Brand New Default",
            "color": "#00aa00",
            "is_default": true,
        }))
        .send()
        .await
        .expect("send create default status");
    assert_eq!(create_resp.status(), reqwest::StatusCode::OK);
    let new_default_id = create_resp.json::<serde_json::Value>().await.expect("json")["id"]
        .as_str()
        .expect("id")
        .to_string();

    // Exactly one default remains, and it is the new one.
    let list: serde_json::Value = app
        .client
        .get(app.url("/api/v1/tickets/statuses?per_page=100"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("send list statuses")
        .json()
        .await
        .expect("list statuses JSON");
    let defaults: Vec<&serde_json::Value> = list["data"]
        .as_array()
        .expect("statuses data")
        .iter()
        .filter(|s| s["is_default"].as_bool() == Some(true))
        .collect();
    assert_eq!(
        defaults.len(),
        1,
        "exactly one status may be default, found {}",
        defaults.len()
    );
    assert_eq!(
        defaults[0]["id"].as_str(),
        Some(new_default_id.as_str()),
        "the new status must be the sole default"
    );
}

/// Deleting a lookup still referenced by a ticket returns 409, not 500 (and
/// not a silent FK 500 from Postgres).
#[mokosh_test]
async fn delete_status_referenced_by_ticket_returns_409(pool: PgPool) {
    let (_admin_id, email, password) = common::seed_admin(&pool).await;
    let company_id = common::seed_company(&pool).await;
    let app = common::boot(pool).await;
    let token = common::login(&app, &email, &password).await;

    // Create a ticket; it adopts the seeded default status.
    let created: serde_json::Value = app
        .client
        .post(app.url("/api/v1/tickets"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "title": "Reference holder",
            "company_id": company_id,
            "custom_fields": {},
        }))
        .send()
        .await
        .expect("send create ticket")
        .json()
        .await
        .expect("create ticket JSON");
    let status_id = created["status"]["id"]
        .as_str()
        .expect("ticket status id")
        .to_string();

    let del_resp = app
        .client
        .delete(app.url(&format!("/api/v1/tickets/statuses/{status_id}")))
        .bearer_auth(&token)
        .send()
        .await
        .expect("send delete referenced status");
    assert_eq!(
        del_resp.status(),
        reqwest::StatusCode::CONFLICT,
        "deleting a status a ticket still references must 409, got {}",
        del_resp.status()
    );
}

/// Category create + child-via-parent + cross-tenant/self parent rejection.
#[mokosh_test]
async fn category_crud_and_parent_validation(pool: PgPool) {
    let (_admin_id, email, password) = common::seed_admin(&pool).await;
    let app = common::boot(pool).await;
    let token = common::login(&app, &email, &password).await;

    // Parent category.
    let parent: serde_json::Value = app
        .client
        .post(app.url("/api/v1/tickets/categories"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "name": "Hardware" }))
        .send()
        .await
        .expect("send create parent category")
        .json()
        .await
        .expect("parent category JSON");
    let parent_id = parent["id"].as_str().expect("parent id").to_string();
    assert!(
        parent["parent_name"].is_null(),
        "a root category has no parent_name"
    );

    // Child referencing the parent.
    let child_resp = app
        .client
        .post(app.url("/api/v1/tickets/categories"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "name": "Laptops", "parent_id": parent_id }))
        .send()
        .await
        .expect("send create child category");
    assert_eq!(child_resp.status(), reqwest::StatusCode::OK);
    let child_json = child_resp
        .json::<serde_json::Value>()
        .await
        .expect("child JSON");
    assert_eq!(
        child_json["parent_name"].as_str(),
        Some("Hardware"),
        "a child category resolves its parent's name"
    );
    let child_id = child_json["id"].as_str().expect("child id").to_string();

    // List shows both.
    let list: serde_json::Value = app
        .client
        .get(app.url("/api/v1/tickets/categories?per_page=100"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("send list categories")
        .json()
        .await
        .expect("list categories JSON");
    let ids: Vec<&str> = list["data"]
        .as_array()
        .expect("categories data")
        .iter()
        .filter_map(|c| c["id"].as_str())
        .collect();
    assert!(ids.contains(&parent_id.as_str()) && ids.contains(&child_id.as_str()));
    let listed_child = list["data"]
        .as_array()
        .expect("categories data")
        .iter()
        .find(|c| c["id"].as_str() == Some(child_id.as_str()))
        .expect("child listed");
    assert_eq!(
        listed_child["parent_name"].as_str(),
        Some("Hardware"),
        "the list read resolves parent_name via the same join, no follow-up query"
    );

    // A parent_id that is not a category in this tenant is rejected (400).
    let unknown_parent = uuid::Uuid::new_v4();
    let bad_parent = app
        .client
        .post(app.url("/api/v1/tickets/categories"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "name": "Orphan", "parent_id": unknown_parent }))
        .send()
        .await
        .expect("send create with bad parent");
    assert_eq!(
        bad_parent.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "an unknown parent_id must 400"
    );

    // A category cannot be its own parent (400).
    let self_parent = app
        .client
        .put(app.url(&format!("/api/v1/tickets/categories/{child_id}")))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "name": "Laptops", "parent_id": child_id }))
        .send()
        .await
        .expect("send self-parent update");
    assert_eq!(
        self_parent.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "a self-referential parent_id must 400"
    );
}

/// A non-admin (technician) is refused on the lookup mutation routes; reads
/// stay open to any authenticated member.
#[mokosh_test]
async fn non_admin_cannot_mutate_lookups(pool: PgPool) {
    let (_tech_id, email, password) = common::seed_user(
        &pool,
        common::DEFAULT_TENANT_ID,
        "tech@example.com",
        "technician",
    )
    .await;
    let app = common::boot(pool).await;
    let token = common::login(&app, &email, &password).await;

    // Read is allowed.
    let list = app
        .client
        .get(app.url("/api/v1/tickets/statuses"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("send list statuses");
    assert_eq!(list.status(), reqwest::StatusCode::OK);

    // Write is forbidden.
    let create = app
        .client
        .post(app.url("/api/v1/tickets/statuses"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "name": "Nope", "color": "#000000" }))
        .send()
        .await
        .expect("send create status as technician");
    assert_eq!(
        create.status(),
        reqwest::StatusCode::FORBIDDEN,
        "a technician must not create a status"
    );
}

/// Priority create + update exercises the `sla_multiplier` f64 -> DECIMAL(3,2)
/// binding (the lookup whose numeric column is most likely to trip an
/// encode/decode mismatch) and the priority default-clearing invariant.
#[mokosh_test]
async fn lookup_priority_crud_and_default(pool: PgPool) {
    let (_admin_id, email, password) = common::seed_admin(&pool).await;
    let app = common::boot(pool).await;
    let token = common::login(&app, &email, &password).await;

    // CREATE with a non-integer multiplier and default flag.
    let created: serde_json::Value = app
        .client
        .post(app.url("/api/v1/tickets/priorities"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "name": "Critical",
            "color": "#ff0000",
            "icon": "alert",
            "sla_multiplier": 1.5,
            "is_default": true,
        }))
        .send()
        .await
        .expect("send create priority")
        .json()
        .await
        .expect("create priority JSON");
    let priority_id = created["id"].as_str().expect("priority id").to_string();
    assert_eq!(created["sla_multiplier"].as_f64(), Some(1.5));

    // The new priority is now the sole default.
    let list: serde_json::Value = app
        .client
        .get(app.url("/api/v1/tickets/priorities?per_page=100"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("send list priorities")
        .json()
        .await
        .expect("list priorities JSON");
    let defaults = list["data"]
        .as_array()
        .expect("priorities data")
        .iter()
        .filter(|p| p["is_default"].as_bool() == Some(true))
        .count();
    assert_eq!(defaults, 1, "exactly one default priority");

    // UPDATE round-trips the multiplier.
    let updated: serde_json::Value = app
        .client
        .put(app.url(&format!("/api/v1/tickets/priorities/{priority_id}")))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "name": "Critical",
            "color": "#ee0000",
            "sla_multiplier": 2.25,
            "is_default": true,
        }))
        .send()
        .await
        .expect("send update priority")
        .json()
        .await
        .expect("update priority JSON");
    assert_eq!(updated["sla_multiplier"].as_f64(), Some(2.25));

    // An out-of-range multiplier (> DECIMAL(3,2) max) is rejected by request
    // validation (422) before it can reach Postgres, never a 500.
    let bad = app
        .client
        .post(app.url("/api/v1/tickets/priorities"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "name": "Overflow",
            "color": "#000000",
            "sla_multiplier": 99.9,
        }))
        .send()
        .await
        .expect("send overflow priority");
    assert_eq!(
        bad.status(),
        reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        "an over-range sla_multiplier must be a validation 422, not a 500"
    );
}

/// A transitive parent cycle (A -> B, then re-parent A under B) is rejected,
/// not just the depth-1 self-parent case.
#[mokosh_test]
async fn category_transitive_cycle_rejected(pool: PgPool) {
    let (_admin_id, email, password) = common::seed_admin(&pool).await;
    let app = common::boot(pool).await;
    let token = common::login(&app, &email, &password).await;

    let mk = |body: serde_json::Value| {
        let app = &app;
        let token = &token;
        async move {
            app.client
                .post(app.url("/api/v1/tickets/categories"))
                .bearer_auth(token)
                .json(&body)
                .send()
                .await
                .expect("send create category")
                .json::<serde_json::Value>()
                .await
                .expect("category JSON")
        }
    };

    // A is the root; B is a child of A.
    let a = mk(serde_json::json!({ "name": "A" })).await;
    let a_id = a["id"].as_str().expect("a id").to_string();
    let b = mk(serde_json::json!({ "name": "B", "parent_id": a_id })).await;
    let b_id = b["id"].as_str().expect("b id").to_string();

    // Re-parenting A under B (its own descendant) would close a cycle.
    let cycle = app
        .client
        .put(app.url(&format!("/api/v1/tickets/categories/{a_id}")))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "name": "A", "parent_id": b_id }))
        .send()
        .await
        .expect("send cycle update");
    assert_eq!(
        cycle.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "a transitive parent cycle must 400"
    );
}

/// schema hardening: the composite `(tenant_id, parent_id)` FK added
/// in migration 047 rejects a cross-tenant parent at the database layer, even
/// for a write that bypasses the service-layer `validate_fk` guard. Same-tenant
/// parenting still works.
#[mokosh_test]
async fn category_parent_cross_tenant_blocked_at_db(pool: PgPool) {
    let (tenant_b, _u, _e, _p) = common::seed_tenant_with_admin(&pool, "tenant-b").await;

    // Root category in the default tenant (tenant A).
    let parent_a = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO ticket_categories (id, tenant_id, name) VALUES ($1, $2, 'A-root')")
        .bind(parent_a)
        .bind(common::DEFAULT_TENANT_ID)
        .execute(&pool)
        .await
        .expect("insert tenant-A root category");

    // Same-tenant child is allowed.
    sqlx::query(
        "INSERT INTO ticket_categories (id, tenant_id, parent_id, name) VALUES ($1, $2, $3, 'A-child')",
    )
    .bind(uuid::Uuid::new_v4())
    .bind(common::DEFAULT_TENANT_ID)
    .bind(parent_a)
    .execute(&pool)
    .await
    .expect("same-tenant child must be allowed");

    // A tenant-B category parented under tenant A's row must violate the FK.
    let res = sqlx::query(
        "INSERT INTO ticket_categories (id, tenant_id, parent_id, name) VALUES ($1, $2, $3, 'B-bad')",
    )
    .bind(uuid::Uuid::new_v4())
    .bind(tenant_b)
    .bind(parent_a)
    .execute(&pool)
    .await;
    let err = res.expect_err("cross-tenant parent must violate the composite FK");
    let code = err
        .as_database_error()
        .and_then(|d| d.code())
        .map(|c| c.into_owned());
    assert_eq!(
        code.as_deref(),
        Some("23503"),
        "expected a foreign-key violation, got {err}"
    );
}

/// an explicit `priority_id` on POST /api/v1/tickets must round-trip
/// unchanged into the persisted row.
///
/// External review reproduced "select Priority = High on New Ticket, ticket
/// saves as Medium". Medium is the seeded *default* priority, so the symptom
/// is the create path falling back to the default whenever `priority_id` is
/// dropped before it reaches the DB. This test pins the server half of the
/// round-trip: for every available priority we create a ticket with that
/// explicit `priority_id`, then assert both the create response and a fresh
/// GET carry that exact id+name, never the default. If this stays green, the
/// regression lives in the SPA form binding (it omits `priority_id`), not in
/// the backend.
#[mokosh_test]
async fn create_ticket_round_trips_every_priority(pool: PgPool) {
    let (_admin_id, email, password) = common::seed_admin(&pool).await;
    let company_id = common::seed_company(&pool).await;
    let app = common::boot(pool).await;
    let token = common::login(&app, &email, &password).await;

    // Enumerate the priorities the tenant actually offers, exactly as the
    // New Ticket dropdown would populate itself.
    let prio_resp = app
        .client
        .get(app.url("/api/v1/tickets/priorities?per_page=100"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("send list priorities");
    assert_eq!(prio_resp.status(), reqwest::StatusCode::OK);
    let prio_json: serde_json::Value = prio_resp.json().await.expect("priorities JSON");
    let priorities = prio_json["data"]
        .as_array()
        .expect("priorities list has data");
    assert!(
        priorities.len() >= 2,
        "need at least two priorities to prove non-default round-trip, got {}",
        priorities.len()
    );

    for prio in priorities {
        let prio_id = prio["id"].as_str().expect("priority id").to_string();
        let prio_name = prio["name"].as_str().expect("priority name").to_string();

        // CREATE with an explicit priority. `custom_fields` is sent as `{}`
        // for the same NOT NULL reason documented in the happy-path test.
        let create_body = serde_json::json!({
            "title": format!("Priority round-trip: {prio_name}"),
            "company_id": company_id,
            "priority_id": prio_id,
            "custom_fields": {},
        });
        let create_resp = app
            .client
            .post(app.url("/api/v1/tickets"))
            .bearer_auth(&token)
            .json(&create_body)
            .send()
            .await
            .expect("send create ticket");
        let create_status = create_resp.status();
        let create_text = create_resp.text().await.expect("create ticket body");
        assert!(
            create_status.is_success(),
            "create ticket should 2xx, got {create_status} body={create_text}"
        );
        let created: serde_json::Value =
            serde_json::from_str(&create_text).expect("create ticket JSON");
        let ticket_id = created["id"]
            .as_str()
            .expect("created ticket has id")
            .to_string();

        // The create response must echo the selected priority, never the
        // tenant default.
        assert_eq!(
            created["priority"]["id"].as_str(),
            Some(prio_id.as_str()),
            "create response priority.id must equal the selected priority for {prio_name}"
        );
        assert_eq!(
            created["priority"]["name"].as_str(),
            Some(prio_name.as_str()),
            "create response priority.name must equal the selected priority"
        );
        // No regression on other fields persisted in the same submit.
        assert_eq!(
            created["company_name"].as_str(),
            Some("Acme Co"),
            "company must still resolve via the JOIN"
        );
        assert_joined_fields_populated(&created, &format!("create:{prio_name}"));

        // GET it back fresh to prove the value is in the DB row, not merely
        // reflected by the create handler.
        let get_resp = app
            .client
            .get(app.url(&format!("/api/v1/tickets/{ticket_id}")))
            .bearer_auth(&token)
            .send()
            .await
            .expect("send get ticket");
        assert_eq!(get_resp.status(), reqwest::StatusCode::OK);
        let got: serde_json::Value = get_resp.json().await.expect("get ticket JSON");
        assert_eq!(
            got["priority"]["id"].as_str(),
            Some(prio_id.as_str()),
            "persisted priority.id must equal the selected priority for {prio_name}"
        );
        assert_eq!(
            got["priority"]["name"].as_str(),
            Some(prio_name.as_str()),
            "persisted priority.name must equal the selected priority for {prio_name}"
        );
    }
}

/// the `team_id` ticket filter actually filters, a "my teams" scope
/// returns the union of the caller's teams, and a cross-tenant `team_id` is
/// rejected rather than leaking another tenant's (or team's) tickets.
///
/// The IT / HR / service-vendor split is modeled as distinct `teams` rows, so
/// the test seeds two teams in the caller's tenant, makes the caller a member
/// of both, and tags three tickets: one IT, one HR, one teamless. Team
/// assignment is done with a direct `UPDATE` because the create-DTO path is
/// covered elsewhere and here we only need rows carrying a specific `team_id`.
#[mokosh_test]
async fn ticket_team_scope_filter(pool: sqlx::PgPool) {
    use uuid::Uuid;

    let (admin_id, email, password) = common::seed_admin(&pool).await;
    let company_id = common::seed_company(&pool).await;

    // Two teams in the caller's tenant; the caller is a member of both.
    let it_team = Uuid::new_v4();
    let hr_team = Uuid::new_v4();
    for (id, name) in [(it_team, "IT"), (hr_team, "HR")] {
        sqlx::query("INSERT INTO teams (id, tenant_id, name) VALUES ($1, $2, $3)")
            .bind(id)
            .bind(common::DEFAULT_TENANT_ID)
            .bind(name)
            .execute(&pool)
            .await
            .expect("seed team");
        sqlx::query("INSERT INTO team_members (tenant_id, team_id, user_id) VALUES ($1, $2, $3)")
            .bind(common::DEFAULT_TENANT_ID)
            .bind(id)
            .bind(admin_id)
            .execute(&pool)
            .await
            .expect("seed team member");
    }

    // A team in a DIFFERENT tenant, to prove cross-tenant rejection.
    let (other_tenant, _ou, _oe, _op) = common::seed_tenant_with_admin(&pool, "tkt406-other").await;
    let foreign_team = Uuid::new_v4();
    sqlx::query("INSERT INTO teams (id, tenant_id, name) VALUES ($1, $2, $3)")
        .bind(foreign_team)
        .bind(other_tenant)
        .bind("Foreign")
        .execute(&pool)
        .await
        .expect("seed foreign team");

    let app = common::boot(pool.clone()).await;
    let token = common::login(&app, &email, &password).await;

    // Create three tickets, then tag teams via SQL: 0 -> IT, 1 -> HR, 2 -> none.
    let mut ids = Vec::new();
    for n in 0..3 {
        let body = serde_json::json!({
            "title": format!("Team ticket {n}"),
            "company_id": company_id,
            "custom_fields": {},
        });
        let resp = app
            .client
            .post(app.url("/api/v1/tickets"))
            .bearer_auth(&token)
            .json(&body)
            .send()
            .await
            .expect("create ticket");
        assert!(resp.status().is_success(), "create ticket should 2xx");
        let v: serde_json::Value = resp.json().await.expect("create JSON");
        ids.push(v["id"].as_str().expect("ticket id").to_string());
    }
    for (idx, team) in [(0usize, it_team), (1usize, hr_team)] {
        sqlx::query("UPDATE tickets SET team_id = $1 WHERE id = $2::uuid")
            .bind(team)
            .bind(&ids[idx])
            .execute(&pool)
            .await
            .expect("tag ticket team");
    }

    // Helper: GET the list with a query string, return the id set.
    let list_ids = |query: String| {
        let app = &app;
        let token = &token;
        async move {
            let resp = app
                .client
                .get(app.url(&format!("/api/v1/tickets?{query}")))
                .bearer_auth(token)
                .send()
                .await
                .expect("list tickets");
            (
                resp.status(),
                resp.json::<serde_json::Value>().await.expect("list JSON"),
            )
        }
    };

    // team_id filter: only the IT-tagged ticket comes back.
    let (status, body) = list_ids(format!("team_id={it_team}")).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let data = body["data"].as_array().expect("data array");
    let got: Vec<&str> = data.iter().filter_map(|t| t["id"].as_str()).collect();
    assert_eq!(
        got,
        vec![ids[0].as_str()],
        "team_id filter must return only the IT-team ticket, got {got:?}"
    );

    // my_teams scope: the caller belongs to IT and HR, so the union of both
    // tagged tickets comes back, but never the teamless ticket.
    let (status, body) = list_ids("my_teams=true".to_string()).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let data = body["data"].as_array().expect("data array");
    let mut got: Vec<&str> = data.iter().filter_map(|t| t["id"].as_str()).collect();
    got.sort_unstable();
    let mut want = vec![ids[0].as_str(), ids[1].as_str()];
    want.sort_unstable();
    assert_eq!(
        got, want,
        "my_teams must return the union of the caller's IT + HR tickets, got {got:?}"
    );

    // Cross-tenant team_id: rejected (4xx), never another tenant's data.
    let (status, _body) = list_ids(format!("team_id={foreign_team}")).await;
    assert!(
        status.is_client_error(),
        "a team_id outside the caller's tenant must be rejected, got {status}"
    );
}

#[mokosh_test]
async fn list_filters_by_contact_id(pool: PgPool) {
    // the SQL builder previously ignored `filter.contact_id`,
    // so the SPA's contact-detail "Recent Tickets" rail rendered every
    // tenant ticket instead of the contact's. Pin the round-trip.
    let (_admin_id, email, password) = common::seed_admin(&pool).await;
    let company_id = common::seed_company(&pool).await;

    // Two contacts under the same company; only contact_a will be linked
    // to the ticket. contact_b is the negative case.
    let contact_a = uuid::Uuid::new_v4();
    let contact_b = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO contacts (id, tenant_id, company_id, first_name, last_name) \
         VALUES ($1, $2, $3, 'Alice', 'Anchor'), ($4, $2, $3, 'Bob', 'Backup')",
    )
    .bind(contact_a)
    .bind(common::DEFAULT_TENANT_ID)
    .bind(company_id)
    .bind(contact_b)
    .execute(&pool)
    .await
    .expect("seed contacts");

    let app = common::boot(pool.clone()).await;
    let token = common::login(&app, &email, &password).await;

    // Ticket tied to contact_a.
    let create_resp = app
        .client
        .post(app.url("/api/v1/tickets"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "title": "Printer offline",
            "company_id": company_id,
            "contact_id": contact_a,
            "custom_fields": {},
        }))
        .send()
        .await
        .expect("create ticket");
    assert!(
        create_resp.status().is_success(),
        "create should 2xx; got {}",
        create_resp.status()
    );
    let created: serde_json::Value = create_resp.json().await.expect("create json");
    let ticket_id = created["id"].as_str().expect("ticket id").to_string();

    let list_for = |contact: uuid::Uuid| {
        let url = app.url(&format!("/api/v1/tickets?contact_id={contact}"));
        let client = app.client.clone();
        let token = token.clone();
        async move {
            client
                .get(url)
                .bearer_auth(&token)
                .send()
                .await
                .expect("list tickets")
                .json::<serde_json::Value>()
                .await
                .expect("list json")
        }
    };

    // contact_a returns the ticket.
    let body = list_for(contact_a).await;
    let items_a = body["data"].as_array().expect("list data");
    let got_a: Vec<&str> = items_a.iter().filter_map(|t| t["id"].as_str()).collect();
    assert_eq!(
        got_a,
        vec![ticket_id.as_str()],
        "contact_a filter must return only the linked ticket; got {got_a:?}"
    );

    // contact_b returns nothing.
    let body = list_for(contact_b).await;
    let items_b = body["data"].as_array().expect("list data");
    assert!(
        items_b.is_empty(),
        "contact_b filter must return no rows; got {items_b:?}"
    );

    // No filter at all returns the ticket (so we know the dataset is non-empty).
    let no_filter: serde_json::Value = app
        .client
        .get(app.url("/api/v1/tickets"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("list all")
        .json()
        .await
        .expect("list all json");
    let items_all = no_filter["data"].as_array().expect("list data");
    assert!(
        items_all
            .iter()
            .any(|t| t["id"].as_str() == Some(ticket_id.as_str())),
        "unfiltered list must include the seeded ticket"
    );
}

use uuid::Uuid;

/// Seed a company with a chosen name, for the search tests.
async fn seed_named_company(pool: &PgPool, name: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO companies (id, tenant_id, name) VALUES ($1, $2, $3)")
        .bind(id)
        .bind(common::DEFAULT_TENANT_ID)
        .bind(name)
        .execute(pool)
        .await
        .expect("seed named company");
    id
}

/// `?q=` matches the company and the assignee, not only the title and
/// the ticket number.
///
/// The SPA's ticket list searches all four in the browser. Moving that search
/// server-side so the list can be paged would, on the old
/// predicate, have quietly stopped finding tickets by client name - the way
/// most people look for a ticket.
///
/// The company and assignee arms are correlated `EXISTS`, not joins, and the
/// last assertion is why: an INNER JOIN to `users` would drop every unassigned
/// ticket, turning a search into a filter nobody asked for.
#[mokosh_test]
async fn ticket_search_matches_company_and_assignee(pool: PgPool) {
    let (admin_id, email, password) = common::seed_admin(&pool).await;
    let northwind = seed_named_company(&pool, "Northwind Traders").await;
    let other = seed_named_company(&pool, "Contoso").await;
    let app = common::boot(pool).await;
    let token = common::login(&app, &email, &password).await;

    let create = |title: &str, company: Uuid, assignee: Option<Uuid>| {
        let client = app.client.clone();
        let url = app.url("/api/v1/tickets");
        let token = token.clone();
        let mut body = serde_json::json!({
            "title": title,
            "company_id": company,
            "custom_fields": {},
        });
        if let Some(a) = assignee {
            body["assigned_to_id"] = serde_json::json!(a);
        }
        async move {
            let resp = client
                .post(url)
                .bearer_auth(token)
                .json(&body)
                .send()
                .await
                .expect("create ticket");
            assert!(resp.status().is_success(), "got {}", resp.status());
        }
    };

    create("Printer jam", northwind, None).await;
    create("Mailbox full", other, Some(admin_id)).await;
    create("Unassigned and unrelated", other, None).await;

    let search = |q: &str| {
        let client = app.client.clone();
        let url = app.url(&format!("/api/v1/tickets?q={q}"));
        let token = token.clone();
        async move {
            let resp = client
                .get(url)
                .bearer_auth(token)
                .send()
                .await
                .expect("search tickets");
            assert!(resp.status().is_success(), "got {}", resp.status());
            let v: serde_json::Value = resp.json().await.expect("tickets JSON");
            let titles: Vec<String> = v["data"]
                .as_array()
                .expect("data array")
                .iter()
                .map(|t| t["title"].as_str().unwrap_or_default().to_string())
                .collect();
            let total = v["meta"]["total"].as_u64().unwrap_or_default();
            (titles, total)
        }
    };

    // Title still matches.
    let (titles, total) = search("Printer").await;
    assert_eq!(titles, vec!["Printer jam".to_string()]);
    assert_eq!(total, 1, "the count query must apply the same predicate");

    // The company name matches, which it did not before.
    let (titles, total) = search("Northwind").await;
    assert_eq!(titles, vec!["Printer jam".to_string()]);
    assert_eq!(total, 1);

    // The assignee's name matches. `seed_admin` names the user Admin User.
    let (titles, _) = search("Admin").await;
    assert_eq!(titles, vec!["Mailbox full".to_string()]);

    // And the search still excludes: three tickets exist, one matches.
    let (titles, total) = search("Contoso").await;
    assert_eq!(total, 2, "both Contoso tickets, assigned or not");
    assert!(
        titles.contains(&"Unassigned and unrelated".to_string()),
        "an unassigned ticket must not be dropped by the assignee arm, got {titles:?}"
    );
}

/// the columns the SPA's ticket list offers are sortable.
///
/// Before this, `order_by`'s allow-list held none of them, and an unknown field
/// is dropped in favour of the default - so a client that started sending
/// `sort=company_name` would have got `created_at DESC` and a 200. A page that
/// looks sorted and is not is worse than one that cannot sort.
#[mokosh_test]
async fn ticket_list_sorts_by_the_columns_the_client_offers(pool: PgPool) {
    let (_admin_id, email, password) = common::seed_admin(&pool).await;
    let zeta = seed_named_company(&pool, "Zeta Industries").await;
    let alpha = seed_named_company(&pool, "Alpha Corp").await;
    let app = common::boot(pool).await;
    let token = common::login(&app, &email, &password).await;

    for (title, company) in [("First ticket", zeta), ("Second ticket", alpha)] {
        let resp = app
            .client
            .post(app.url("/api/v1/tickets"))
            .bearer_auth(&token)
            .json(&serde_json::json!({
                "title": title,
                "company_id": company,
                "custom_fields": {},
            }))
            .send()
            .await
            .expect("create ticket");
        assert!(resp.status().is_success(), "got {}", resp.status());
    }

    let sorted = |sort: &str, dir: &str| {
        let client = app.client.clone();
        let url = app.url(&format!("/api/v1/tickets?sort={sort}&sort_dir={dir}"));
        let token = token.clone();
        async move {
            let resp = client
                .get(url)
                .bearer_auth(token)
                .send()
                .await
                .expect("list tickets");
            assert!(resp.status().is_success(), "got {}", resp.status());
            let v: serde_json::Value = resp.json().await.expect("tickets JSON");
            v["data"]
                .as_array()
                .expect("data array")
                .iter()
                .map(|t| t["company_name"].as_str().unwrap_or_default().to_string())
                .collect::<Vec<_>>()
        }
    };

    assert_eq!(
        sorted("company_name", "asc").await,
        vec!["Alpha Corp".to_string(), "Zeta Industries".to_string()],
        "sorting by the joined company name must actually order by it"
    );
    assert_eq!(
        sorted("company_name", "desc").await,
        vec!["Zeta Industries".to_string(), "Alpha Corp".to_string()],
        "and must respect the direction"
    );

    // The guard the mapped allow-list exists for: the SQL expression is not
    // itself an accepted key, so a client cannot name a column.
    // An earlier change changed what that refusal looks like. An earlier change asserted here
    // that an unaccepted key "still returns the page", because `order_by`
    // silently sorted by the default. It is now a 422 that says so.
    let resp = app
        .client
        .get(app.url("/api/v1/tickets?sort=co.name"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("list tickets with a SQL expression as the sort key");
    assert_eq!(resp.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
}

/// a parent's children are asked for, not filtered client-side.
///
/// The parent is set here with SQL rather than through the create route,
/// because that route takes `parent_ticket_id` only from an earlier change; what is
/// under test is the filter and the column on the list row.
#[mokosh_test]
async fn the_ticket_list_filters_by_parent(pool: PgPool) {
    let (_admin_id, email, password) = common::seed_admin(&pool).await;
    let company_id = common::seed_company(&pool).await;
    let app = common::boot(pool.clone()).await;
    let token = common::login(&app, &email, &password).await;

    let create = |title: &'static str| {
        let app = &app;
        let token = &token;
        async move {
            let resp = app
                .client
                .post(app.url("/api/v1/tickets"))
                .bearer_auth(token)
                .json(&serde_json::json!({
                    "title": title,
                    "company_id": company_id,
                    "custom_fields": {},
                }))
                .send()
                .await
                .expect("create ticket");
            assert!(resp.status().is_success(), "create {title}");
            let body: serde_json::Value = resp.json().await.expect("ticket json");
            uuid::Uuid::parse_str(body["id"].as_str().expect("id")).expect("uuid")
        }
    };
    let parent = create("New starters: 2 people").await;
    let first = create("New starter: Jane").await;
    let second = create("New starter: Omar").await;
    let unrelated = create("Printer jam").await;

    sqlx::query("UPDATE tickets SET parent_ticket_id = $1 WHERE id = ANY($2)")
        .bind(parent)
        .bind(vec![first, second])
        .execute(&pool)
        .await
        .expect("attach the children");

    let children = |parent_id: uuid::Uuid| {
        let app = &app;
        let token = &token;
        async move {
            let resp = app
                .client
                .get(app.url(&format!("/api/v1/tickets?parent_ticket_id={parent_id}")))
                .bearer_auth(token)
                .send()
                .await
                .expect("list children");
            assert_eq!(resp.status(), reqwest::StatusCode::OK);
            let body: serde_json::Value = resp.json().await.expect("list json");
            body["data"].as_array().cloned().unwrap_or_default()
        }
    };

    let rows = children(parent).await;
    let ids: Vec<String> = rows
        .iter()
        .map(|t| t["id"].as_str().unwrap_or_default().to_string())
        .collect();
    assert_eq!(ids.len(), 2, "the two children only: {rows:?}");
    assert!(ids.contains(&first.to_string()) && ids.contains(&second.to_string()));
    assert!(!ids.contains(&unrelated.to_string()));
    // The row says what it belongs to, so a list does not need a second read.
    assert!(rows
        .iter()
        .all(|t| t["parent_ticket_id"].as_str() == Some(&parent.to_string())));

    // A parent nobody has, and one from another tenant, both match nothing
    // rather than reaching across.
    let (other_tenant, _, _, _) = common::seed_tenant_with_admin(&pool, "other-msp-1368").await;
    let foreign = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO tickets (id, tenant_id, ticket_number, title, company_id, status_id, \
                              priority_id, queue_id, created_by_id) \
         SELECT $1, $2, 'T-1368', 'Foreign parent', c.id, s.id, p.id, q.id, u.id \
         FROM companies c, ticket_statuses s, ticket_priorities p, ticket_queues q, users u \
         WHERE c.tenant_id = $2 AND s.tenant_id = $2 AND p.tenant_id = $2 \
           AND q.tenant_id = $2 AND u.tenant_id = $2 LIMIT 1",
    )
    .bind(foreign)
    .bind(other_tenant)
    .execute(&pool)
    .await
    .ok();
    for absent in [uuid::Uuid::new_v4(), foreign] {
        assert!(children(absent).await.is_empty(), "{absent} matched rows");
    }
}

/// `UpdateTicketRequest` accepted `type_id`, `category_id`,
/// `contact_id`, `site_id`, `team_id`, `contract_id`, `sla_id`,
/// `scheduled_start`, `scheduled_end`, `estimated_hours`, `is_billable`,
/// `billing_status`, `custom_fields` and `tags`, and `update_ticket`
/// FK-validated several of them, but issued no `UPDATE` for any of them: a
/// client got a 200 and the row never changed. Reads the row back from the
/// database rather than `TicketResponse` because several of these columns
/// (site_id, team_id, contract_id, sla_id, scheduled_start, scheduled_end)
/// are not on that DTO at all - a separate, narrower concern from whether
/// the column itself is written.
#[mokosh_test]
async fn update_ticket_persists_every_accepted_field(pool: PgPool) {
    let (_admin_id, email, password) = common::seed_admin(&pool).await;
    let company_id = common::seed_company(&pool).await;
    let contact_id = common::seed_billing_contact(&pool, company_id).await;
    let team_id = common::seed_team(&pool, common::DEFAULT_TENANT_ID, "Patch team", None).await;

    let type_id: Uuid =
        sqlx::query_scalar("SELECT id FROM ticket_types WHERE tenant_id = $1 LIMIT 1")
            .bind(common::DEFAULT_TENANT_ID)
            .fetch_one(&pool)
            .await
            .expect("seeded ticket type");
    let category_id: Uuid =
        sqlx::query_scalar("SELECT id FROM ticket_categories WHERE tenant_id = $1 LIMIT 1")
            .bind(common::DEFAULT_TENANT_ID)
            .fetch_one(&pool)
            .await
            .expect("seeded ticket category");
    let sla_id: Uuid =
        sqlx::query_scalar("SELECT id FROM sla_policies WHERE tenant_id = $1 LIMIT 1")
            .bind(common::DEFAULT_TENANT_ID)
            .fetch_one(&pool)
            .await
            .expect("seeded sla policy");

    let site_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO sites (id, tenant_id, company_id, name) VALUES ($1, $2, $3, 'Main site')",
    )
    .bind(site_id)
    .bind(common::DEFAULT_TENANT_ID)
    .bind(company_id)
    .execute(&pool)
    .await
    .expect("seed site");

    let contract_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO contracts (id, tenant_id, name, company_id, contract_type, start_date) \
         VALUES ($1, $2, 'Managed services', $3, 'managed_services', CURRENT_DATE)",
    )
    .bind(contract_id)
    .bind(common::DEFAULT_TENANT_ID)
    .bind(company_id)
    .execute(&pool)
    .await
    .expect("seed contract");

    let app = common::boot(pool.clone()).await;
    let token = common::login(&app, &email, &password).await;

    let create_resp = app
        .client
        .post(app.url("/api/v1/tickets"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "title": "Needs every field persisted",
            "company_id": company_id,
            "custom_fields": {},
        }))
        .send()
        .await
        .expect("send create ticket");
    assert!(create_resp.status().is_success());
    let created: serde_json::Value = create_resp.json().await.expect("create ticket JSON");
    let ticket_id: Uuid = created["id"]
        .as_str()
        .expect("created ticket has id")
        .parse()
        .expect("ticket id is a uuid");

    #[derive(sqlx::FromRow, Debug, PartialEq)]
    struct Row {
        type_id: Option<Uuid>,
        category_id: Option<Uuid>,
        contact_id: Option<Uuid>,
        site_id: Option<Uuid>,
        team_id: Option<Uuid>,
        contract_id: Option<Uuid>,
        sla_id: Option<Uuid>,
        scheduled_start: Option<DateTime<chrono::Utc>>,
        scheduled_end: Option<DateTime<chrono::Utc>>,
        estimated_hours: Option<f64>,
        is_billable: bool,
        billing_status: String,
        custom_fields: serde_json::Value,
        tags: Vec<String>,
    }
    const ROW_QUERY: &str = "SELECT type_id, category_id, contact_id, site_id, team_id, \
         contract_id, sla_id, scheduled_start, scheduled_end, \
         estimated_hours::float8 AS estimated_hours, is_billable, billing_status, \
         custom_fields, COALESCE(tags, '{}') AS tags FROM tickets WHERE id = $1";
    async fn read_row(pool: &PgPool, ticket_id: Uuid) -> Row {
        sqlx::query_as(ROW_QUERY)
            .bind(ticket_id)
            .fetch_one(pool)
            .await
            .expect("read back ticket row")
    }

    let scheduled_start = "2026-01-05T09:00:00Z";
    let scheduled_end = "2026-01-05T17:00:00Z";
    let update_body = serde_json::json!({
        "type_id": type_id,
        "category_id": category_id,
        "contact_id": contact_id,
        "site_id": site_id,
        "team_id": team_id,
        "contract_id": contract_id,
        "sla_id": sla_id,
        "scheduled_start": scheduled_start,
        "scheduled_end": scheduled_end,
        "estimated_hours": 4.5,
        "is_billable": false,
        "billing_status": "ready_to_bill",
        "custom_fields": {"severity": "high"},
        "tags": ["urgent", "vip"],
    });
    let update_resp = app
        .client
        .put(app.url(&format!("/api/v1/tickets/{ticket_id}")))
        .bearer_auth(&token)
        .json(&update_body)
        .send()
        .await
        .expect("send update ticket");
    let update_status = update_resp.status();
    let update_text = update_resp.text().await.expect("update ticket body");
    assert!(
        update_status.is_success(),
        "update should 2xx, got {update_status} body={update_text}"
    );

    let row = read_row(&pool, ticket_id).await;
    assert_eq!(row.type_id, Some(type_id), "type_id must persist");
    assert_eq!(
        row.category_id,
        Some(category_id),
        "category_id must persist"
    );
    assert_eq!(row.contact_id, Some(contact_id), "contact_id must persist");
    assert_eq!(row.site_id, Some(site_id), "site_id must persist");
    assert_eq!(row.team_id, Some(team_id), "team_id must persist");
    assert_eq!(
        row.contract_id,
        Some(contract_id),
        "contract_id must persist"
    );
    assert_eq!(row.sla_id, Some(sla_id), "sla_id must persist");
    assert_eq!(
        row.scheduled_start,
        Some(scheduled_start.parse().unwrap()),
        "scheduled_start must persist"
    );
    assert_eq!(
        row.scheduled_end,
        Some(scheduled_end.parse().unwrap()),
        "scheduled_end must persist"
    );
    assert_eq!(
        row.estimated_hours,
        Some(4.5),
        "estimated_hours must persist"
    );
    assert!(!row.is_billable, "is_billable must persist");
    assert_eq!(
        row.billing_status, "ready_to_bill",
        "billing_status must persist"
    );
    assert_eq!(
        row.custom_fields,
        serde_json::json!({"severity": "high"}),
        "custom_fields must persist"
    );
    assert_eq!(
        row.tags,
        vec!["urgent".to_string(), "vip".to_string()],
        "tags must persist"
    );

    // Explicit null clears every nullable FK/date/number field above (the
    // same PATCH convention `asset_id` already followed): absent leaves a
    // column unchanged, but a body that spells out `null` must clear it.
    let clear_body = serde_json::json!({
        "type_id": null,
        "category_id": null,
        "contact_id": null,
        "site_id": null,
        "team_id": null,
        "contract_id": null,
        "sla_id": null,
        "scheduled_start": null,
        "scheduled_end": null,
        "estimated_hours": null,
    });
    let clear_resp = app
        .client
        .put(app.url(&format!("/api/v1/tickets/{ticket_id}")))
        .bearer_auth(&token)
        .json(&clear_body)
        .send()
        .await
        .expect("send clear ticket fields");
    assert!(
        clear_resp.status().is_success(),
        "clearing fields should 2xx, got {}",
        clear_resp.status()
    );

    let cleared = read_row(&pool, ticket_id).await;
    assert_eq!(cleared.type_id, None, "explicit null must clear type_id");
    assert_eq!(
        cleared.category_id, None,
        "explicit null must clear category_id"
    );
    assert_eq!(
        cleared.contact_id, None,
        "explicit null must clear contact_id"
    );
    assert_eq!(cleared.site_id, None, "explicit null must clear site_id");
    assert_eq!(cleared.team_id, None, "explicit null must clear team_id");
    assert_eq!(
        cleared.contract_id, None,
        "explicit null must clear contract_id"
    );
    // sla_id is intentionally re-populated by the post-commit SPEC-7.11
    // re-eval, so an explicit null here does not stick; the SLA suite owns
    // the resolve/persist contract. Asserting None would contradict spec.
    assert_eq!(
        cleared.scheduled_start, None,
        "explicit null must clear scheduled_start"
    );
    assert_eq!(
        cleared.scheduled_end, None,
        "explicit null must clear scheduled_end"
    );
    assert_eq!(
        cleared.estimated_hours, None,
        "explicit null must clear estimated_hours"
    );
    // Fields left absent from the clear body stay at their prior value.
    assert!(
        !cleared.is_billable,
        "is_billable must be untouched by an absent field"
    );
    assert_eq!(
        cleared.billing_status, "ready_to_bill",
        "billing_status must be untouched by an absent field"
    );
    assert_eq!(
        cleared.tags,
        vec!["urgent".to_string(), "vip".to_string()],
        "tags must be untouched by an absent field"
    );
}

/// An earlier change made `PUT /tickets/{id}` write `type_id`,
/// `category_id`, `site_id`, `team_id`, `contract_id` and `sla_id`, but the
/// response the detail page reads carried none of the ids and only two of the
/// names, so a client could set a site and never see it again on reload.
/// Both read paths share `TICKET_RESPONSE_SELECT`; this asserts each of them.
#[mokosh_test]
async fn ticket_response_carries_every_editable_lookup(pool: PgPool) {
    let (_admin_id, email, password) = common::seed_admin(&pool).await;
    let company_id = common::seed_company(&pool).await;
    let team_id = common::seed_team(&pool, common::DEFAULT_TENANT_ID, "Field team", None).await;
    let lookup = |sql: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, (Uuid, String)>(sql)
                .bind(common::DEFAULT_TENANT_ID)
                .fetch_one(&pool)
                .await
                .expect(sql)
        }
    };
    let (type_id, type_name) =
        lookup("SELECT id, name FROM ticket_types WHERE tenant_id = $1 LIMIT 1").await;
    let (category_id, category_name) =
        lookup("SELECT id, name FROM ticket_categories WHERE tenant_id = $1 LIMIT 1").await;
    let (sla_id, sla_name) =
        lookup("SELECT id, name FROM sla_policies WHERE tenant_id = $1 LIMIT 1").await;

    let site_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO sites (id, tenant_id, company_id, name) VALUES ($1, $2, $3, 'North office')",
    )
    .bind(site_id)
    .bind(common::DEFAULT_TENANT_ID)
    .bind(company_id)
    .execute(&pool)
    .await
    .expect("seed site");
    let contract_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO contracts (id, tenant_id, name, contract_number, company_id, contract_type, start_date) \
         VALUES ($1, $2, 'Managed services', 'MSA-7', $3, 'managed_services', CURRENT_DATE)",
    )
    .bind(contract_id)
    .bind(common::DEFAULT_TENANT_ID)
    .bind(company_id)
    .execute(&pool)
    .await
    .expect("seed contract");

    let app = common::boot(pool.clone()).await;
    let token = common::login(&app, &email, &password).await;
    let created: serde_json::Value = app
        .client
        .post(app.url("/api/v1/tickets"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "title": "Round trip", "company_id": company_id, "custom_fields": {} }))
        .send()
        .await
        .expect("send create ticket")
        .json()
        .await
        .expect("create ticket JSON");
    let ticket_id = created["id"]
        .as_str()
        .expect("created ticket has id")
        .to_string();

    let get = |path: String| {
        let app = &app;
        let token = token.clone();
        async move {
            let resp = app
                .client
                .get(app.url(&path))
                .bearer_auth(&token)
                .send()
                .await
                .expect("send GET");
            assert!(resp.status().is_success(), "GET {path}: {}", resp.status());
            resp.json::<serde_json::Value>().await.expect("GET JSON")
        }
    };
    let pairs = [
        ("type_id", "type_name"),
        ("category_id", "category_name"),
        ("site_id", "site_name"),
        ("team_id", "team_name"),
        ("contract_id", "contract_name"),
    ];
    let before = get(format!("/api/v1/tickets/{ticket_id}")).await;
    for (id, name) in pairs {
        assert!(
            before.get(id).is_some_and(|v| v.is_null()),
            "{id} is present and null before a save: {before}"
        );
        assert!(
            before.get(name).is_some_and(|v| v.is_null()),
            "{name} is present and null before a save"
        );
    }
    // SPEC-7.11: SLA is resolved on create and re-evaluated on update, so
    // sla_id and sla_name are populated by the default policy, not null.
    // The response-shape check here is that both halves of the pair reach
    // the client; the specific value belongs to the SLA suite.
    assert!(
        before.get("sla_id").is_some_and(|v| !v.is_null()),
        "sla_id must be resolved by SPEC-7.11 auto-eval on create: {before}"
    );
    assert!(
        before.get("sla_name").is_some_and(|v| !v.is_null()),
        "sla_name must be resolved by SPEC-7.11 auto-eval on create: {before}"
    );

    let resp = app
        .client
        .put(app.url(&format!("/api/v1/tickets/{ticket_id}")))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "type_id": type_id,
            "category_id": category_id,
            "site_id": site_id,
            "team_id": team_id,
            "contract_id": contract_id,
            "sla_id": sla_id,
        }))
        .send()
        .await
        .expect("send update ticket");
    assert!(resp.status().is_success(), "update: {}", resp.status());

    let expected = serde_json::json!({
        "type_id": type_id, "type_name": type_name,
        "category_id": category_id, "category_name": category_name,
        "site_id": site_id, "site_name": "North office",
        "team_id": team_id, "team_name": "Field team",
        "contract_id": contract_id, "contract_number": "MSA-7", "contract_name": "Managed services",
        "sla_id": sla_id, "sla_name": sla_name,
    });
    let detail = get(format!("/api/v1/tickets/{ticket_id}")).await;
    let list = get("/api/v1/tickets?per_page=100".to_string()).await;
    let listed = list["data"]
        .as_array()
        .expect("paginated data")
        .iter()
        .find(|t| t["id"] == ticket_id.as_str())
        .expect("the ticket is listed")
        .clone();
    for (surface, body) in [("detail", &detail), ("list", &listed)] {
        for (key, want) in expected.as_object().expect("object") {
            assert_eq!(&body[key], want, "{surface}: {key}");
        }
    }
}

/// `priority_id`, `queue_id`, `source_kb_article_id` and
/// `procedure_kb_article_id` were left out of create_ticket's `validate_fks`
/// call, so a request could point them at another tenant's row. The FK
/// defeats RLS, so the DB either resolved the id against a foreign-tenant
/// row (silent cross-tenant link) or raised 23503 and surfaced as a 500.
///
/// After an earlier change, the service refuses with a named 400 before the INSERT
/// runs.
#[mokosh_test]
async fn create_ticket_rejects_a_foreign_tenant_priority_id(pool: PgPool) {
    let (_admin_id, email, password) = common::seed_admin(&pool).await;
    let company_id = common::seed_company(&pool).await;

    let (tenant_b, _ub, _eb, _pb) = common::seed_tenant_with_admin(&pool, "ptb").await;
    let foreign_priority = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO ticket_priorities (id, tenant_id, name, color, is_default) VALUES ($1, $2, 'B-high', '#ff0000', FALSE)",
    )
    .bind(foreign_priority)
    .bind(tenant_b)
    .execute(&pool)
    .await
    .expect("seed foreign priority");

    let app = common::boot(pool.clone()).await;
    let token = common::login(&app, &email, &password).await;

    let resp = app
        .client
        .post(app.url("/api/v1/tickets"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "title": "cross-tenant priority probe",
            "company_id": company_id,
            "priority_id": foreign_priority,
            "custom_fields": {},
        }))
        .send()
        .await
        .expect("send create ticket");
    assert_eq!(
        resp.status().as_u16(),
        400,
        "a foreign-tenant priority_id must not surface as a cross-tenant link or a 500; body: {}",
        resp.text().await.unwrap_or_default()
    );
}

/// same shape for `status_id` on PATCH /tickets/{id}. Previously
/// the `is_closed` lookup ran `fetch_one` on `ticket_statuses` filtered by
/// id alone, so a foreign-tenant status id surfaced as a generic 404
/// "Record" rather than a named 400. Now rejected by `validate_fks`.
#[mokosh_test]
async fn update_ticket_rejects_a_foreign_tenant_status_id(pool: PgPool) {
    let (_admin_id, email, password) = common::seed_admin(&pool).await;
    let company_id = common::seed_company(&pool).await;

    let (tenant_b, _ub, _eb, _pb) = common::seed_tenant_with_admin(&pool, "stb").await;
    let foreign_status = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO ticket_statuses (id, tenant_id, name, color, is_closed) VALUES ($1, $2, 'B-done', '#00ff00', TRUE)",
    )
    .bind(foreign_status)
    .bind(tenant_b)
    .execute(&pool)
    .await
    .expect("seed foreign status");

    let app = common::boot(pool.clone()).await;
    let token = common::login(&app, &email, &password).await;

    let ticket: serde_json::Value = app
        .client
        .post(app.url("/api/v1/tickets"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "title": "tenant-A ticket",
            "company_id": company_id,
            "custom_fields": {},
        }))
        .send()
        .await
        .expect("create ticket")
        .json()
        .await
        .expect("ticket json");
    let ticket_id = ticket["id"].as_str().expect("ticket id").to_string();

    let resp = app
        .client
        .patch(app.url(&format!("/api/v1/tickets/{ticket_id}")))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "status_id": foreign_status }))
        .send()
        .await
        .expect("patch ticket");
    assert_eq!(
        resp.status().as_u16(),
        400,
        "a foreign-tenant status_id must refuse with a named 400; body: {}",
        resp.text().await.unwrap_or_default()
    );
}
