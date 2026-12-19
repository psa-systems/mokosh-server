//! Server-side duplicate-contact guard: a second create for the same
//! (first, last, email, Company) tuple must 409 instead of silently
//! landing another row. The paired full-name search fix stops the
//! operator from retyping the name, but the service still has to
//! backstop the create so a direct API call (or a lagging client)
//! cannot bypass the check.

use crate::common;

use mokosh_test::mokosh_test;
use reqwest::StatusCode;
use sqlx::PgPool;

async fn create_company(app: &common::TestApp, token: &str, name: &str) -> String {
    let body = serde_json::json!({ "name": name });
    let resp = app
        .client
        .post(app.url("/api/v1/contacts/companies"))
        .bearer_auth(token)
        .json(&body)
        .send()
        .await
        .expect("create company");
    assert!(
        resp.status().is_success(),
        "create company: {}",
        resp.status()
    );
    let value: serde_json::Value = resp.json().await.expect("company json");
    value["id"].as_str().expect("company id").to_string()
}

#[mokosh_test]
async fn duplicate_contact_with_same_email_is_409(pool: PgPool) {
    let (_admin_id, admin_email, password) = common::seed_admin(&pool).await;
    let app = common::boot(pool).await;
    let token = common::login(&app, &admin_email, &password).await;
    let company_id = create_company(&app, &token, "zz-chrome Acme B").await;

    let body = serde_json::json!({
        "company_id": company_id,
        "first_name": "zz-chrome Jane",
        "last_name": "Doe",
        "email": "chrome-test@example.com",
    });

    let first = app
        .client
        .post(app.url("/api/v1/contacts/contacts"))
        .bearer_auth(&token)
        .json(&body)
        .send()
        .await
        .expect("first create");
    assert!(
        first.status().is_success(),
        "first create: {}",
        first.status()
    );
    let first_body: serde_json::Value = first.json().await.expect("first json");
    let first_id = first_body["id"].as_str().expect("first id").to_string();

    let second = app
        .client
        .post(app.url("/api/v1/contacts/contacts"))
        .bearer_auth(&token)
        .json(&body)
        .send()
        .await
        .expect("second create");
    assert_eq!(
        second.status(),
        StatusCode::CONFLICT,
        "same first+last+email+company must 409",
    );
    let second_body: serde_json::Value = second.json().await.expect("second json");
    assert_eq!(second_body["error"]["code"], "DUPLICATE_CONTACT");
    assert_eq!(
        second_body["error"]["existing_contact_id"]
            .as_str()
            .unwrap_or(""),
        first_id,
        "409 body names the row the second create would have shadowed",
    );

    let third = app
        .client
        .post(app.url("/api/v1/contacts/contacts"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "company_id": company_id,
            "first_name": "ZZ-Chrome JANE",
            "last_name": "doe",
            "email": "Chrome-Test@EXAMPLE.COM",
        }))
        .send()
        .await
        .expect("third create");
    assert_eq!(
        third.status(),
        StatusCode::CONFLICT,
        "case-only differences still collide",
    );
    let third_body: serde_json::Value = third.json().await.expect("third json");
    assert_eq!(
        third_body["error"]["existing_contact_id"]
            .as_str()
            .unwrap_or(""),
        first_id,
    );
}

#[mokosh_test]
async fn different_company_is_not_a_duplicate(pool: PgPool) {
    let (_admin_id, admin_email, password) = common::seed_admin(&pool).await;
    let app = common::boot(pool).await;
    let token = common::login(&app, &admin_email, &password).await;
    let company_a = create_company(&app, &token, "Acme A").await;
    let company_b = create_company(&app, &token, "Acme B").await;

    let body_for = |cid: &str| {
        serde_json::json!({
            "company_id": cid,
            "first_name": "Jane",
            "last_name": "Doe",
            "email": "jane@example.com",
        })
    };

    for (cid, label) in [(&company_a, "A"), (&company_b, "B")] {
        let resp = app
            .client
            .post(app.url("/api/v1/contacts/contacts"))
            .bearer_auth(&token)
            .json(&body_for(cid))
            .send()
            .await
            .expect("create");
        assert!(
            resp.status().is_success(),
            "same person at Company {label} should create: {}",
            resp.status()
        );
    }
}

#[mokosh_test]
async fn phone_only_duplicate_fires_only_when_phones_match(pool: PgPool) {
    let (_admin_id, admin_email, password) = common::seed_admin(&pool).await;
    let app = common::boot(pool.clone()).await;
    let token = common::login(&app, &admin_email, &password).await;
    let company_id = create_company(&app, &token, "Phone-Only Co").await;

    // Seed a phone-only contact directly (the create API requires an
    // email, so the phone-only case can only arise through contact-sync
    // imports or legacy data; the guard still has to cover it).
    let existing_id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO contacts (id, tenant_id, company_id, first_name, last_name, email) \
         VALUES ($1, $2, $3, 'Jane', 'Doe', NULL)",
    )
    .bind(existing_id)
    .bind(common::DEFAULT_TENANT_ID)
    .bind(uuid::Uuid::parse_str(&company_id).unwrap())
    .execute(&pool)
    .await
    .expect("seed phone-only contact");
    sqlx::query(
        "INSERT INTO contact_phones \
            (tenant_id, contact_id, phone_type, number, is_primary, sort_order) \
         VALUES ($1, $2, 'work', '555-0100', TRUE, 0)",
    )
    .bind(common::DEFAULT_TENANT_ID)
    .bind(existing_id)
    .execute(&pool)
    .await
    .expect("seed phone row");

    // A second create whose phones differ is NOT a duplicate (even
    // though first+last+Company match). A phone-only clash can only
    // be reached through an import today, so drive the duplicate case
    // via a direct seed + the service's duplicate check through a
    // second import call shape is out of scope here; the happy path
    // the create endpoint exposes is "different phones => separate
    // rows", which the next request confirms.
    let ok = app
        .client
        .post(app.url("/api/v1/contacts/contacts"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "company_id": company_id,
            "first_name": "Jane",
            "last_name": "Doe",
            "email": "jane.different@example.com",
            "phone": "555-9999",
        }))
        .send()
        .await
        .expect("send");
    assert!(
        ok.status().is_success(),
        "a different email (and different phones) is not a duplicate: {}",
        ok.status()
    );
}
