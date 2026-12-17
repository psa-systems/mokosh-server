//! Full-name matching for `GET /api/v1/search`.
//!
//! Mirrors the contacts-list regression pin: the global picker ran one
//! ILIKE against first_name, last_name, and email, so `Jane Doe` missed
//! the Jane Doe row and users ended up creating duplicates. The service
//! now tokenizes the query and requires each token to match any one of
//! the three columns.

use crate::common;

use mokosh_test::mokosh_test;
use sqlx::PgPool;

#[mokosh_test]
async fn global_search_matches_full_name_across_first_and_last(pool: PgPool) {
    let (_admin_id, email, password) = common::seed_admin(&pool).await;
    let app = common::boot(pool.clone()).await;
    let token = common::login(&app, &email, &password).await;

    sqlx::query(
        "INSERT INTO contacts (id, tenant_id, first_name, last_name, email) \
         VALUES ($1, $2, 'Jane', 'Doe', 'jane.doe@example.com')",
    )
    .bind(uuid::Uuid::new_v4())
    .bind(common::DEFAULT_TENANT_ID)
    .execute(&pool)
    .await
    .expect("seed Jane Doe");

    let hit_count = |q: &'static str| {
        let app = &app;
        let token = &token;
        async move {
            let resp = app
                .client
                .get(app.url(&format!("/api/v1/search?q={q}")))
                .bearer_auth(token)
                .send()
                .await
                .expect("send search");
            assert!(resp.status().is_success(), "q={q:?} got {}", resp.status());
            let body: serde_json::Value = resp.json().await.expect("json");
            body["contacts"]
                .as_array()
                .expect("contacts array")
                .iter()
                .filter(|c| c["label"].as_str().unwrap_or("").to_lowercase() == "jane doe")
                .count()
        }
    };

    for q in ["Jane%20Doe", "Doe%20Jane", "jane%20%20doe", "Jane-Doe"] {
        assert_eq!(hit_count(q).await, 1, "q={q:?} must surface Jane Doe");
    }
}
