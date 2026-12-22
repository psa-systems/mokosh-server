-- Server-side guard against creating a second contact that already
-- exists under the same Company. The repro trail: live-browser pass on
-- 2026-12-17 opened `/companies/<A>/contacts/new`, posted the same
-- first+last+email as an existing non-portal contact, and the API
-- replied 201 instead of 409. Full-name search missing the existing
-- row (the paired fix) is what makes operators retype the name in the
-- first place, so the schema has to backstop the create path even
-- after search is corrected.
--
-- Partial + case-insensitive, matching the shape of
-- `contacts_unique_portal_email_per_company` (migration 183) which
-- covered only portal rows:
--   * `email IS NOT NULL` so contact-sync / vCard imports that come in
--     with no address stay unaffected; a phone-only duplicate is
--     caught at the service layer, where the all-phones match keeps
--     the rule precise.
--   * `company_id IS NOT NULL` so a freeform (company-less) contact
--     is never compared against a linked one; the picker cares about
--     "duplicate inside a Company", not across the tenant.
--   * `LOWER(first_name)`, `LOWER(last_name)`, `LOWER(email)` so
--     "Jane Doe" and "jane doe" are the same row.
--
-- Pre-existing duplicates: this index would refuse creation, so count
-- and name a handful to the server log before adding it. The data
-- fix is not auto-run (merging contacts is a product decision owned
-- by the operator); leaving the duplicates in place is deliberate and
-- tracked separately.
DO $$
DECLARE
    dup_row_count BIGINT;
    dup_group_count BIGINT;
    sample_ids UUID[];
BEGIN
    SELECT
        COALESCE(SUM(dup.copies), 0),
        COUNT(*)
    INTO dup_row_count, dup_group_count
    FROM (
        SELECT COUNT(*) AS copies
        FROM contacts
        WHERE email IS NOT NULL
          AND company_id IS NOT NULL
        GROUP BY tenant_id, company_id,
                 LOWER(first_name), LOWER(last_name), LOWER(email)
        HAVING COUNT(*) > 1
    ) dup;

    IF dup_group_count > 0 THEN
        SELECT ARRAY(
            SELECT id
            FROM (
                SELECT id,
                       COUNT(*) OVER (PARTITION BY tenant_id, company_id,
                                                 LOWER(first_name), LOWER(last_name),
                                                 LOWER(email)) AS copies
                FROM contacts
                WHERE email IS NOT NULL
                  AND company_id IS NOT NULL
            ) sampled
            WHERE copies > 1
            ORDER BY id
            LIMIT 20
        ) INTO sample_ids;

        RAISE NOTICE
            'contacts duplicate guard: % duplicate rows across % groups left in place (sample ids: %)',
            dup_row_count, dup_group_count, sample_ids;
    END IF;
END
$$;

CREATE UNIQUE INDEX IF NOT EXISTS contacts_unique_name_email_company
    ON contacts (tenant_id, company_id, LOWER(first_name), LOWER(last_name), LOWER(email))
    WHERE email IS NOT NULL
      AND company_id IS NOT NULL;
