-- What a vendor bill was for, and which vendor sold a licence.
--
-- The vendors subsystem (migration 279) can record a supplier, a bill and its
-- lines, but nothing on either table names the asset or the ticket that
-- incurred the cost. So a bill for a replacement laptop cannot be traced back
-- to the laptop, and a bill that arrived because of a ticket cannot be traced
-- to the ticket. That association is the part no external ledger can supply:
-- a ledger knows the amount and the account, and only Mokosh knows which of
-- its own records caused the spend (docs/dev-docs/accounting-scope.md).
--
-- The references go on `bill_lines`, not on `bills`. One supplier invoice
-- routinely covers several things, and the line is already where a cost sits
-- beside its category, so putting them on the bill would force one bill per
-- asset, which is not how suppliers invoice.
--
-- Both are nullable, and a line with neither stays ordinary: an electricity
-- bill incurs against nothing in particular, and a NOT NULL here would make
-- the common case impossible.
--
-- Both are ON DELETE SET NULL rather than CASCADE or RESTRICT. Deleting an
-- asset must not delete a financial record (CASCADE would take the line, and
-- with it the money), and must not be refused by one either (RESTRICT would
-- make retiring a machine depend on how its purchase was filed). Losing the
-- association is the correct loss: the bill still says what was paid.
--
-- No GRANT: these are columns on tables migration 279 already granted to
-- `mokosh_app`, and a grant is per table rather than per column.

ALTER TABLE bill_lines
    ADD COLUMN IF NOT EXISTS asset_id uuid REFERENCES assets(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS ticket_id uuid REFERENCES tickets(id) ON DELETE SET NULL;

COMMENT ON COLUMN bill_lines.asset_id IS
    'The asset this line paid for, when the MSP knows it. NULL is ordinary: a bill line need not name one. Cleared, not cascaded, when the asset is deleted.';
COMMENT ON COLUMN bill_lines.ticket_id IS
    'The ticket that incurred this line, when the spend came from one. NULL is ordinary. Cleared, not cascaded, when the ticket is deleted.';

-- Tenant-first, matching every other index in the subsystem: the question
-- asked of these columns is "what did this machine cost us", which is always
-- asked inside one tenant.
CREATE INDEX IF NOT EXISTS bill_lines_tenant_asset_idx
    ON bill_lines (tenant_id, asset_id);
CREATE INDEX IF NOT EXISTS bill_lines_tenant_ticket_idx
    ON bill_lines (tenant_id, ticket_id);

-- The asset side of the same gap, narrower than it first looks.
--
-- Migration 080 added `assets.license_vendor` as free text for "who the
-- licence is purchased from". That is the only vendor-shaped field on an
-- asset, and it is licence-specific, so this adds `license_vendor_id` beside
-- it rather than a general `vendor_id`: there is no general asset-supplier
-- field today, and backfilling licence data into one would merge two
-- different facts (who sold the licence, who supplied the hardware) under one
-- column with no way to tell them apart afterwards. A general supplier
-- reference, if it is wanted, is its own column with its own source.
--
-- `license_vendor` stays. A name that matches no vendor is kept rather than
-- discarded, and the assets surfaces read the string today.
ALTER TABLE assets
    ADD COLUMN IF NOT EXISTS license_vendor_id uuid REFERENCES vendors(id) ON DELETE SET NULL;

COMMENT ON COLUMN assets.license_vendor_id IS
    'The vendor record matching license_vendor, where one exists. The free-text license_vendor is retained: a name no vendor matches is kept rather than discarded.';

CREATE INDEX IF NOT EXISTS assets_tenant_license_vendor_idx
    ON assets (tenant_id, license_vendor_id);

-- Backfill by exact per-tenant name match, case-insensitive and trimmed, the
-- same shape `vendors_tenant_name_idx` already indexes. An unmatched string
-- is left alone: inventing a vendor record from a licence field would create
-- suppliers nobody added, which is the opposite of what a reference is for.
--
-- The row count is reported rather than asserted. A guarded content UPDATE
-- asserts an expected count because it rewrites known seeded copy; this one
-- matches whatever a deployment happens to hold, and every count from zero
-- upwards is correct, so an assertion could only ever be wrong.
DO $$
DECLARE
    matched bigint;
BEGIN
    UPDATE assets a
       SET license_vendor_id = v.id
      FROM vendors v
     WHERE v.tenant_id = a.tenant_id
       AND a.license_vendor IS NOT NULL
       AND a.license_vendor_id IS NULL
       AND lower(btrim(v.name)) = lower(btrim(a.license_vendor));
    GET DIAGNOSTICS matched = ROW_COUNT;
    RAISE NOTICE 'linked % asset license_vendor strings to a vendor record', matched;
END
$$;
