import { expect, test } from '../lib/fixtures';
import { MAX_PER_PAGE, routes } from '../lib/api';

// Every configured, active payment gateway proves its own credentials against
// the real provider, on the environment as deployed.
//
// WHY. The mechanics of capture, idempotency and webhook verification already
// have integration coverage (`suites::paypal_pay_now`,
// `suites::payment_provider_seam`, `suites::pay_readiness`), and those run
// against a local database with fixtures. What they cannot tell anyone is
// whether the credential sitting in THIS environment still works. That half
// rots silently: a sandbox credential is rotated, a webhook is deleted in the
// provider's dashboard, and nothing says so until a customer cannot pay.
//
// `POST /payment-gateways/{provider}/check` is the same call the Settings page
// makes behind its check button. It asks the provider and writes nothing,
// which is why the route is a POST despite changing no state.
//
// THREE OUTCOMES, NOT TWO. A check answers `passed`, `failed` or
// `not_checkable`. The third is deliberate: Stripe cannot verify a webhook
// signing secret remotely, and `src/modules/billing/provider/mod.rs` added the
// outcome rather than reporting an unverified field as working, because "a
// green tick on a field nothing checked is how this whole class of defect got
// here". So this spec fails on `failed` and reports `not_checkable` without
// failing. Treating the third as a pass would reintroduce exactly the lie the
// provider module exists to avoid.
//
// `@external` because it calls Stripe or PayPal for real. The production run
// drops the tag through `--grep-invert @external` in
// `.forgejo/workflows/e2e.yml`, so on production this never executes.
//
// It configures nothing. Writing a gateway would mean writing credentials into
// a tenant, and the question here is what is already deployed.
// The providers this spec reconciles. `authorize_net` is in the gateway
// table's CHECK and in no registry entry, so it never has an integrations row
// and cannot be part of this comparison.
const PAYMENT_PROVIDERS = ['stripe', 'paypal'];

type Gateway = {
  provider: string;
  is_active: boolean;
  configured: boolean;
};

type GatewayCheck = {
  name: string;
  outcome: string;
  detail: string;
};

test.describe('payment gateway credentials', () => {
  // Not `@external`: this calls nothing outside Mokosh, so it runs on
  // production too, which is where the inconsistency matters most.
  test('no provider reads as connected without a gateway behind it', async ({ request }) => {
    // `integrations.status` is the authoritative fact since the connection
    // home moved there: it decides whether a contact sees a Pay Now button,
    // which provider mints a checkout session, and which tenant a webhook
    // delivery resolves against. The gateway row is what a checkout then
    // needs. A provider connected with no gateway row therefore offers a
    // button whose click answers "No <provider> gateway is configured for
    // this tenant", and nothing in the settings page shows it: that page
    // derives its label from the gateway list, so a provider with no row
    // reads as "not connected" there however the integrations row stands.
    //
    // A deployment was found in exactly that state, with both providers
    // connected and no gateway row behind either, by reading the database by
    // hand. This is the assertion that would have said so on a promotion.
    const installed = await request.get(routes.integrations);
    expect(installed.status(), `list integrations failed: ${await installed.text()}`).toBe(200);
    const providers = (await installed.json()) as Array<{ provider: string; status: string }>;

    const connected = providers
      .filter((p) => PAYMENT_PROVIDERS.includes(p.provider))
      .filter((p) => p.status === 'connected')
      .map((p) => p.provider);
    test.skip(
      connected.length === 0,
      'no payment provider reads as connected on this environment; nothing to reconcile',
    );

    const listed = await request.get(`${routes.paymentGateways}?per_page=${MAX_PER_PAGE}`);
    expect(listed.status(), `list gateways failed: ${await listed.text()}`).toBe(200);
    const { data } = (await listed.json()) as { data: Gateway[] };
    const withRow = data.map((g) => g.provider);

    expect(
      connected.filter((p) => !withRow.includes(p)),
      'these providers read as connected but have no gateway row, so Pay Now is offered for a gateway that is gone',
    ).toEqual([]);
  });

  test(
    'every configured gateway passes its own check',
    { tag: '@external' },
    async ({ request }) => {
      const listed = await request.get(`${routes.paymentGateways}?per_page=${MAX_PER_PAGE}`);
      expect(listed.status(), `list gateways failed: ${await listed.text()}`).toBe(200);
      const { data } = (await listed.json()) as { data: Gateway[] };

      // `configured` is the server's way of saying a credential blob is stored
      // without returning it, and `is_active` is the admin's switch. A row that
      // is one but not the other is not serving anybody, so checking it would
      // report a problem nobody has.
      const live = data.filter((g) => g.is_active && g.configured);

      test.skip(
        live.length === 0,
        'no active, configured payment gateway on this environment; nothing to verify',
      );

      const notCheckable: string[] = [];

      for (const gateway of live) {
        const checked = await request.post(routes.paymentGatewayCheck(gateway.provider));
        expect(
          checked.status(),
          `check ${gateway.provider} failed: ${await checked.text()}`,
        ).toBe(200);

        const checks = (await checked.json()) as GatewayCheck[];
        // An empty list would mean the provider ran no checks at all, which
        // reads as a pass in any filter below and is not one.
        expect(checks.length, `${gateway.provider} reported no checks`).toBeGreaterThan(0);

        // Allowlist the known-good outcomes rather than denylisting one
        // bad one: a casing drift or a new state (e.g. `error`) must
        // fail loudly, not silently pass.
        const KNOWN_GOOD: ReadonlySet<string> = new Set(['passed', 'not_checkable']);
        const unexpected = checks.filter((c) => !KNOWN_GOOD.has(c.outcome));
        expect(
          unexpected.map((c) => `${gateway.provider}: ${c.name} (${c.outcome}): ${c.detail}`),
          `${gateway.provider} has a check with a failing or unknown outcome; the detail is the provider's own wording`,
        ).toEqual([]);

        for (const c of checks.filter((c) => c.outcome === 'not_checkable')) {
          notCheckable.push(`${gateway.provider}: ${c.name}: ${c.detail}`);
        }
      }

      // Printed rather than asserted: these are the fields the provider offers
      // no way to verify, so they are the standing residue of manual work.
      // Keeping them in the run output means the next person asking "what is
      // still only checked by hand" reads it from CI.
      if (notCheckable.length > 0) {
        console.log(`not checkable remotely:\n  ${notCheckable.join('\n  ')}`);
      }
    },
  );
});
