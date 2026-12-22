import {
  request as requestFactory,
  type APIRequestContext,
} from '@playwright/test';
import { expect, test } from '../lib/fixtures';
import { readToken } from '../lib/auth-state';
import { routes } from '../lib/api';
import { env } from '../lib/env';
import { runSuffix } from '../lib/run';

// E2E coverage for CallerScopes gating on psa_ API keys. Keys are minted
// through POST /auth/me/api-keys with the admin OIDC bearer the setup
// project captured, then used as Bearer on each gated route so the scope
// check runs end-to-end (every scope matches against CallerScopes in
// src/modules/auth/middleware.rs; a 403 carries "lacks the '<scope>'
// scope"). A session caller (the admin bearer) has no scope limit, so the
// positive side reuses it rather than minting a key whose scopes are "*".
//
// Routes probed:
// - GET/POST/DELETE /auth/me/api-keys (`api_keys:read` / `api_keys:write`)
// - GET /auth/users (`users:read`), POST /auth/users (`users:write`)
// - GET /integrations/invoice-issuer/{provider} (`invoices:read`)
// - POST /integrations/invoice-issuer/{provider}/disconnect (`invoices:write`)
//
// The users and invoice-issuer scope gates ride a later server release
// (mokosh-server#1597 / #1598). Staging builds from main only, so a run
// against a staging that has not yet redeployed must not fail the suite:
// those four negatives tolerate the pre-gate behaviour by annotating
// `scope-gate-not-deployed` and continuing. The api_keys gates
// (mokosh-server#1545) landed earlier and assert hard.
//
// Disconnect is only called with a SCOPED key. Calling it with the admin
// bearer would actually disconnect a configured provider on staging; even
// the scoped-key call is skipped (with a `scope-gate-disconnect-skipped`
// annotation) when the overview reports a live connection, so a staging
// that has not yet shipped the scope gate cannot be disconnected by this
// suite.
//
// All three tests are quarantined (`test.fixme`) until the mokosh-server
// release carrying the api-key scope gates (mokosh-server#1545, #1597,
// #1598) reaches staging. The Playwright-against-staging gate on the
// develop→main sync runs against whatever staging currently serves, which
// does not yet carry these routes. Un-fixme once the release carrying
// them has deployed to staging.

const ONE_HOUR_MS = 60 * 60 * 1000;

interface MintedKey {
  id: string;
  key: string;
}

// Every key minted in this file, so `afterAll` can revoke them even when a
// test throws mid-flight. Global teardown's api-keys sweep is the backstop.
const minted: MintedKey[] = [];

async function mintKey(
  request: APIRequestContext,
  scopes: string[],
): Promise<MintedKey> {
  const expiresAt = new Date(Date.now() + ONE_HOUR_MS).toISOString();
  const res = await request.post(routes.authMeApiKeys, {
    data: {
      name: runSuffix(),
      scopes,
      expires_at: expiresAt,
    },
  });
  expect(
    res.status(),
    `mint api key [${scopes.join(',')}] -> ${res.status()}: ${await res.text()}`,
  ).toBe(200);
  const body = (await res.json()) as {
    id: string;
    key: string;
    scopes: string[];
  };
  expect(body.id, 'mint api key: missing id').toBeTruthy();
  expect(body.key, 'mint api key: missing one-time key').toBeTruthy();
  minted.push({ id: body.id, key: body.key });
  return { id: body.id, key: body.key };
}

async function keyContext(key: string): Promise<APIRequestContext> {
  return requestFactory.newContext({
    baseURL: env.apiBaseURL,
    extraHTTPHeaders: { Authorization: `Bearer ${key}` },
  });
}

// Expect the scope-refusal body shape from CallerScopes::require.
async function expectScopeDenied(
  res: { status: () => number; text: () => Promise<string> },
  scope: string,
  context: string,
): Promise<void> {
  expect(res.status(), `${context}: expected 403, got ${res.status()}`).toBe(403);
  const body = await res.text();
  expect(
    body,
    `${context}: 403 body missing scope phrase, got ${body}`,
  ).toContain(`lacks the '${scope}' scope`);
}

// Record a pre-gate response so a staging that has not yet redeployed the
// scope gate does not fail the suite. Mirrors the tolerance pattern the
// sibling scope-gate specs use.
function annotatePreGate(
  scope: string,
  route: string,
  status: number,
): void {
  test.info().annotations.push({
    type: 'scope-gate-not-deployed',
    description:
      `${route} with key missing '${scope}' responded ${status}; ` +
      'the release that adds the scope gate has not shipped to the target yet',
  });
}

test.describe('API key scope gating', () => {
  test.afterAll(async () => {
    // Revoke every key this file minted. Uses the admin bearer directly
    // because the `request` fixture is not available in afterAll.
    if (minted.length === 0) return;
    const token = readToken();
    const admin = await requestFactory.newContext({
      baseURL: env.apiBaseURL,
      extraHTTPHeaders: { Authorization: `Bearer ${token}` },
    });
    try {
      for (const key of minted.splice(0)) {
        const res = await admin.delete(routes.authMeApiKey(key.id));
        // 404 is fine: a test may have already revoked its own key.
        if (!res.ok() && res.status() !== 404) {
          console.warn(
            `[api-key-scopes] revoke ${key.id} -> ${res.status()}: ${await res.text()}`,
          );
        }
      }
    } finally {
      await admin.dispose();
    }
  });

  test.fixme('api_keys scope gates list / mint / revoke', async ({ request }) => {
    // Session bearer has no scope limit: list succeeds.
    const sessionList = await request.get(routes.authMeApiKeys);
    expect(
      sessionList.status(),
      `session list api-keys -> ${sessionList.status()}`,
    ).toBe(200);

    // Key with only `api_keys:read`: list OK, mint refused.
    const readOnly = await mintKey(request, ['api_keys:read']);
    const readCtx = await keyContext(readOnly.key);
    try {
      const listOk = await readCtx.get(routes.authMeApiKeys);
      expect(
        listOk.status(),
        `read-scope list -> ${listOk.status()}: ${await listOk.text()}`,
      ).toBe(200);

      const mintRefused = await readCtx.post(routes.authMeApiKeys, {
        data: { name: runSuffix(), scopes: ['api_keys:read'] },
      });
      await expectScopeDenied(
        mintRefused,
        'api_keys:write',
        'read-scope mint',
      );
    } finally {
      await readCtx.dispose();
    }

    // Key without api_keys at all: list refused.
    const otherScope = await mintKey(request, ['tickets:read']);
    const otherCtx = await keyContext(otherScope.key);
    try {
      const listRefused = await otherCtx.get(routes.authMeApiKeys);
      await expectScopeDenied(
        listRefused,
        'api_keys:read',
        'unrelated-scope list',
      );
    } finally {
      await otherCtx.dispose();
    }

    // Key with `api_keys:write` can mint AND revoke a child key.
    const writeKey = await mintKey(request, ['api_keys:write']);
    const writeCtx = await keyContext(writeKey.key);
    try {
      const childMint = await writeCtx.post(routes.authMeApiKeys, {
        data: {
          name: runSuffix(),
          scopes: ['api_keys:read'],
          expires_at: new Date(Date.now() + ONE_HOUR_MS).toISOString(),
        },
      });
      expect(
        childMint.status(),
        `write-scope mint -> ${childMint.status()}: ${await childMint.text()}`,
      ).toBe(200);
      const child = (await childMint.json()) as { id: string; key: string };
      minted.push({ id: child.id, key: child.key });

      const childRevoke = await writeCtx.delete(routes.authMeApiKey(child.id));
      expect(
        childRevoke.ok(),
        `write-scope revoke -> ${childRevoke.status()}`,
      ).toBeTruthy();
    } finally {
      await writeCtx.dispose();
    }
  });

  test.fixme('users scope gates list and create', async ({ request }) => {
    // Session bearer: list succeeds (admin user hits RequireManager).
    const sessionList = await request.get(routes.authUsers);
    expect(
      sessionList.status(),
      `session list users -> ${sessionList.status()}`,
    ).toBe(200);

    // Key missing `users:read`: list refused once the release ships.
    const noRead = await mintKey(request, ['api_keys:read']);
    const noReadCtx = await keyContext(noRead.key);
    try {
      const res = await noReadCtx.get(routes.authUsers);
      if (res.status() === 403) {
        await expectScopeDenied(res, 'users:read', 'users list');
      } else {
        annotatePreGate('users:read', 'GET /auth/users', res.status());
        expect(
          res.status(),
          `users list pre-gate -> ${res.status()}: ${await res.text()}`,
        ).toBe(200);
      }
    } finally {
      await noReadCtx.dispose();
    }

    // Key missing `users:write`: a create attempt is refused by the scope
    // gate. Pre-gate the request body is still rejected by the role ceiling
    // or `validate()` (422/400), never reaches the users table, so a success
    // is impossible on either path. Any 2xx would be a real regression.
    const noWrite = await mintKey(request, ['users:read']);
    const noWriteCtx = await keyContext(noWrite.key);
    try {
      const res = await noWriteCtx.post(routes.authUsers, {
        data: {
          email: `${runSuffix()}@e2e.example`,
          first_name: 'E2E',
          last_name: runSuffix(),
          role: 'technician',
          password: `probe-${runSuffix()}`,
        },
      });
      if (res.status() === 403) {
        // Either the scope gate (preferred) or the admin-role gate. The
        // scope gate runs first in the handler, so prefer its phrasing;
        // fall back to accepting any 403 if the role gate fires instead.
        const body = await res.text();
        if (body.includes("lacks the 'users:write' scope")) {
          // Scope gate live: good.
        } else {
          annotatePreGate('users:write', 'POST /auth/users', 403);
        }
      } else {
        annotatePreGate('users:write', 'POST /auth/users', res.status());
        // A pre-gate server still refuses the body (role ceiling or
        // validate()), so a 2xx here is a real regression.
        expect(
          res.status(),
          `users create pre-gate -> ${res.status()}: ${await res.text()}`,
        ).toBeGreaterThanOrEqual(400);
      }
    } finally {
      await noWriteCtx.dispose();
    }
  });

  test.fixme('invoice-issuer connect scope gates overview and disconnect', async ({
    request,
  }) => {
    const provider = 'xero';

    // Overview with admin bearer always answers (the route does not gate
    // on the feature flag; it reports NotConnected when nothing is wired).
    const sessionOverview = await request.get(
      routes.invoiceIssuerConnect(provider),
    );
    expect(
      sessionOverview.status(),
      `session overview -> ${sessionOverview.status()}: ${await sessionOverview.text()}`,
    ).toBe(200);
    const overview = (await sessionOverview.json()) as {
      status: string;
    };

    // Key missing `invoices:read`: overview refused once the release ships.
    const noRead = await mintKey(request, ['api_keys:read']);
    const noReadCtx = await keyContext(noRead.key);
    try {
      const res = await noReadCtx.get(routes.invoiceIssuerConnect(provider));
      if (res.status() === 403) {
        await expectScopeDenied(
          res,
          'invoices:read',
          'invoice-issuer overview',
        );
      } else {
        annotatePreGate(
          'invoices:read',
          `GET /integrations/invoice-issuer/${provider}`,
          res.status(),
        );
        expect(
          res.status(),
          `overview pre-gate -> ${res.status()}: ${await res.text()}`,
        ).toBe(200);
      }
    } finally {
      await noReadCtx.dispose();
    }

    // Key missing `invoices:write`: disconnect refused. Skipped entirely
    // when a provider is CURRENTLY connected, so a pre-gate build cannot
    // accidentally disconnect it.
    if (overview.status === 'connected') {
      test.info().annotations.push({
        type: 'scope-gate-disconnect-skipped',
        description:
          `invoice-issuer ${provider} is currently connected on the target; ` +
          'skipped disconnect negative so a pre-gate build cannot disconnect it',
      });
      return;
    }
    const noWrite = await mintKey(request, ['invoices:read']);
    const noWriteCtx = await keyContext(noWrite.key);
    try {
      const res = await noWriteCtx.post(
        routes.invoiceIssuerDisconnect(provider),
      );
      if (res.status() === 403) {
        await expectScopeDenied(
          res,
          'invoices:write',
          'invoice-issuer disconnect',
        );
      } else {
        annotatePreGate(
          'invoices:write',
          `POST /integrations/invoice-issuer/${provider}/disconnect`,
          res.status(),
        );
        // The provider was NotConnected above, so the service disconnect
        // is a no-op (204). A 2xx is tolerated only along this path.
        expect(
          res.status(),
          `disconnect pre-gate -> ${res.status()}: ${await res.text()}`,
        ).toBeLessThan(500);
      }
    } finally {
      await noWriteCtx.dispose();
    }
  });
});
