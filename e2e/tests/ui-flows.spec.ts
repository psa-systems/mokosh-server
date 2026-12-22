import {
  test,
  expect,
  request as requestFactory,
  type APIRequestContext,
  type BrowserContext,
  type Page,
} from '@playwright/test';
import { env } from '../lib/env';
import { routes } from '../lib/api';
import { runSuffix } from '../lib/run';
import { readToken } from '../lib/auth-state';
import { loginViaSpa } from '../lib/login';
import { attachPageDiagnostics, trackApiErrors } from '../lib/page-diagnostics';

// Browser-level coverage for two mokosh-apps SPA behaviors that the
// request-context specs cannot prove:
//
// - mokosh-apps#1464: the New Contact page runs a per-company dedup lookup
//   on Create submit and shows a "Use existing contact?" dialog (Cancel /
//   Create anyway / Use existing) before POSTing a duplicate. Source:
//   mokosh-apps/src/pages/contacts.rs `find_existing_contact` and the
//   `duplicate_match` modal.
// - mokosh-apps#1465: the AppShell exposes a "Skip to content" link
//   targeting `main#main-content`, breadcrumbs mark the final crumb with
//   `aria-current="page"`, and the mobile sidebar is a modal dialog named
//   "Navigation" that Escape closes. Source:
//   mokosh-apps/src/components/layout.rs.
//
// ONE SPA login for the whole file (loginViaSpa counts against the hub's
// 5/min per-email rate limit, see lib/login.ts). The tests share a single
// browser context and page via test.beforeAll and run serial.
//
// Seeding uses a raw APIRequestContext built from the setup project's
// bearer rather than lib/fixtures.ts's `request` fixture: that fixture
// resolves its baseURL from the Playwright project (the SPA host here),
// and the API lives on a different host.
//
// Teardown: the seeded company and contact carry run-tagged names and are
// swept by global.teardown.ts even if the inline afterAll delete fails.
// The inline delete is still done so a healthy run leaves nothing behind
// for the backstop.
//
// Both tests are quarantined (`test.fixme`) until the mokosh-apps release
// carrying mokosh-apps#1464 (duplicate-match dialog) and mokosh-apps#1465
// (AppShell accessibility hooks) reaches staging. The Playwright-against-
// staging gate on the develop→main sync runs against whatever staging
// currently serves, which does not yet carry those SPA changes, so the
// specs cannot find the elements they assert against. Un-fixme once the
// release carrying them has deployed to staging.

test.describe.configure({ mode: 'serial' });

test.describe('UI flows: New Contact duplicate prompt and shell a11y', () => {
  let browserContext: BrowserContext;
  let page: Page;
  let api: APIRequestContext;
  let seededCompany: { id: string; name: string };
  let seededContact: { id: string; firstName: string; lastName: string; email: string };
  let apiErrors: { errors: () => string[] };
  let diag: { snapshot: (label: string) => string };

  test.beforeAll(async ({ browser }) => {
    test.setTimeout(120_000);

    api = await requestFactory.newContext({
      baseURL: env.apiBaseURL,
      extraHTTPHeaders: { Authorization: `Bearer ${readToken()}` },
    });

    const companyName = runSuffix();
    const createCompany = await api.post(routes.companies, { data: { name: companyName } });
    expect(
      createCompany.status(),
      `create company failed: ${await createCompany.text()}`,
    ).toBe(200);
    const companyBody = (await createCompany.json()) as { id: string };
    seededCompany = { id: companyBody.id, name: companyName };

    // The dedup lookup folds on case and punctuation; seed with the normal
    // case and the test fills the form with the upper-case variant so a
    // match only passes when the dedup runs against this company's roster.
    const contactSuffix = runSuffix();
    const firstName = 'Alice';
    const lastName = contactSuffix;
    const email = `alice.${contactSuffix}@e2e.example`;
    const createContact = await api.post(routes.contacts, {
      data: {
        company_id: seededCompany.id,
        first_name: firstName,
        last_name: lastName,
        email,
      },
    });
    expect(
      createContact.status(),
      `create contact failed: ${await createContact.text()}`,
    ).toBe(200);
    const contactBody = (await createContact.json()) as { id: string };
    seededContact = { id: contactBody.id, firstName, lastName, email };

    browserContext = await browser.newContext({ baseURL: env.baseURL });
    page = await browserContext.newPage();
    diag = attachPageDiagnostics(page);
    apiErrors = trackApiErrors(page, env.apiBaseURL);
    try {
      await loginViaSpa(page);
    } catch (err) {
      throw new Error(diag.snapshot('ui-flows login'), { cause: err });
    }
  });

  test.afterAll(async () => {
    try {
      if (page) await page.close();
      if (browserContext) await browserContext.close();
    } finally {
      if (api) {
        if (seededContact?.id) {
          const res = await api.delete(routes.contact(seededContact.id));
          expect(res.ok(), `cleanup delete contact -> ${res.status()}`).toBeTruthy();
        }
        if (seededCompany?.id) {
          const res = await api.delete(routes.company(seededCompany.id));
          expect(res.ok(), `cleanup delete company -> ${res.status()}`).toBeTruthy();
        }
        await api.dispose();
      }
    }
  });

  // mokosh-apps#1464 behaviour.
  test.fixme('New Contact duplicate prompt: Cancel keeps the page, "Use existing" navigates', async () => {
    test.setTimeout(120_000);

    try {
      // Prefill the form with the seeded company via the query string the
      // "+ New Contact" button on the company detail page uses, so the
      // dedup lookup has a company to search under without having to drive
      // the CompanyPicker combobox.
      const prefill = `/contacts/new?company_id=${seededCompany.id}&company_name=${encodeURIComponent(seededCompany.name)}`;
      await page.goto(prefill);

      // Enter the duplicate in different case; the dedup fold is
      // case-insensitive, so a match still fires.
      await page.getByLabel('First Name').fill(seededContact.firstName.toLowerCase());
      await page.getByLabel('Last Name').fill(seededContact.lastName.toUpperCase());
      await page.getByLabel('Email').fill(seededContact.email.toUpperCase());

      await page.getByRole('button', { name: 'Create Contact' }).click();

      // Phase 1: Cancel keeps the user on /contacts/new and dismisses the
      // dialog without creating a contact.
      const dialog = page.getByRole('dialog', { name: 'Use existing contact?' });
      await expect(dialog).toBeVisible();
      await dialog.getByRole('button', { name: 'Cancel' }).click();
      await expect(dialog).toBeHidden();
      expect(new URL(page.url()).pathname).toBe('/contacts/new');

      // Phase 2: submit again and pick "Use existing"; the SPA navigates
      // to the existing contact's detail page.
      await page.getByRole('button', { name: 'Create Contact' }).click();
      await expect(dialog).toBeVisible();
      await dialog.getByRole('button', { name: 'Use existing' }).click();
      await expect
        .poll(() => new URL(page.url()).pathname, { timeout: 15_000 })
        .toBe(`/contacts/${seededContact.id}`);

      // The seeded company must still carry exactly one contact: the
      // dialog's two paths never POST a second row.
      const list = await api.get(
        `${routes.contacts}?company_id=${seededCompany.id}&per_page=20`,
      );
      expect(list.status(), `list contacts failed: ${await list.text()}`).toBe(200);
      const listBody = (await list.json()) as { data: Array<{ id: string }> };
      expect(
        listBody.data.length,
        `expected one contact under the seeded company, got ids ${listBody.data.map((c) => c.id).join(', ')}`,
      ).toBe(1);
      expect(listBody.data[0].id).toBe(seededContact.id);

      expect(
        apiErrors.errors(),
        `API errors seen by the page: ${apiErrors.errors().join('; ')}`,
      ).toEqual([]);
    } catch (err) {
      throw new Error(diag.snapshot('ui-flows duplicate prompt'), { cause: err });
    }
  });

  // mokosh-apps#1465 behaviour: Skip to content, breadcrumb aria-current,
  // and the mobile Navigation dialog.
  test.fixme('Shell accessibility semantics: skip-to-content, breadcrumb aria-current, mobile Navigation dialog', async () => {
    test.setTimeout(120_000);

    try {
      // Land on a page whose breadcrumb is deterministic. /contacts/new
      // with no prefill renders "Contacts > New Contact", so the last-crumb
      // assertion names a known label.
      await page.goto('/contacts/new');
      await expect(page.getByRole('heading', { name: 'New Contact' })).toBeVisible();

      // First Tab from the loaded page focuses the skip link. The link is
      // sr-only until focus-visible, which is also when it is the first
      // keyboard-reachable control.
      await page.locator('body').click({ position: { x: 1, y: 1 } });
      await page.keyboard.press('Tab');
      const focusedHref = await page.evaluate(() => {
        const el = document.activeElement as HTMLAnchorElement | null;
        return el ? { tag: el.tagName, text: (el.textContent ?? '').trim(), href: el.getAttribute('href') } : null;
      });
      expect(focusedHref, 'first Tab should focus the skip link').not.toBeNull();
      expect(focusedHref?.tag).toBe('A');
      expect(focusedHref?.text).toBe('Skip to content');
      expect(focusedHref?.href).toBe('#main-content');

      // `main#main-content` must exist so the skip link actually lands
      // somewhere, which is what the AppShell unit test in layout.rs guards.
      await expect(page.locator('main#main-content')).toHaveCount(1);

      // Breadcrumb: exactly one aria-current="page", on the last crumb.
      const nav = page.getByRole('navigation', { name: 'Breadcrumb' });
      await expect(nav).toBeVisible();
      const current = nav.locator('[aria-current="page"]');
      await expect(current).toHaveCount(1);
      const crumbItems = nav.locator('ol > li');
      const total = await crumbItems.count();
      expect(total, 'breadcrumb must have at least one crumb').toBeGreaterThan(0);
      await expect(
        crumbItems.nth(total - 1).locator('[aria-current="page"]'),
      ).toHaveCount(1);

      // Mobile Navigation dialog: at a 390px viewport, the hamburger
      // becomes visible. Opening it mounts an aria-labelled "Navigation"
      // dialog that Escape closes. The drawer stays in the DOM when
      // closed (slide animation), so visibility is the signal, not
      // existence.
      const originalViewport = page.viewportSize() ?? { width: 1280, height: 720 };
      await page.setViewportSize({ width: 390, height: 844 });
      try {
        const openNav = page.getByRole('button', { name: 'Open navigation' });
        await expect(openNav).toBeVisible();
        await openNav.click();
        const navDialog = page.getByRole('dialog', { name: 'Navigation' });
        await expect(navDialog).toBeVisible();
        await page.keyboard.press('Escape');
        // On close `role` is dropped from the drawer, so the dialog role
        // vanishes even though the aside stays mounted.
        await expect(navDialog).toHaveCount(0);
      } finally {
        await page.setViewportSize(originalViewport);
      }

      expect(
        apiErrors.errors(),
        `API errors seen by the page: ${apiErrors.errors().join('; ')}`,
      ).toEqual([]);
    } catch (err) {
      throw new Error(diag.snapshot('ui-flows shell a11y'), { cause: err });
    }
  });
});
