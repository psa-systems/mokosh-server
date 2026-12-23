// Shared API helpers: route constants, PKCE primitives, and OIDC discovery.
//
// The PSA JSON API lives under /api/v1 on the mokosh host; the OIDC/SSO surface
// (/oauth2/*, /.well-known/openid-configuration) belongs to bunyip and is
// served at the root of a DIFFERENT host, `env.opBaseURL`. mokosh mounts no
// /oauth2/* route. The `api` Playwright project picks up
// a Bearer token from the setup project (see e2e/lib/auth-state.ts) and the
// custom `test` fixture in e2e/lib/fixtures.ts attaches it as the
// `Authorization` header on every request, so handlers see the same auth path
// the SPA uses (`src/modules/auth/middleware.rs:67,121-127`).

import { createHash, randomBytes } from 'node:crypto';
import type { APIRequestContext } from '@playwright/test';

export const API_V1 = '/api/v1';

// The largest page the API will serve, and the largest one a test may ask for.
//
// the suite asked for 200 everywhere it listed a collection to check
// that the row it had just created was in it. The server now treats a `per_page` above
// `PaginationParams::MAX_PER_PAGE` as a parse-time rejection rather than a silent
// clamp, because a clamp makes truncation look like completion, so every one of
// those became a 400 and ten specs failed at the same line. The value lives here
// once, named after the server constant it has to match; a unit test in
// `src/utils/pagination.rs` fails the build if any `per_page` literal under
// `e2e/` exceeds it, so the two cannot drift apart again in silence.
// SPEC-10.215: must match PaginationParams::MAX_PER_PAGE in src/utils/pagination.rs.
export const MAX_PER_PAGE = 100;

export const routes = {
  version: `${API_V1}/version`,
  health: `${API_V1}/health`,
  tickets: `${API_V1}/tickets`,
  ticket: (id: string) => `${API_V1}/tickets/${id}`,
  companies: `${API_V1}/contacts/companies`,
  company: (id: string) => `${API_V1}/contacts/companies/${id}`,
  contacts: `${API_V1}/contacts/contacts`,
  contact: (id: string) => `${API_V1}/contacts/contacts/${id}`,
  // an uploaded .vcf file.
  vcardUploads: `${API_V1}/integrations/contact-sync/vcard/uploads`,
  vcardPreview: (id: string) => `${API_V1}/integrations/contact-sync/vcard/uploads/${id}/preview`,
  tenants: `${API_V1}/tenants`,
  tenant: (id: string) => `${API_V1}/tenants/${id}`,
  // Installed integrations, including which payment providers a tenant has
  // connected. A plain array, not a paginated envelope.
  integrations: `${API_V1}/integrations`,
  // Payment gateways. The list never returns a stored credential (only
  // `configured: true`); `{provider}/check` calls the provider and writes
  // nothing, which is why it is a POST.
  paymentGateways: `${API_V1}/payment-gateways`,
  paymentGatewayCheck: (provider: string) => `${API_V1}/payment-gateways/${provider}/check`,
  // Tenant-user invitations, the admin half of onboarding. Every route is
  // admin-only (SPEC-5.539); DELETE revokes, so a spec leaves no invite behind.
  invitations: `${API_V1}/invitations`,
  invitation: (id: string) => `${API_V1}/invitations/${id}`,
  authMe: `${API_V1}/auth/me`,
  authLogout: `${API_V1}/auth/logout`,
  // Personal API keys. GET/POST /me/api-keys are scoped on `api_keys:read`
  // and `api_keys:write`; DELETE on `api_keys:write`.
  authMeApiKeys: `${API_V1}/auth/me/api-keys`,
  authMeApiKey: (id: string) => `${API_V1}/auth/me/api-keys/${id}`,
  // User management (admin-only; scoped on `users:read` / `users:write`).
  authUsers: `${API_V1}/auth/users`,
  authUser: (id: string) => `${API_V1}/auth/users/${id}`,
  // Invoice-issuer connect routes (admin-only; scoped on
  // `invoices:read` / `invoices:write`).
  invoiceIssuerConnect: (provider: string) =>
    `${API_V1}/integrations/invoice-issuer/${provider}`,
  invoiceIssuerAuthorize: (provider: string) =>
    `${API_V1}/integrations/invoice-issuer/${provider}/authorize`,
  invoiceIssuerDisconnect: (provider: string) =>
    `${API_V1}/integrations/invoice-issuer/${provider}/disconnect`,
  oidcDiscovery: '/.well-known/openid-configuration',

  // Per-tenant module enable/disable. Modules are gated and default to
  // DISABLED (is_module_enabled COALESCEs a missing row to FALSE), so a spec
  // for a gated module must enable it first - see lib/factories.enableModule.
  settingsModule: (name: string) => `${API_V1}/settings/modules/${name}`,

  // Time tracking (routes merged at the /api/v1 top level).
  workTypes: `${API_V1}/work-types`,
  workType: (id: string) => `${API_V1}/work-types/${id}`,
  timeEntries: `${API_V1}/time-entries`,
  timeEntry: (id: string) => `${API_V1}/time-entries/${id}`,
  roundingRules: `${API_V1}/time-rounding-rules`,
  roundingRule: (id: string) => `${API_V1}/time-rounding-rules/${id}`,

  // Projects.
  projects: `${API_V1}/projects`,
  project: (id: string) => `${API_V1}/projects/${id}`,
  projectPhases: (id: string) => `${API_V1}/projects/${id}/phases`,
  phase: (id: string) => `${API_V1}/phases/${id}`,
  taskStatuses: `${API_V1}/task-statuses`,
  taskStatus: (id: string) => `${API_V1}/task-statuses/${id}`,
  projectTasks: (id: string) => `${API_V1}/projects/${id}/tasks`,
  task: (id: string) => `${API_V1}/tasks/${id}`,

  // Billing.
  invoices: `${API_V1}/invoices`,
  invoice: (id: string) => `${API_V1}/invoices/${id}`,
  payments: `${API_V1}/payments`,
  payment: (id: string) => `${API_V1}/payments/${id}`,
  taxRates: `${API_V1}/tax-rates`,
  taxRate: (id: string) => `${API_V1}/tax-rates/${id}`,

  // Contracts.
  contracts: `${API_V1}/contracts`,
  contract: (id: string) => `${API_V1}/contracts/${id}`,
  contractItems: (id: string) => `${API_V1}/contracts/${id}/items`,
  contractItem: (id: string) => `${API_V1}/contract-items/${id}`,
  hourBalance: (id: string) => `${API_V1}/contracts/${id}/hour-balance`,
  rateCards: `${API_V1}/rate-cards`,
  rateCard: (id: string) => `${API_V1}/rate-cards/${id}`,

  // Calendar / scheduling (merged at the /api/v1 top level).
  appointments: `${API_V1}/appointments`,
  appointment: (id: string) => `${API_V1}/appointments/${id}`,
  timeOff: `${API_V1}/time-off`,
  timeOffItem: (id: string) => `${API_V1}/time-off/${id}`,
  onCallSchedules: `${API_V1}/on-call-schedules`,
  onCallSchedule: (id: string) => `${API_V1}/on-call-schedules/${id}`,

  // SLA (not module-gated, writes are admin-only).
  slaPolicies: `${API_V1}/sla/policies`,
  slaPolicy: (id: string) => `${API_V1}/sla/policies/${id}`,
  slaBusinessHours: `${API_V1}/sla/business-hours`,
  slaBusinessHour: (id: string) => `${API_V1}/sla/business-hours/${id}`,
  slaHolidayCalendars: `${API_V1}/sla/holiday-calendars`,
  slaHolidayCalendar: (id: string) => `${API_V1}/sla/holiday-calendars/${id}`,

  // Assets / CMDB.
  assetTypes: `${API_V1}/asset-types`,
  assetType: (id: string) => `${API_V1}/asset-types/${id}`,
  assets: `${API_V1}/assets`,
  asset: (id: string) => `${API_V1}/assets/${id}`,
  assetConfigItems: (assetId: string) => `${API_V1}/assets/${assetId}/configuration-items`,
  configItem: (id: string) => `${API_V1}/configuration-items/${id}`,

  // Knowledge base. Category + article slugs are unique per tenant.
  kbCategories: `${API_V1}/kb/categories`,
  kbCategory: (id: string) => `${API_V1}/kb/categories/${id}`,
  kbArticles: `${API_V1}/kb/articles`,
  kbArticle: (id: string) => `${API_V1}/kb/articles/${id}`,
  kbArticleVersions: (id: string) => `${API_V1}/kb/articles/${id}/versions`,

  // Notifications (not module-gated, writes admin-only). Templates,
  // channels, and rules are create/list/delete only (no update or get-by-id).
  notificationTemplates: `${API_V1}/notification-templates`,
  notificationTemplate: (id: string) => `${API_V1}/notification-templates/${id}`,
  notificationChannels: `${API_V1}/notification-channels`,
  notificationChannel: (id: string) => `${API_V1}/notification-channels/${id}`,

  // Settings (tenant settings keyed by category + key, admin writes).
  settings: `${API_V1}/settings`,
  settingsCategory: (category: string) => `${API_V1}/settings/${category}`,
  setting: (category: string, key: string) => `${API_V1}/settings/${category}/${key}`,

  // Audit log (read-only, admin).
  auditLog: `${API_V1}/audit-log`,

  // Reports (module-gated, read-only aggregations).
  reports: `${API_V1}/reports`,
  reportDashboard: `${API_V1}/reports/dashboard`,
  reportTickets: `${API_V1}/reports/tickets`,
  reportTime: `${API_V1}/reports/time`,
  reportBilling: `${API_V1}/reports/billing`,
  reportExport: (report: string) => `${API_V1}/reports/${report}/export`,

  // RMM (module-gated 'rmm_integration', admin-only).
  rmmConnections: `${API_V1}/rmm/connections`,
  rmmConnection: (id: string) => `${API_V1}/rmm/connections/${id}`,
  rmmAlertRules: `${API_V1}/rmm/alert-rules`,
  rmmAlertRule: (id: string) => `${API_V1}/rmm/alert-rules/${id}`,
  rmmDeviceMappings: `${API_V1}/rmm/device-mappings`,
  rmmDeviceMapping: (id: string) => `${API_V1}/rmm/device-mappings/${id}`,

  // Dispatch board (RequireCalendar; requires from+to query params).
  dispatch: `${API_V1}/dispatch`,
} as const;

function base64url(buf: Buffer): string {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export interface Pkce {
  verifier: string;
  challenge: string;
  method: 'S256';
}

// RFC 7636 PKCE pair (S256). Verifier is 43-128 chars of base64url.
export function makePkce(): Pkce {
  const verifier = base64url(randomBytes(48));
  const challenge = base64url(createHash('sha256').update(verifier).digest());
  return { verifier, challenge, method: 'S256' };
}

export interface OidcEndpoints {
  authorization_endpoint: string;
  token_endpoint: string;
  userinfo_endpoint: string;
  jwks_uri: string;
  issuer: string;
}

// Fetch the live discovery document so the token-flow test targets whatever
// endpoints the deployment actually advertises rather than hard-coded paths.
export async function discoverOidc(
  request: APIRequestContext,
  baseURL: string,
): Promise<OidcEndpoints> {
  const res = await request.get(`${baseURL}${routes.oidcDiscovery}`);
  if (!res.ok()) {
    throw new Error(
      `OIDC discovery failed: GET ${routes.oidcDiscovery} -> ${res.status()}`,
    );
  }
  return (await res.json()) as OidcEndpoints;
}

// A throwaway base64url token suitable for `state` / `nonce`.
export function randomToken(): string {
  return base64url(randomBytes(16));
}
