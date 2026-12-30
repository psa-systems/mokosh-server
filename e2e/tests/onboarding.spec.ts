import { expect, test } from '../lib/fixtures';
import { MAX_PER_PAGE, routes } from '../lib/api';
import { env } from '../lib/env';
import { runSuffix } from '../lib/run';

// The admin half of onboarding: inviting somebody into the tenant, seeing the
// invite listed, and revoking it.
//
// WHY THIS SPEC EXISTS. Account creation is the most fragile flow in the
// product and the top onboarding blocker: prospective users have failed to
// reach a working demo. The standing answer was a weekly manual walk of the
// whole path, which is a habit rather than a gate, and habits lapse. This
// covers the part a machine can check on every run.
//
// WHAT IT DELIBERATELY DOES NOT COVER, and why, so the boundary is recorded
// rather than rediscovered:
//
//   * Self-service registration belongs to bunyip, the OP. This suite drives
//     the PSA API and the mokosh-apps SPA.
//   * `POST /auth/users` writes `status = 'pending'` with no `password_hash`,
//     so a user created that way cannot log in.
//   * The only route to a first password is redeeming an emailed reset token,
//     which needs a mailbox this suite does not have.
//   * There is no `DELETE /auth/users/{id}`, so a user created per run would
//     be permanent residue. The billing spec reads invoices instead of
//     creating them for exactly the same reason.
//
// An invitation has none of those problems: it is admin-only, it is listed,
// and `DELETE /invitations/{id}` takes it back, so a run leaves nothing.
//
// The remaining human steps are therefore signup at bunyip, 2FA enrollment on
// a fresh account, and reading the invite in an inbox.
test.describe('onboarding (admin half)', () => {
  // Staging only. This is the one api spec that sends real mail to a real
  // mailbox and writes a row into the tenant it runs against, so on the
  // production run (`E2E_ENVIRONMENT=production` in .forgejo/workflows/e2e.yml)
  // it does not execute: an invite landing in a customer-facing tenant every
  // run is residue nobody asked for, and the invite mail would be real.
  test.skip(
    () => (process.env.E2E_ENVIRONMENT ?? 'unknown') === 'production',
    'creates an invitation and sends real mail; staging only',
  );
  test('an invitation is created, listed, and revoked', async ({ request }) => {
    // A plus-address on the E2E account's own mailbox: the invite mail is
    // real and leaves the server, so it has to land somewhere the team owns.
    // The run tag makes the address unique per run, which keeps the create
    // from colliding with an invite an earlier run left pending if a revoke
    // ever fails.
    const tag = runSuffix();
    const [local, domain] = env.email.split('@');
    expect(domain, 'E2E_EMAIL must be a full address').toBeTruthy();
    const invitee = `${local}+${tag}@${domain}`;

    const created = await request.post(routes.invitations, {
      // The invite is created only to drive the create / list / revoke
      // path; it is never redeemed, so the role on it does not shape what
      // the test proves. 'technician' is the lowest-privilege role in
      // `roles.rs` and keeps the stranded-row blast radius minimal if the
      // finally-revoke below ever fails to remove it.
      data: { email: invitee, role: 'technician' },
    });
    expect(created.status(), `create invitation failed: ${await created.text()}`).toBe(200);

    const invitation = (await created.json()) as {
      id: string;
      email: string;
      status: string;
      mail_sent?: boolean;
    };
    expect(invitation.id).toBeTruthy();

    // From here on, every exit path (pass, failed assertion, thrown
    // network error) must revoke the invite. Without the try/finally,
    // an assertion between create and the explicit revoke below would
    // strand a real pending invite on the tenant after the mailer has
    // already dispatched real mail. The spec header's "leaves nothing"
    // claim depends on this.
    try {
      expect(invitation.email).toBe(invitee);
      expect(invitation.status).toBe('pending');

      // `mail_sent` is on the create response only, because creating is the one
      // interaction that tries to send. Read it precisely: `true` means the
      // dispatch committed its queued rows, which the DispatcherWorker delivers
      // afterwards, so this proves the invite reached the notification path and
      // not that a relay accepted the message. Proving delivery to a real inbox
      // is a separate job and needs a human reading mail.
      //
      // It is still the right assertion here. The invite row commits even when
      // dispatch fails, so a `false` is a working API over a silent onboarding
      // failure: the invitee is never told. The field is absent entirely when a
      // deployment has no mailer configured, which is why this asserts the value
      // rather than merely that it is not false.
      expect(
        invitation.mail_sent,
        'the invite committed but its notification dispatch did not; check the mailer and the invitations.created template',
      ).toBe(true);

      const listed = await request.get(`${routes.invitations}?per_page=${MAX_PER_PAGE}`);
      expect(listed.status()).toBe(200);
      const pending = (await listed.json()) as { data: Array<{ id: string; status: string }> };
      const found = pending.data.find((i) => i.id === invitation.id);
      expect(found, 'the new invitation is missing from the pending list').toBeTruthy();
      expect(found?.status).toBe('pending');

      const revoked = await request.delete(routes.invitation(invitation.id));
      expect(revoked.status(), `revoke failed: ${await revoked.text()}`).toBe(200);

      // The list is pending-only, so a revoked invite drops out of it. This is
      // the no-residue check, not a second read for its own sake.
      const after = await request.get(`${routes.invitations}?per_page=${MAX_PER_PAGE}`);
      expect(after.status()).toBe(200);
      const remaining = (await after.json()) as { data: Array<{ id: string }> };
      expect(remaining.data.map((i) => i.id)).not.toContain(invitation.id);
    } finally {
      // Belt and suspenders: if the explicit revoke above ran, this
      // returns 404 and is a no-op. If the path got there via a thrown
      // assertion, this is what removes the row. Any other non-2xx is
      // logged but swallowed so the primary failure above surfaces to
      // the reporter unmasked.
      try {
        const cleanup = await request.delete(routes.invitation(invitation.id));
        if (!cleanup.ok() && cleanup.status() !== 404) {
          // eslint-disable-next-line no-console
          console.warn(
            `onboarding cleanup revoke returned ${cleanup.status()}: ${await cleanup.text()}`,
          );
        }
      } catch (err) {
        // eslint-disable-next-line no-console
        console.warn(`onboarding cleanup revoke threw: ${err instanceof Error ? err.message : err}`);
      }
    }
  });
});
