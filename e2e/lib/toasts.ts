// Dismiss open toasts so an unrelated background failure cannot decide a
// test's outcome.
//
// The SPA stacks toasts in `fixed z-50 bottom-4 right-4` (see
// `ToastContainer` in mokosh-apps `src/components/modal.rs`), which sits
// over the bottom-right of the viewport. A primary action rendered there,
// `Create Ticket` on the new-ticket form for one, then cannot be clicked:
// Playwright resolves the button, finds it visible, enabled and stable, and
// every click attempt reports the toast subtree intercepting pointer
// events until the test times out.
//
// A toast about a fetch the test is not asserting on must not decide the
// test's outcome, so a spec whose assertions are about something else
// clears the stack first. The alternative, a forced click, would hide a
// genuine overlay bug just as readily and is not used here.
//
// The query is by role and accessible name: every toast carries a dismiss
// control labelled `Dismiss notification` (`Alert`'s `IconButton` in the
// same SPA file), which is stable across SPA builds in a way the generated
// Tailwind classes are not.

import type { Page } from '@playwright/test';

// Upper bound on dismiss rounds. A page that keeps pushing toasts faster
// than they are dismissed is itself the finding; the cap keeps this helper
// from spinning until the test times out and hiding that.
const MAX_ROUNDS = 10;

// Per-click budget. A toast that auto-dismisses between the count and the
// click leaves a detached handle, which this swallows: the toast is gone,
// which is the outcome asked for.
const CLICK_TIMEOUT_MS = 5_000;

/**
 * Close every open toast. Returns how many were dismissed, so a caller can
 * log it. Safe to call when nothing is open: it answers 0 without waiting.
 */
export async function dismissToasts(page: Page): Promise<number> {
  const dismissals = page.getByRole('button', { name: 'Dismiss notification' });
  let dismissed = 0;

  for (let round = 0; round < MAX_ROUNDS; round += 1) {
    if ((await dismissals.count()) === 0) {
      return dismissed;
    }
    try {
      await dismissals.first().click({ timeout: CLICK_TIMEOUT_MS });
      dismissed += 1;
    } catch {
      // Detached or already gone. Re-count on the next round rather than
      // treating a vanished toast as a failure.
    }
  }

  return dismissed;
}

/**
 * Click `button` with the toast stack cleared first, and clear it once more
 * if a toast arrives during the click and intercepts it.
 *
 * `button` is a Locator; it is typed loosely so this module does not import
 * Playwright's Locator type for one parameter.
 */
export async function clickWithoutToasts(
  page: Page,
  button: { click(options?: { timeout?: number }): Promise<void> },
  timeoutMs = 15_000,
): Promise<void> {
  await dismissToasts(page);
  try {
    await button.click({ timeout: timeoutMs });
  } catch (err) {
    // A toast pushed mid-click (the SPA's shared lists fetch on mount, so a
    // navigation can raise one) intercepts pointer events. Clear and retry
    // once; a second failure is the real one and propagates.
    if ((await dismissToasts(page)) === 0) {
      throw err;
    }
    await button.click({ timeout: timeoutMs });
  }
}
