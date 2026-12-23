# What Mokosh's accounting owns, and what it hands to a ledger

Mokosh is not a general ledger, and this is the line. It exists because a
vendors and bills subsystem drifts into being half a general ledger when
nothing states where it stops, and because "getting accounting into Mokosh"
was asked for without a boundary attached.

## The rule

**Mokosh owns what it can source from its own work.** Time, mileage, assets,
tickets, quotes, invoices, payments, vendor bills and expense claims all
originate in Mokosh, so Mokosh is the system of record for them: it knows which
ticket a billable hour belongs to, which asset a supplier's bill paid for, and
which contact approved a quote. Nothing outside can reconstruct those links.

**Mokosh integrates for anything that needs a chart of accounts, tax filing or
reconciliation.** Those carry obligations a PSA has no business holding: a
statutory chart, period closing, audit trails over the accounts themselves, and
filing deadlines. The accounting product the MSP already uses holds them.

Two things follow directly:

- A document Mokosh raises is pushed to the ledger, never recreated there by
  hand. The delegated-issuing paths exist for exactly that.
- A number the ledger owns is read back, never recomputed locally from the
  provider's events. Inbound payments are reconciled against what the provider
  says it holds in total.

## What that means in the code today

The boundary is already enforced in several places, and the detail lives with
each rule in [`../invariants/billing.md`](../invariants/billing.md):

| Concern                                                                                 | Where it sits                                                                                         |
| --------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| Money totals on receivables and payables                                                | Mokosh. One writer per total, computed from the rows rather than nudged                               |
| Which document type the provider holds for a bill, credit note or reimbursed claim      | The provider. Each client asserts its own document type                                               |
| Inbound payment amounts                                                                 | The provider. Reconciled by difference against its running total, so a redelivery writes nothing      |
| The account money left from, the expense account a line posts to, the person reimbursed | Mapped, not invented. A missing mapping is a refusal naming the route that sets it                    |
| Chart of accounts, period close, tax filing                                             | Out of scope. Mokosh holds no account tree                                                            |
| Write-off                                                                               | Mokosh, and it deliberately does not void the provider's copy: the MSP still considers the money owed |

## What the boundary does not excuse

A link that only Mokosh can know has to exist in Mokosh even when the money
side is delegated. A vendor bill that paid for an asset, or that arrived
because of a ticket, is the example: no ledger can derive that association, so
"the ledger owns accounting" is not a reason to leave it unrecorded here.

## Deciding where something new goes

Ask whether Mokosh can source the fact from its own work.

- Yes, and it is a document or an amount: Mokosh records it, and pushes it if
  delegation is on.
- Yes, but it is a classification the accountant owns (an account code, a tax
  treatment): Mokosh stores the mapping, not the taxonomy.
- No: Mokosh reads it, and treats the ledger's answer as authoritative.
