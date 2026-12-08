"""The design tokens and the stylesheet.

One file, served as one static asset under a Content-Security-
Policy that allows only ``self``. Nothing here is interpolated
into a page, so this is the one module in the package that may
contain braces freely.

The design brief, and the choices made against it
=================================================

Two surfaces, two audiences, two different jobs.

**The hosted checkout** is read by a person in India paying a
business they may not know, on a phone, in under a minute,
possibly suspicious. Its job is certainty: what am I paying, to
whom, and what just happened. Everything below serves that.

**The dashboard** is read by a shop owner or their developer
answering one question: did that money arrive, and if not, why.
Its job is comparison across rows, so it is a table and not a
wall of cards.

Colour
------

``--ink`` is ``#141B2D``: a genuinely blue-black, not a tinted
near-black. Indian financial trust reads as deep indigo ink, and
the page is overwhelmingly ink on paper.

``--marigold`` ``#BC7A09`` is the only accent and appears as a
**structural mark** -- a 3px rule beneath the amount, the pending
state -- never as a fill behind text and never as a gradient. It
is warm and specific to this market without being the clay-orange
every generated page reaches for. It is a deeper brass than the
first draft chose, because the lighter tone reached only 2.64:1
against paper and a focus indicator owes a person 3:1 -- the
contrast requirement picked the shade, and the deeper one suits
the subject better anyway.

The primary button is **ink, not marigold**. Marigold on white
cannot carry white text at an accessible contrast, and more to the
point, "give us your money" is the most serious moment in the
product and should look it. Boldness is spent on the amount's
typography instead, which is the one thing a payer actually needs
to see from across a room.

The three state colours are deep and desaturated, so they read as
stamps in a ledger rather than as notification pills:

    --sealed   #1A6B4A   money moved
    --refused  #A3231D   nothing moved
    --pending  #8A6A1F   we do not yet know

"We do not yet know" having its own colour is a product decision,
not a palette decision. A payment platform that renders an
unknown outcome as either success or failure is lying, and this is
the phase that made unknown outcomes representable.

Type
----

**No web fonts.** A payment page that fetches a font from a third
party tells that third party who is paying whom, and blocks the
first paint on a connection the payer may not have. So the system
UI stack, used with enough care that it does not read as the
default: tight tracking at display sizes, a deliberate size
relationship between the currency symbol and the figure, and
``tabular-nums slashed-zero`` on every number in the product so
columns of money align and a zero is never an O.

Monospace appears only on machine identifiers -- order
references, provider payment references, key locators -- because
those are strings a human compares character by character, and
that is what monospace is for. It is never used for labels.

Structure
---------

Rules carry information rather than decorating. A statement row is
a label, a dotted leader, and a value: the leader is what tells
you which value belongs to which label when the row is wide, which
is exactly the device a printed statement uses and exactly the
problem a wide row has.

There are no cards on the checkout. The page *is* the document.

Quality floor
-------------

Responsive to 320px, visible keyboard focus on every interactive
element, ``prefers-reduced-motion`` respected, ``prefers-color-
scheme: dark`` supported from the same tokens, and every
foreground/background pair meeting WCAG AA. The contrast ratios
are asserted in ``tests/test_web_design.py`` rather than eyeballed.
"""

from __future__ import annotations


__all__ = [
    "STYLESHEET",
    "STYLESHEET_PATH",
    "TOKENS",
    "stylesheet_etag",
]


STYLESHEET_PATH = "/checkout/assets/payflow.css"


# The tokens, duplicated here as data so a test can assert the
# contrast ratios of the pairs the pages actually use. The CSS
# below is the authority for rendering; this is the authority for
# the test, and a test asserts every value here appears there.
TOKENS = {
    "ink": "#141B2D",
    "ink-soft": "#4A5468",
    "paper": "#FDFDFB",
    "paper-sunk": "#F4F3EE",
    "rule": "#DAD7CE",
    "marigold": "#BC7A09",
    "sealed": "#1A6B4A",
    "refused": "#A3231D",
    "pending": "#8A6A1F",
}


STYLESHEET = """\
/* PayFlow OS -- hosted checkout and merchant dashboard.
   Phase 7G.16. No third-party resources, no web fonts. */

:root {
  --ink: #141B2D;
  --ink-soft: #4A5468;
  --paper: #FDFDFB;
  --paper-sunk: #F4F3EE;
  --rule: #DAD7CE;
  --marigold: #BC7A09;
  --sealed: #1A6B4A;
  --refused: #A3231D;
  --pending: #8A6A1F;

  --sealed-wash: #EBF4EF;
  --refused-wash: #FBEDEC;
  --pending-wash: #FAF3E3;

  --ui: system-ui, -apple-system, "Segoe UI Variable Text",
        "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  --mono: ui-monospace, "Cascadia Mono", "SF Mono", Menlo,
          Consolas, "Liberation Mono", monospace;

  --step: 0.5rem;
  --measure: 34rem;
  --radius: 3px;
}

@media (prefers-color-scheme: dark) {
  :root {
    --ink: #EDEEF2;
    --ink-soft: #9AA3B5;
    --paper: #11151F;
    --paper-sunk: #1A2030;
    --rule: #2C3448;
    --marigold: #E8A838;
    --sealed: #5CC08F;
    --refused: #E8827C;
    --pending: #D4A94A;

    --sealed-wash: #16241E;
    --refused-wash: #2A1917;
    --pending-wash: #26200F;
  }
}

*, *::before, *::after { box-sizing: border-box; }

html {
  -webkit-text-size-adjust: 100%;
  text-size-adjust: 100%;
}

body {
  margin: 0;
  background: var(--paper);
  color: var(--ink);
  font-family: var(--ui);
  font-size: 1rem;
  line-height: 1.55;
  font-variant-numeric: tabular-nums slashed-zero;
  -webkit-font-smoothing: antialiased;
}

/* Every figure in the product aligns in a column and never
   renders a zero that could be read as a letter. */
.figure, .amount__value, td, th, .mono {
  font-variant-numeric: tabular-nums slashed-zero;
}

.mono {
  font-family: var(--mono);
  font-size: 0.875em;
  letter-spacing: -0.01em;
  word-break: break-all;
}

a { color: var(--ink); text-underline-offset: 0.2em; }
a:hover { text-decoration-thickness: 2px; }

/* One focus treatment everywhere, and it is never removed. */
:focus-visible {
  outline: 2px solid var(--marigold);
  outline-offset: 2px;
  border-radius: 1px;
}

/* ----------------------------------------------------------
   The sandbox declaration.

   Permanent, at the very top, on both surfaces. A test asserts
   every rendered page contains it: a payment product that lets
   anyone wonder whether a charge was real has failed at the
   first hurdle.
   ---------------------------------------------------------- */

.testbar {
  background: var(--ink);
  color: var(--paper);
  padding: calc(var(--step) * 1.25) calc(var(--step) * 2);
  font-size: 0.8125rem;
  letter-spacing: 0.01em;
  display: flex;
  gap: var(--step);
  flex-wrap: wrap;
  align-items: baseline;
}

.testbar__mark {
  font-weight: 650;
}

.testbar__note { color: #C9CEDA; }

@media (prefers-color-scheme: dark) {
  .testbar { background: var(--paper-sunk); color: var(--ink); }
  .testbar__note { color: var(--ink-soft); }
}

/* ----------------------------------------------------------
   Hosted checkout: the page is the document.
   ---------------------------------------------------------- */

.sheet {
  max-width: var(--measure);
  margin: 0 auto;
  padding: calc(var(--step) * 5) calc(var(--step) * 2.5)
           calc(var(--step) * 8);
}

@media (max-width: 30rem) {
  .sheet { padding: calc(var(--step) * 3.5) var(--step)
                   calc(var(--step) * 6); }
}

.payee {
  font-size: 0.9375rem;
  color: var(--ink-soft);
  margin: 0 0 calc(var(--step) * 0.5);
}

.payee__name {
  display: block;
  margin-top: calc(var(--step) * 0.25);
  font-size: 1.375rem;
  font-weight: 600;
  letter-spacing: -0.015em;
  color: var(--ink);
  line-height: 1.25;
}

/* The amount. The one place boldness is spent.

   The symbol is set smaller than the figure and aligned to its
   cap height rather than its baseline, which is the relationship
   a well-set price has and the thing that makes a system font
   stop looking like a default. */
.amount {
  display: flex;
  align-items: flex-start;
  gap: 0.1em;
  margin: calc(var(--step) * 3) 0 0;
  padding-bottom: calc(var(--step) * 2);
  border-bottom: 3px solid var(--marigold);
}

.amount__mark {
  font-size: clamp(1.5rem, 5vw, 2rem);
  font-weight: 500;
  line-height: 1.1;
  padding-top: 0.22em;
  color: var(--ink-soft);
}

.amount__value {
  font-size: clamp(2.5rem, 11vw, 3.75rem);
  font-weight: 600;
  letter-spacing: -0.03em;
  line-height: 1;
}

.amount__code {
  margin-top: calc(var(--step) * 1.5);
  font-size: 0.875rem;
  color: var(--ink-soft);
}

/* Statement rows: label, dotted leader, value. The leader is
   what makes a wide row readable, which is why a printed
   statement has one. */
.statement {
  margin: calc(var(--step) * 4) 0 0;
  padding: 0;
  display: grid;
  gap: calc(var(--step) * 1.75);
}

.statement__row {
  display: flex;
  align-items: baseline;
  gap: 0;
  margin: 0;
}

/* Leader dots: a dotted rule spanning the label's flexed width,
   with the label's own text sitting on an opaque background that
   masks the dots behind it. This is how leader dots have always
   been set, and it keeps the markup to a valid dt/dd pair. */
.statement__label {
  position: relative;
  flex: 1 1 auto;
  min-width: 0;
  margin: 0;
  color: var(--ink-soft);
  font-size: 0.9375rem;
}

.statement__label > span {
  position: relative;
  z-index: 1;
  background: var(--paper);
  padding-right: 0.5em;
}

.statement__label::after {
  content: "";
  position: absolute;
  z-index: 0;
  left: 0;
  right: 0;
  bottom: 0.3em;
  border-bottom: 1px dotted var(--rule);
}

.statement__value {
  position: relative;
  z-index: 1;
  flex: 0 1 auto;
  margin: 0;
  background: var(--paper);
  padding-left: 0.5em;
  text-align: right;
  font-size: 0.9375rem;
}

/* Stacks on a narrow screen: a dotted leader across 300px is
   theatre, not information. */
@media (max-width: 26rem) {
  .statement__row { display: block; }
  .statement__label::after { display: none; }
  .statement__label > span { padding-right: 0; }
  .statement__value {
    padding-left: 0;
    text-align: left;
    margin-top: calc(var(--step) * 0.25);
  }
}

/* ----------------------------------------------------------
   State, stamped.
   ---------------------------------------------------------- */

.stamp {
  margin: calc(var(--step) * 3.5) 0 0;
  padding: calc(var(--step) * 2) calc(var(--step) * 2.25);
  border-left: 3px solid var(--rule);
  background: var(--paper-sunk);
  border-radius: 0 var(--radius) var(--radius) 0;
}

.stamp__headline {
  margin: 0;
  font-size: 1.0625rem;
  font-weight: 600;
  letter-spacing: -0.01em;
}

.stamp__detail {
  margin: calc(var(--step) * 0.75) 0 0;
  font-size: 0.9375rem;
  color: var(--ink-soft);
}

.stamp--sealed {
  border-left-color: var(--sealed);
  background: var(--sealed-wash);
}
.stamp--sealed .stamp__headline { color: var(--sealed); }

.stamp--refused {
  border-left-color: var(--refused);
  background: var(--refused-wash);
}
.stamp--refused .stamp__headline { color: var(--refused); }

.stamp--pending {
  border-left-color: var(--pending);
  background: var(--pending-wash);
}
.stamp--pending .stamp__headline { color: var(--pending); }

/* ----------------------------------------------------------
   Actions.
   ---------------------------------------------------------- */

.act { margin: calc(var(--step) * 4) 0 0; }

.button {
  display: block;
  width: 100%;
  padding: calc(var(--step) * 2.25) calc(var(--step) * 2);
  border: 1px solid var(--ink);
  border-radius: var(--radius);
  background: var(--ink);
  color: var(--paper);
  font: inherit;
  font-size: 1.0625rem;
  font-weight: 600;
  font-variant-numeric: tabular-nums slashed-zero;
  letter-spacing: -0.005em;
  text-align: center;
  text-decoration: none;
  cursor: pointer;
}

.button:hover { background: #000; border-color: #000; }

@media (prefers-color-scheme: dark) {
  .button:hover { background: #FFF; border-color: #FFF; }
}

.button:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}

.button--quiet {
  background: transparent;
  color: var(--ink);
  border-color: var(--rule);
  font-weight: 500;
}

.button--quiet:hover {
  background: var(--paper-sunk);
  border-color: var(--ink-soft);
}

.button--inline {
  display: inline-block;
  width: auto;
  padding: calc(var(--step) * 1.25) calc(var(--step) * 2);
  font-size: 0.9375rem;
}

.act__note {
  margin: calc(var(--step) * 1.5) 0 0;
  font-size: 0.8125rem;
  color: var(--ink-soft);
  text-align: center;
}

/* ----------------------------------------------------------
   Who holds this page. A payer is entitled to know.
   ---------------------------------------------------------- */

.colophon {
  margin: calc(var(--step) * 7) 0 0;
  padding-top: calc(var(--step) * 2.5);
  border-top: 1px solid var(--rule);
  font-size: 0.8125rem;
  color: var(--ink-soft);
  display: flex;
  justify-content: space-between;
  gap: var(--step);
  flex-wrap: wrap;
}

.colophon__mark { font-weight: 600; color: var(--ink); }

/* ----------------------------------------------------------
   Dashboard.
   ---------------------------------------------------------- */

.shell {
  display: grid;
  grid-template-columns: 13rem minmax(0, 1fr);
  min-height: 100vh;
}

@media (max-width: 48rem) {
  .shell { grid-template-columns: minmax(0, 1fr); }
}

.rail {
  border-right: 1px solid var(--rule);
  padding: calc(var(--step) * 3) calc(var(--step) * 2);
}

@media (max-width: 48rem) {
  .rail {
    border-right: 0;
    border-bottom: 1px solid var(--rule);
    padding-bottom: calc(var(--step) * 2);
  }
}

.rail__brand {
  font-size: 1rem;
  font-weight: 650;
  letter-spacing: -0.015em;
  margin: 0 0 calc(var(--step) * 0.5);
}

.rail__org {
  margin: 0 0 calc(var(--step) * 3);
  font-size: 0.8125rem;
  color: var(--ink-soft);
  overflow-wrap: anywhere;
}

.rail__nav { display: grid; gap: calc(var(--step) * 0.25); }

@media (max-width: 48rem) {
  .rail__nav {
    grid-auto-flow: column;
    grid-auto-columns: max-content;
    overflow-x: auto;
    gap: var(--step);
  }
}

.rail__link {
  display: block;
  padding: calc(var(--step) * 0.875) var(--step);
  border-radius: var(--radius);
  text-decoration: none;
  font-size: 0.9375rem;
  color: var(--ink-soft);
  white-space: nowrap;
}

.rail__link:hover { background: var(--paper-sunk); color: var(--ink); }

.rail__link[aria-current="page"] {
  background: var(--paper-sunk);
  color: var(--ink);
  font-weight: 600;
  box-shadow: inset 3px 0 0 var(--marigold);
}

.main {
  padding: calc(var(--step) * 3) calc(var(--step) * 3.5)
           calc(var(--step) * 8);
  min-width: 0;
}

@media (max-width: 30rem) {
  .main { padding: calc(var(--step) * 2.5) var(--step)
                  calc(var(--step) * 6); }
}

.main__head {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: calc(var(--step) * 2);
  flex-wrap: wrap;
  padding-bottom: calc(var(--step) * 1.5);
  border-bottom: 1px solid var(--rule);
}

.main__title {
  margin: 0;
  font-size: 1.375rem;
  font-weight: 600;
  letter-spacing: -0.02em;
}

.main__lede {
  margin: calc(var(--step) * 2) 0 0;
  max-width: 44rem;
  color: var(--ink-soft);
}

.filters {
  display: flex;
  gap: calc(var(--step) * 0.75);
  flex-wrap: wrap;
  margin: calc(var(--step) * 2.5) 0 0;
}

.filters__item {
  padding: calc(var(--step) * 0.75) calc(var(--step) * 1.5);
  border: 1px solid var(--rule);
  border-radius: var(--radius);
  text-decoration: none;
  font-size: 0.875rem;
  color: var(--ink-soft);
}

.filters__item:hover { border-color: var(--ink-soft); color: var(--ink); }

.filters__item[aria-current="true"] {
  background: var(--ink);
  border-color: var(--ink);
  color: var(--paper);
  font-weight: 600;
}

.scroller { overflow-x: auto; margin: calc(var(--step) * 2.5) 0 0; }

table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.9375rem;
}

caption {
  text-align: left;
  color: var(--ink-soft);
  font-size: 0.875rem;
  padding-bottom: var(--step);
}

th {
  text-align: left;
  font-weight: 600;
  font-size: 0.8125rem;
  color: var(--ink-soft);
  padding: var(--step) calc(var(--step) * 1.5)
           var(--step) 0;
  border-bottom: 1px solid var(--rule);
  white-space: nowrap;
}

td {
  padding: calc(var(--step) * 1.75) calc(var(--step) * 1.5)
           calc(var(--step) * 1.75) 0;
  border-bottom: 1px solid var(--rule);
  vertical-align: top;
}

th:last-child, td:last-child { padding-right: 0; }

/* Money right-aligns so the columns compare. */
.num { text-align: right; white-space: nowrap; }

tbody tr:hover { background: var(--paper-sunk); }

.tag {
  display: inline-block;
  padding: 0.1em 0.5em 0.15em;
  border-left: 3px solid var(--rule);
  background: var(--paper-sunk);
  font-size: 0.8125rem;
  font-weight: 600;
  white-space: nowrap;
}

.tag--sealed  { border-left-color: var(--sealed);
                background: var(--sealed-wash);
                color: var(--sealed); }
.tag--refused { border-left-color: var(--refused);
                background: var(--refused-wash);
                color: var(--refused); }
.tag--pending { border-left-color: var(--pending);
                background: var(--pending-wash);
                color: var(--pending); }

.empty {
  margin: calc(var(--step) * 4) 0 0;
  padding: calc(var(--step) * 4);
  border: 1px dashed var(--rule);
  border-radius: var(--radius);
  text-align: center;
}

.empty__title {
  margin: 0;
  font-size: 1.0625rem;
  font-weight: 600;
}

.empty__body {
  margin: var(--step) auto 0;
  max-width: 28rem;
  color: var(--ink-soft);
}

/* ----------------------------------------------------------
   Forms, and the once-only secret.
   ---------------------------------------------------------- */

.field {
  display: grid;
  gap: calc(var(--step) * 0.75);
  margin: calc(var(--step) * 2.5) 0 0;
  max-width: 28rem;
}

.field__label { font-size: 0.9375rem; font-weight: 500; }
.field__hint { font-size: 0.8125rem; color: var(--ink-soft); }

input[type="text"], input[type="url"], input[type="number"],
input[type="email"], input[type="password"],
select {
  font: inherit;
  padding: calc(var(--step) * 1.25) calc(var(--step) * 1.5);
  border: 1px solid var(--rule);
  border-radius: var(--radius);
  background: var(--paper);
  color: var(--ink);
  min-width: 0;
}

input:focus-visible, select:focus-visible {
  border-color: var(--ink-soft);
}

fieldset {
  margin: calc(var(--step) * 2.5) 0 0;
  padding: calc(var(--step) * 2);
  border: 1px solid var(--rule);
  border-radius: var(--radius);
}

legend { padding: 0 var(--step); font-size: 0.9375rem;
         font-weight: 500; }

.scopes { display: grid; gap: var(--step); }
.scopes label { display: flex; gap: var(--step);
                align-items: flex-start; font-size: 0.9375rem; }

/* The one-time secret. Framed as a thing that is about to be
   lost, because it is. */
.reveal {
  margin: calc(var(--step) * 3) 0 0;
  padding: calc(var(--step) * 2.5);
  border: 2px solid var(--marigold);
  border-radius: var(--radius);
  background: var(--pending-wash);
}

.reveal__title { margin: 0; font-size: 1.0625rem;
                 font-weight: 600; }

.reveal__body { margin: var(--step) 0 0;
                color: var(--ink-soft);
                font-size: 0.9375rem; }

.reveal__secret {
  margin: calc(var(--step) * 2) 0 0;
  padding: calc(var(--step) * 1.75);
  background: var(--paper);
  border: 1px solid var(--rule);
  border-radius: var(--radius);
  font-family: var(--mono);
  font-size: 0.875rem;
  word-break: break-all;
  user-select: all;
}

.notice {
  margin: calc(var(--step) * 2.5) 0 0;
  padding: calc(var(--step) * 1.75) calc(var(--step) * 2);
  border-left: 3px solid var(--rule);
  background: var(--paper-sunk);
  border-radius: 0 var(--radius) var(--radius) 0;
  font-size: 0.9375rem;
}

.notice--refused {
  border-left-color: var(--refused);
  background: var(--refused-wash);
}

.notice--sealed {
  border-left-color: var(--sealed);
  background: var(--sealed-wash);
}

.history {
  margin: calc(var(--step) * 3) 0 0;
  padding: 0;
  list-style: none;
  display: grid;
  gap: 0;
}

.history__item {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  gap: var(--step);
  padding: calc(var(--step) * 1.5) 0;
  border-bottom: 1px solid var(--rule);
  align-items: baseline;
}

.history__when { color: var(--ink-soft); font-size: 0.8125rem;
                 white-space: nowrap; }

.history__what { margin: 0; min-width: 0; }

.history__why { color: var(--ink-soft); font-size: 0.875rem; }

.sr-only {
  position: absolute;
  width: 1px; height: 1px;
  padding: 0; margin: -1px;
  overflow: hidden;
  clip: rect(0 0 0 0);
  white-space: nowrap;
  border: 0;
}

.stack { display: grid; gap: calc(var(--step) * 2); }

.row-actions {
  display: flex;
  gap: var(--step);
  flex-wrap: wrap;
  margin: calc(var(--step) * 3) 0 0;
}

/* A compact control that lives inside a table cell: the team
   page's per-row role change. Unlike `.row-actions`, carries no
   top margin -- a table cell already sits inside its row's own
   padding. */
.row-form {
  display: flex;
  gap: calc(var(--step) * 0.5);
  align-items: center;
  flex-wrap: wrap;
}

/* One orchestrated moment: the pending stamp breathes, because
   it is the only thing on the page that is still changing. It
   stops entirely when a person has asked for less motion. */
@media (prefers-reduced-motion: no-preference) {
  .stamp--pending .stamp__headline::after {
    content: "";
    display: inline-block;
    width: 0.4em;
    height: 0.4em;
    margin-left: 0.45em;
    border-radius: 50%;
    background: var(--pending);
    animation: pulse 1.8s ease-in-out infinite;
  }

  @keyframes pulse {
    0%, 100% { opacity: 0.25; }
    50%      { opacity: 1; }
  }
}

@media print {
  .testbar { background: none; color: #000;
             border-bottom: 2px solid #000; }
  .act, .rail { display: none; }
}
"""


def stylesheet_etag() -> str:
    """A content-addressed validator for the stylesheet.

    The asset is immutable for a given build, so the browser may
    cache it hard; derived from the content rather than a version
    constant, so editing the CSS cannot serve a stale copy.
    """

    import hashlib

    digest = hashlib.sha256(
        STYLESHEET.encode("utf-8")
    ).hexdigest()

    return f'"{digest[:32]}"'
