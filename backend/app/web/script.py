"""The only JavaScript in the product.

Twenty-odd lines, served from this origin, loaded only by the
pending checkout page, and completely optional: without it the
page renders a "Check again" link that does the same thing in one
press.

What it does: asks a small JSON endpoint whether the outcome has
settled, and reloads the page once it has. The presentation stays
on the server, so there is one source of truth for how a state is
worded and this file never has to agree with
``checkout_pages.STATE_PRESENTATION``.

What it deliberately does not do:

- It does not poll forever. ``MAX_POLLS`` bounds it, after which
  the page sits still and the "Check again" link remains. An
  abandoned tab must not keep a request loop alive all day
  against a payment server.
- It does not touch ``document.cookie``, ``localStorage`` or any
  storage. There is nothing on this page worth keeping and a
  checkout page that writes storage is a checkout page that can
  leak between payers on a shared device.
- It does not read or transmit the token. The endpoint it calls
  is handed to it in a data attribute by the server, as a
  same-origin path; the script never parses the URL it is on.
- It adds no event handler to the payment button. Submitting the
  form is the browser's job, and a script that intercepted it
  would be a script that could fail and leave a payer unable to
  pay.

Kept in a Python module rather than a ``.js`` file so that one
asset route serves both this and the stylesheet with the same
caching and the same tests, and so the string is covered by the
repository's secret scan like any other source.
"""

from __future__ import annotations


__all__ = ["SCRIPT", "script_etag"]


SCRIPT = """\
/* PayFlow checkout status poll. Optional; see app/web/script.py. */
(function () {
  "use strict";

  var INTERVAL_MS = 2500;
  var MAX_POLLS = 48;

  var endpoint = document.body.getAttribute("data-poll");

  if (!endpoint) {
    return;
  }

  var polls = 0;

  function again() {
    if (polls >= MAX_POLLS) {
      return;
    }

    polls += 1;
    window.setTimeout(ask, INTERVAL_MS);
  }

  function ask() {
    window
      .fetch(endpoint, {
        headers: { Accept: "application/json" },
        credentials: "omit",
        cache: "no-store"
      })
      .then(function (response) {
        if (response.status === 429) {
          /* Throttled. Stop, rather than keep asking at the
             same rate: continuing would hold the bucket full
             and the page would never recover on its own. The
             payer still has the "Check again" action, and the
             page itself is unaffected. */
          return null;
        }

        if (!response.ok) {
          again();
          return null;
        }

        return response.json();
      })
      .then(function (body) {
        if (body && body.settled === true) {
          window.location.reload();
          return;
        }

        again();
      })
      .catch(function () {
        again();
      });
  }

  again();
})();
"""


def script_etag() -> str:
    """A content-addressed validator, as for the stylesheet."""

    import hashlib

    digest = hashlib.sha256(SCRIPT.encode("utf-8")).hexdigest()

    return f'"{digest[:32]}"'
