"""Pure credential policy.

Modules in this package decide credential format, scope and
lifecycle questions. They perform no database access, no network
access and no authorization lookups.

Two trust boundaries live side by side here and must never be
merged:

- Merchant API credentials are held BY the merchant and prove a
  merchant's own server identity. They are issued, listed, rotated
  and revoked by authorized merchant users.
- Provider webhook credentials are held BY the payment provider
  and prove that an inbound event came from that provider. No
  merchant user may read, write, rotate or select one.

A credential of either kind is evidence of an identity. Neither
kind is, by itself, authority to mutate payment state.
"""
