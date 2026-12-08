# PayFlow OS - Delivery Plan

Status: Phase 1A in progress

## Mission
Build and publicly launch a secure, premium,
AI-powered payment orchestration SaaS in India.

## Architecture
- Frontend: server-rendered HTML from the FastAPI backend itself
  (`backend/app/web/`) -- one design system serving both the
  merchant dashboard and the browser authentication screens. No
  separate single-page application exists, or is required, for
  the product surface built so far. This superseded the
  originally planned Next.js/TypeScript frontend named below;
  see `README.md` and `docs/security/PHASE_7G_16_IMPLEMENTATION_REPORT.md`
  / `PHASE_7G_26_IMPLEMENTATION_REPORT.md` for how and why.
- Backend: FastAPI and Python
- Database: PostgreSQL
- Jobs: Durable background processing
- Payments: Authorised processor integrations
- AI: Isolated, permission-aware assistance

## Engineering Principles
1. Never trust frontend payment success alone.
2. Never infer successful payment from a UTR alone.
3. Never store sensitive card credentials.
4. Use idempotent payment operations.
5. Maintain transaction and audit histories.
6. Keep sandbox and production isolated.
7. Use human approval for financial exceptions.
8. Test security and payment state transitions.
9. Build an original, accessible design system.
10. Do not deploy live payments without approval.
11. Before every substantial development phase, research current
    official payment-provider documentation, relevant maintained
    payment-platform repositories, applicable security standards
    and regulatory dependencies. Record sources and decisions
    before implementation. Verify licenses before reuse. Never
    copy payment-critical code blindly.

## Launch Gates
- Verified payment processor agreements
- Security and compliance review
- End-to-end integration tests
- Reconciliation validation
- Merchant isolation tests
- Performance and recovery tests
- Incident response and monitoring
- Merchant documentation and support
- Controlled real-money pilot approval
