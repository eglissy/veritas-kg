---
doc_id: POL-FIN-001
title: Enterprise Procurement Approval Matrix & Vendor Due Diligence
language: en
version: 2.3
effective_date: 2026-01-15
owner_department: finance
tenant_id: fincore-eu
clearance: INTERNAL
allowed_departments: [finance, procurement, operations, audit]
allowed_roles: [cfo, procurement_manager, finance_analyst, internal_auditor]
tags: [procurement, financial-controls, spending-limits, vendor-risk]
---

# Enterprise Procurement Approval Matrix & Vendor Due Diligence

## 1. Purpose and Scope [CL-FIN-001.1]

This policy governs all operational and capital procurement expenditures executed across FinCore Enterprise Group subsidiaries, including FinCore Albania Sh.p.k. All purchase orders and vendor contracts must comply with the approval thresholds defined in this matrix before any financial commitment is signed.

Exceptions for Albanian subsidiary local currency operations are further detailed in `POL-FIN-005`, provided that Euro-equivalent thresholds remain strictly aligned with group ceilings.

## 2. Spending Thresholds & Dual Authorization [CL-FIN-001.2]

Procurement commitments are stratified into four binding approval tiers based on total annual contract value (ACV):

- **Tier 1 (Up to EUR 5,000):** Requires single approval by the Department Manager within an approved cost center budget.
- **Tier 2 (EUR 5,001 to EUR 25,000):** Requires approval by the Procurement Manager and budget verification by a Finance Controller.
- **Tier 3 (EUR 25,001 to EUR 100,000):** Requires dual authorization from the Procurement Director and the Chief Financial Officer (CFO), plus a mandatory Vendor Risk Assessment.
- **Tier 4 (Above EUR 100,000):** Requires CFO endorsement, Risk Committee review, and formal Board Executive Committee sign-off.

Splitting a single vendor engagement into multiple purchase orders below EUR 25,000 to bypass Tier 3 dual authorization is classified as a Severe Control Violation and must be escalated immediately to Internal Audit under `POL-AUD-003`.

## 3. Vendor Due Diligence & Payment Controls [CL-FIN-001.3]

Before onboarding any Tier 3 or Tier 4 vendor, Procurement Operations must verify beneficial ownership, tax standing, and sanctions clearance via the Enterprise ERP Gateway.

All cross-border vendor disbursements exceeding EUR 15,000 must pass through the Treasury Dual-Sign SWIFT Control defined in `POL-FIN-002`. Any AI-assisted vendor scoring model used during due diligence must conform to the data classification and audit logging requirements of `POL-SEC-004`.
