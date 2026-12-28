---
doc_id: POL-AUD-003
title: Internal Audit Charter & Compliance Exception Escalation
language: en
version: 1.8
effective_date: 2026-01-10
owner_department: audit
tenant_id: fincore-eu
clearance: CONFIDENTIAL
allowed_departments: [audit, executive]
allowed_roles: [internal_auditor, chief_audit_executive, cfo]
tags: [internal-audit, compliance, governance, sampling, escalation]
---

# Internal Audit Charter & Compliance Exception Escalation

## 1. Mandate and Organizational Independence [CL-AUD-003.1]

The Internal Audit Department reports functionally to the Board Audit Committee and administratively to the Chief Executive Officer (CEO). Internal Auditors hold unrestricted read-only access to financial ledgers, procurement records, treasury logs, and AI audit trails across all FinCore Group entities.

## 2. Quarterly Control Testing & Sampling Thresholds [CL-AUD-003.2]

Internal Audit executes risk-based quarterly control audits covering high-impact enterprise processes:

- **Procurement Split-Order Audits:** 100% automated screening of purchase orders between EUR 20,000 and EUR 25,000 to detect intentional circumvention of Tier 3 approval rules in `POL-FIN-001`.
- **Treasury SoD Audits:** Quarterly verification of 100% of wire transfers above EUR 75,000 and a random sample of 15% of transfers between EUR 15,000 and EUR 75,000 under `POL-FIN-002`.
- **AI Governance Audits:** Semi-annual verification that enterprise RAG and Knowledge Graph systems enforce zero-leakage RBAC filtering and 7-year query logging required by `POL-SEC-004`.

## 3. Severity Classification & Remediation SLAs [CL-AUD-003.3]

Confirmed audit findings are classified into three remediation tiers:

- **Critical Findings (e.g., RBAC data leakage, bypassed SWIFT dual-sign, undisclosed split orders):** Must be escalated to the Audit Committee within **24 hours** and remediated within **15 calendar days**.
- **High Findings:** Must have an executive remediation plan signed by the Department Head within **10 business days** and closed within **45 calendar days**.
- **Medium Findings:** Tracked quarterly and remediated within **90 calendar days**.
