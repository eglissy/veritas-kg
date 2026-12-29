---
doc_id: POL-OPS-007
title: Third-Party Cloud Outsourcing, DORA Resilience & Vendor Exit Standard
language: en
version: 1.5
effective_date: 2026-02-20
owner_department: operations
tenant_id: fincore-eu
clearance: INTERNAL
allowed_departments: [operations, engineering, security, procurement, audit, executive]
allowed_roles: [ai_engineer, security_officer, procurement_manager, internal_auditor, cfo]
tags: [dora, cloud-resilience, outsourcing, vendor-exit, sla]
---

# Third-Party Cloud Outsourcing, DORA Resilience & Vendor Exit Standard

## 1. Regulatory Alignment and Critical ICT Providers [CL-OPS-007.1]

All critical cloud hosting, payment gateway, and AI inference providers supporting FinCore Group must comply with the EU Digital Operational Resilience Act (DORA) and pass the Tier 3 or Tier 4 Vendor Risk Assessment defined in `POL-FIN-001` before production cutover.

## 2. Operational Uptime SLAs & Outage Escalation [CL-OPS-007.2]

Critical ICT service contracts must include binding operational resilience clauses:

- **Availability Floor:** Minimum **99.95%** monthly uptime across multi-zone deployments with automated failover testing every quarter.
- **Incident Notification SLA:** Critical Cloud Outage events must be escalated to the Information Security Officer and Chief Financial Officer within **4 hours** of detection.
- **Annual Security Assurance:** Every critical ICT vendor must deliver an independent penetration test and ISO 27001 attestation aligned with `POL-SEC-004`.

## 3. Mandatory Vendor Exit Strategy & Audit Rights [CL-OPS-007.3]

Every Tier 3 or Tier 4 ICT outsourcing contract must define a tested Vendor Exit Plan guaranteeing full data portability within **30 calendar days** without service interruption.

Contracts must grant Internal Audit unrestricted inspection rights in accordance with `POL-AUD-003`. Failure to maintain a tested exit plan constitutes a High Finding remediated within **45 calendar days**.
