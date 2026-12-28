---
doc_id: POL-FIN-002
title: Treasury Payment Security & Fraud Prevention Controls
language: en
version: 3.1
effective_date: 2026-02-01
owner_department: finance
tenant_id: fincore-eu
clearance: CONFIDENTIAL
allowed_departments: [finance, audit, executive]
allowed_roles: [cfo, treasury_director, internal_auditor]
denied_roles: [external_contractor, intern]
tags: [treasury, fraud-controls, swift, segregation-of-duties]
---

# Treasury Payment Security & Fraud Prevention Controls

## 1. Segregation of Duties in Payment Execution [CL-FIN-002.1]

FinCore enforces strict four-eyes Segregation of Duties (SoD) across all treasury payment rails, including SEPA, SWIFT, and domestic clearing systems. No individual who initiates or modifies vendor bank account master records in the Enterprise ERP Gateway is permitted to release or approve outbound disbursements.

Quarterly access recertification of Treasury Operator and Payment Approver roles is audited by Internal Audit in accordance with `POL-AUD-003`.

## 2. Wire Transfer Limits & Callback Verification [CL-FIN-002.2]

Outbound wire transfers are governed by mandatory authentication and verification thresholds:

- **Transfers above EUR 15,000:** Require Treasury Dual-Sign SWIFT Control (one Treasury Analyst maker and one Treasury Manager checker). This directly enforces cross-border vendor settlement requirements referenced in `POL-FIN-001`.
- **Transfers above EUR 75,000:** Require independent out-of-band voice callback verification to a pre-registered beneficiary officer and secondary cryptographic token approval by the Treasury Director.
- **Transfers above EUR 250,000:** Require explicit CFO countersignature and real-time Liquidity Risk Desk clearance.

## 3. Fraud Anomaly Escalation SLA [CL-FIN-002.3]

Suspected payment diversion, Business Email Compromise (BEC), duplicate invoice attacks, or sanctions screening hits must be frozen immediately in the Payment Screening Engine.

The Treasury Director must notify the Chief Audit Executive and Information Security Officer within **2 hours** of anomaly detection. All frozen payment telemetry and decision logs must be retained immutably for **7 years** in compliance with `POL-SEC-004`.
