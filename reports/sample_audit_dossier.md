# Veritas-KG Compliance & Governance Audit Dossier

- **Exported (UTC):** `2026-12-29T14:36:55+00:00`
- **Principal:** `eval-auditor` (`audit` / `CONFIDENTIAL` / `fincore-eu`)
- **Point-in-Time Cutoff:** `Latest`
- **Audit Hash-Chain Status:** `VALID` (Verified 0 hash-chained audit records.)
- **Bundle Integrity Seal (SHA-256):** `7e3f33045bbbab7482300efb0818fc81253ff270fa17c1278276d84c87413a53`

## 1. Authorized Policy Inventory

| Doc ID | Version | Effective Date | Lang | Clearance | SHA-256 (Prefix) | Title |
| :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| `POL-AML-008` | `2.1` | `2026-03-15` | `sq` | `CONFIDENTIAL` | `acc5e2256e3a` | Politika e Parandalimit të Pastrimit të Parave (AML/KYC) – FinCore Shqipëri |
| `POL-AUD-003` | `1.8` | `2026-01-10` | `en` | `CONFIDENTIAL` | `c02e6ff8f16d` | Internal Audit Charter & Compliance Exception Escalation |
| `POL-FIN-001` | `2.3` | `2026-01-15` | `en` | `INTERNAL` | `ab03c9d4bbfe` | Enterprise Procurement Approval Matrix & Vendor Due Diligence |
| `POL-FIN-002` | `3.1` | `2026-02-01` | `en` | `CONFIDENTIAL` | `656b7051c112` | Treasury Payment Security & Fraud Prevention Controls |
| `POL-FIN-005` | `1.4` | `2026-02-15` | `sq` | `INTERNAL` | `584e83601df8` | Politika e Ekzekutimit të Buxhetit dhe Prokurimit – FinCore Shqipëri |
| `POL-OPS-007` | `1.5` | `2026-02-20` | `en` | `INTERNAL` | `119ea344b5eb` | Third-Party Cloud Outsourcing, DORA Resilience & Vendor Exit Standard |
| `POL-SEC-004` | `2.0` | `2026-03-01` | `en` | `INTERNAL` | `5f246bee2029` | Enterprise AI, RAG Security & Data Governance Standard |

## 2. Knowledge Graph Structural Diagnostics (Brandes Betweenness)

- **Nodes:** `71` | **Edges:** `133` | **Density:** `0.0467` | **Connected Components:** `9` | **Avg Clustering:** `0.1595`

| Entity | Type | Degree | Brandes Betweenness | Clustering |
| :--- | :--- | ---: | ---: | ---: |
| POL-AUD-003 | `POLICY` | `18` | `0.2099` | `0.144` |
| POL-FIN-001 | `POLICY` | `15` | `0.2075` | `0.181` |
| POL-AML-008: Politika e Parandalimit të Pastrimit të Parave (AML/KYC) – FinCore Shqipëri | `POLICY` | `12` | `0.1239` | `0.121` |
| POL-FIN-002 | `POLICY` | `14` | `0.1230` | `0.209` |
| POL-OPS-007: Third-Party Cloud Outsourcing, DORA Resilience & Vendor Exit Standard | `POLICY` | `10` | `0.1098` | `0.133` |
| POL-FIN-005 | `POLICY` | `12` | `0.0858` | `0.197` |

## 3. Compliance Findings (FX Rate: `98.5` ALL/EUR)

- **Total Findings:** `7` (`5` High/Critical)

- **[HIGH · FX_PARITY_DRIFT] FX Parity Drift (POL-AML-008): 1,000,000 ALL vs EUR 10,000** — At 98.50 ALL/EUR, 1,000,000 ALL equals EUR 10,152.28, which exceeds the group ceiling of EUR 10,000.00 by EUR 152.28 (+1.52%). (`POL-AML-008::c001`)
- **[HIGH · FX_PARITY_DRIFT] FX Parity Drift (POL-FIN-005): 500,000 ALL vs EUR 5,000** — At 98.50 ALL/EUR, 500,000 ALL equals EUR 5,076.14, which exceeds the group ceiling of EUR 5,000.00 by EUR 76.14 (+1.52%). (`POL-FIN-005::c001`)
- **[HIGH · FX_PARITY_DRIFT] FX Parity Drift (POL-FIN-005): 2,500,000 ALL vs EUR 25,000** — At 98.50 ALL/EUR, 2,500,000 ALL equals EUR 25,380.71, which exceeds the group ceiling of EUR 25,000.00 by EUR 380.71 (+1.52%). (`POL-FIN-005::c001`)
- **[HIGH · FX_PARITY_DRIFT] FX Parity Drift (POL-FIN-005): 2,500,000 ALL vs EUR 25,000** — At 98.50 ALL/EUR, 2,500,000 ALL equals EUR 25,380.71, which exceeds the group ceiling of EUR 25,000.00 by EUR 380.71 (+1.52%). (`POL-FIN-005::c001`)
- **[HIGH · CONTROL_COVERAGE_GAP] Incomplete Risk Governance: Unbudgeted Spend Variance** — Risk node 'Unbudgeted Spend Variance' lacks explicit mitigating control edge (MITIGATES) and escalation owner edge (ESCALATES_TO) in the authorized Knowledge Graph. (`POL-FIN-005::c002`)
- **[MEDIUM · CONTROL_COVERAGE_GAP] Incomplete Risk Governance: Business Email Compromise (BEC)** — Risk node 'Business Email Compromise (BEC)' lacks explicit escalation owner edge (ESCALATES_TO) in the authorized Knowledge Graph. (`POL-FIN-002::c002`)
- **[MEDIUM · CONTROL_COVERAGE_GAP] Incomplete Risk Governance: Money Laundering & Transaction Structuring** — Risk node 'Money Laundering & Transaction Structuring' lacks explicit mitigating control edge (MITIGATES) in the authorized Knowledge Graph. (`POL-AML-008::c001`)

## 4. Verification Note

This dossier was generated strictly over the principal's RBAC-authorized policy scope. Verify integrity programmatically via `veritas_kg.audit.exporter.verify_bundle_seal()`.
