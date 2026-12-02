# Spectrum InfoSec — Community Edition (Microsoft Azure & Local CTEM)

[![Collectors License](https://img.shields.io/badge/Collectors_&_Azure-Apache_2.0-blue.svg)](LICENSE)
[![Engine License](https://img.shields.io/badge/Engine-Community_Edition_(50_Nodes)-10b981.svg)](LICENSE)
[![Data Sovereignty](https://img.shields.io/badge/Azure_Ready-Canada_Central_%7C_Zero_Telemetry-0ea5e9.svg)](SECURITY.md)

**Auditable Open Collectors + Opaque Compiled Exposure Engine**, ready for **Microsoft Azure Container Apps**, **Azure Container Instances**, and local Docker deployments.

Eliminate high-risk Azure RBAC, Entra ID, API, and Key Vault attack paths before autonomous attackers (ARTEX-class frameworks) can traverse them—with one-click exports to **Microsoft Sentinel (KQL)**, **Jira / Azure DevOps**, and **Bill C-8 / Quebec Law 25 / ISO 27001** compliance reports.

---

## Quickstart 1: Local Docker (30 Seconds)
```bash
docker compose up --build
```
Open **http://localhost:8080** — loads a realistic Canadian Azure subscription sample and runs all scoring inside the local compiled engine.

## Quickstart 2: Deploy in Microsoft Azure (`canadacentral`)
1. Collect a read-only snapshot from your Azure subscription:
   ```bash
   az login
   ./azure/collect-azure.sh azure_snapshot.json
   ```
   *(Or PowerShell: `.\azure\Invoke-SpectrumAzureCollect.ps1 -OutFile azure_snapshot.json`)*
2. Deploy to **Azure Container Apps** using `azure/deploy-container-apps.bicep` (see [`azure/README-AZURE.md`](azure/README-AZURE.md)).
3. Upload `azure_snapshot.json` into your private Azure Container App URL.

## Community vs. Enterprise Edition
| Capability | Community Edition (Included) | Enterprise Edition (`securecompany.ca`) |
| :--- | :---: | :---: |
| Open Read-Only Azure & CSV Collectors | Included | Included |
| Compiled Opaque Scoring Engine | Up to **50 Nodes** | **Unlimited Nodes** & Multi-Subscription |
| Microsoft Sentinel KQL & Jira Exports | Included | Automated API Push + CI/CD Gates |
| Bilingual Bill C-8 / Law 25 / ISO 27001 PDFs | Summary Export | Full Auditor-Ready Evidence Packs |
