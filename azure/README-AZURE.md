# Deploying Spectrum InfoSec in Microsoft Azure

Spectrum Community Edition runs **100% inside your own Azure subscription** (defaulting to `canadacentral` for Canadian data sovereignty, Bill C-8, and Quebec Law 25 alignment). Zero topology or IAM metadata ever leaves your tenant.

## Step 1: Collect a Read-Only Snapshot from Your Azure Subscription
Using Azure Cloud Shell, WSL, or PowerShell (requires only `Reader` permissions):

**Bash (Azure CLI):**
```bash
az login
chmod +x azure/collect-azure.sh
./azure/collect-azure.sh azure_snapshot.json
```

**PowerShell (`Az` module):**
```powershell
Connect-AzAccount
.\azure\Invoke-SpectrumAzureCollect.ps1 -OutFile azure_snapshot.json
```

## Step 2: Deploy to Azure Container Apps (Recommended)
```bash
az group create --name rg-spectrum-cac --location canadacentral

# Build and push to your private Azure Container Registry (ACR)
az acr create -g rg-spectrum-cac -n <YOUR_ACR_NAME> --sku Basic
az acr build -r <YOUR_ACR_NAME> -t spectrum-community:v1.2.0 .

# Deploy via Bicep (HTTPS + System-Assigned Managed Identity)
az deployment group create \
  --resource-group rg-spectrum-cac \
  --template-file azure/deploy-container-apps.bicep \
  --parameters containerImage=<YOUR_ACR_NAME>.azurecr.io/spectrum-community:v1.2.0
```

## Step 3: Upload `azure_snapshot.json` into the Web UI
Open the HTTPS URL printed by the Bicep deployment, drag and drop `azure_snapshot.json`, and click **Apply Top Fixes** to preview blast-radius reduction and export **Microsoft Sentinel (KQL)** watchlists, **Jira tickets**, and **Bill C-8 / Law 25** reports.
