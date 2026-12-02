// Spectrum InfoSec — Microsoft Azure Container Apps Deployment (Canada Sovereignty Ready)
// Deploy: az deployment group create -g rg-spectrum -f azure/deploy-container-apps.bicep -p containerImage=ghcr.io/<org>/spectrum-azure:v1.2.0

@description('Azure region (defaults to canadacentral for Canadian data sovereignty & Bill C-8 alignment)')
param location string = 'canadacentral'

@description('Name of the Spectrum Container App')
param appName string = 'spectrum-exposure-analyzer'

@description('Container image URI (ACR or GHCR)')
param containerImage string

@description('Set false for internal VNet-only access')
param externalIngress bool = true

resource logAnalytics 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: '${appName}-logs'
  location: location
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: 30
  }
}

resource managedEnv 'Microsoft.App/managedEnvironments@2026-07-01' = {
  name: '${appName}-env'
  location: location
  properties: {
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: logAnalytics.properties.customerId
        sharedKey: logAnalytics.listKeys().primarySharedKey
      }
    }
  }
}

resource containerApp 'Microsoft.App/containerApps@2026-07-01' = {
  name: appName
  location: location
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    managedEnvironmentId: managedEnv.id
    configuration: {
      ingress: {
        external: externalIngress
        targetPort: 8080
        transport: 'auto'
        allowInsecure: false
      }
    }
    template: {
      containers: [
        {
          name: 'spectrum-community'
          image: containerImage
          resources: {
            cpu: json('0.5')
            memory: '1Gi'
          }
          env: [
            {
              name: 'SPECTRUM_PORT'
              value: '8080'
            }
            {
              name: 'SPECTRUM_REGION'
              value: location
            }
          ]
          probes: [
            {
              type: 'Liveness'
              httpGet: {
                path: '/healthz'
                port: 8080
              }
              initialDelaySeconds: 5
              periodSeconds: 30
            }
          ]
        }
      ]
      scale: {
        minReplicas: 1
        maxReplicas: 3
      }
    }
  }
}

output appUrl string = 'https://${containerApp.properties.configuration.ingress.fqdn}'
output managedIdentityPrincipalId string = containerApp.identity.principalId
