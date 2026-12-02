// Spectrum InfoSec — Fast 2-Minute Azure Container Instance (ACI) Deployment
// Deploy: az deployment group create -g rg-spectrum -f azure/deploy-aci.bicep -p containerImage=ghcr.io/<org>/spectrum-azure:v1.2.0

@description('Azure region (defaults to canadacentral)')
param location string = 'canadacentral'

@description('Container group name')
param containerGroupName string = 'spectrum-analyzer-aci'

@description('Container image URI (ACR or GHCR)')
param containerImage string

@description('Unique DNS label prefix for the public endpoint')
param dnsNameLabel string = 'spectrum-${uniqueString(resourceGroup().id)}'

resource containerGroup 'Microsoft.ContainerInstance/containerGroups@2023-05-01' = {
  name: containerGroupName
  location: location
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    osType: 'Linux'
    restartPolicy: 'OnFailure'
    ipAddress: {
      type: 'Public'
      dnsNameLabel: dnsNameLabel
      ports: [
        {
          protocol: 'TCP'
          port: 8080
        }
      ]
    }
    containers: [
      {
        name: 'spectrum-community'
        properties: {
          image: containerImage
          ports: [
            {
              port: 8080
              protocol: 'TCP'
            }
          ]
          resources: {
            requests: {
              cpu: 1
              memoryInGB: 1
            }
          }
          environmentVariables: [
            {
              name: 'SPECTRUM_PORT'
              value: '8080'
            }
          ]
        }
      }
    ]
  }
}

output endpointUrl string = 'http://${containerGroup.properties.ipAddress.fqdn}:8080'
