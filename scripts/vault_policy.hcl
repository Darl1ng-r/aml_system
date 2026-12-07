# vault_policy.hcl
# AML Platform — least-privilege policy for KV-v2 secrets, Transit KMS & PKI leaf certs
#
# Apply with:
#   vault policy write aml-platform scripts/vault_policy.hcl

path "secret/data/aml/*" {
  capabilities = ["read"]
}

path "secret/metadata/aml/*" {
  capabilities = ["list"]
}

# Vault Transit KMS envelope encryption (encrypt/decrypt/datakey ONLY — no key deletion or export)
path "transit/encrypt/aml-pii" {
  capabilities = ["update"]
}

path "transit/decrypt/aml-pii" {
  capabilities = ["update"]
}

path "transit/datakey/plaintext/aml-pii" {
  capabilities = ["update"]
}

# Required by Vault Agent Injector in deployments/kubernetes/fastapi-app.yaml
path "pki/issue/aml-cluster-role" {
  capabilities = ["create", "update"]
}
