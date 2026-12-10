#!/bin/sh
set -eu

if [ -z "${INTERNAL_GATEWAY_SECRET:-}" ]; then
  echo "CRITICAL: INTERNAL_GATEWAY_SECRET must be set for Envoy gateway." >&2
  exit 1
fi

# Restrict runtime config file permissions to owner-only (0600) so secrets are never world-readable
umask 077

# Safely perform literal replacement without sed special-character injection (&, |, \)
awk '
BEGIN {
  token = ENVIRON["INTERNAL_GATEWAY_SECRET"]
  placeholder = "${INTERNAL_GATEWAY_SECRET}"
}
{
  line = $0
  out = ""
  while ((idx = index(line, placeholder)) > 0) {
    out = out substr(line, 1, idx - 1) token
    line = substr(line, idx + length(placeholder))
  }
  print out line
}
' /etc/envoy/envoy.yaml.tmpl > /tmp/envoy.yaml

chmod 600 /tmp/envoy.yaml
exec /usr/local/bin/envoy -c /tmp/envoy.yaml --service-cluster aml-gateway --service-node gateway-0
