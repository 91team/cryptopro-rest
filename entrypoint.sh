#!/bin/bash
set -e

if [[ -n "${LICENSE_KEY}" ]]; then
  cpconfig -license -set "${LICENSE_KEY}"
fi

cpconfig -license -view

# CONTROL_KEY_TIME_VALIDITY=0 allows keys and certificates with an expired validity period
# (for test environments only).
if [[ "${CONTROL_KEY_TIME_VALIDITY}" == "0" ]]; then
  echo "WARNING: key and certificate validity period check is disabled (CONTROL_KEY_TIME_VALIDITY=0)"
  cpconfig -ini '\config\parameters' -add long ControlKeyTimeValidity 0
fi

# Install certificates from key containers into the "My" store,
# so the signing certificate can be found by KEY_THUMBPRINT.
csptest -absorb -certs -autoprov

exec "$@"
