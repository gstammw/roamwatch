#!/bin/sh
# Optional direct rollout using the same site inventory as observer enrollment.
exec python3 "$(dirname "$0")/prepare-ap-telemetry-deploy.py" --direct-deploy "$@"
