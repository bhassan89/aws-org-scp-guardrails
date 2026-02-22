#!/usr/bin/env bash
# Render a plan of examples/org to JSON without AWS credentials.
# usage: scripts/plan-fixture.sh [out.json] [extra terraform plan args...]
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
out="${1:-$root/fixtures/plan/example-org.json}"
shift || true
dir="$root/examples/org"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp" "$dir/fixture_override.tf"' EXIT

# Fake creds + skip flags: aws_organizations_* resources need no API calls at plan time with -refresh=false.
cat >"$dir/fixture_override.tf" <<'TF'
provider "aws" {
  region                      = "us-east-1"
  access_key                  = "fixture"
  secret_key                  = "fixture"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}
TF

terraform -chdir="$dir" init -backend=false -input=false >/dev/null
terraform -chdir="$dir" plan -input=false -refresh=false -var root_id=r-a1b2 -out="$tmp/plan" "$@" >/dev/null
# drop the timestamp so regenerating an unchanged plan gives an empty diff
terraform -chdir="$dir" show -json "$tmp/plan" | jq "del(.timestamp)" >"$out"
echo "wrote $out"
