#!/usr/bin/env bash
# Run on the owner's trusted workstation. Never pass a password or key on the command line.
set -euo pipefail
set +x
export MSYS_NO_PATHCONV=1
umask 077
repo=agit8or1/pr0tect
envname=pr0tect-lab-signing
branch=dev/rc1-operator-experience-33
endpoint="repos/$repo/environments/$envname"
key="${HOME:?}/pr0tect-signing/lab-ed25519.encrypted.pem"
for tool in gh openssl; do command -v "$tool" >/dev/null || { echo "Install $tool first."; exit 1; }; done
[[ $(gh api user --jq .login) == agit8or1 ]] || { echo "Use the repository owner's GitHub CLI account."; exit 1; }
owner=$(gh api user --jq .id)
[[ $owner =~ ^[0-9]+$ ]]
[[ $(gh api "repos/$repo" --jq .permissions.admin) == true ]]
mkdir -p "$(dirname "$key")"
if [[ ! -e "$key" && -n ${EXPECTED_SIGNING_PIN:-} ]]; then echo "Restore your existing encrypted key first."; exit 1; fi
if [[ ! -e "$key" ]]; then
    existing=$(gh api "repos/$repo/environments" --paginate --jq ".environments[] | select(.name==\"$envname\") | .name")
    [[ -z $existing ]] || { echo 'Environment already exists. Restore the original encrypted backup first.'; exit 1; }
    echo 'Create a strong unique backup password and save it in your password manager.'
    (set -C; openssl genpkey -algorithm ED25519 -aes-256-cbc > "$key")
fi
grep -q '^-----BEGIN ENCRYPTED PRIVATE KEY-----' "$key" || { echo 'Expected an encrypted backup. No changes made.'; exit 1; }
echo "Back up $key to a second protected location. Verify the restored copy to proceed."
read -r -p 'Path to the second encrypted copy: ' copy
[[ -f "$copy" && ! "$copy" -ef "$key" ]] && cmp -s "$key" "$copy" || { echo 'Backup mismatch'; exit 1; }
pin=$(openssl pkey -in "$copy" -pubout -outform DER | openssl dgst -sha256 -r | cut -d' ' -f1)
[[ $pin =~ ^[a-f0-9]{64}$ ]]
echo "Public signing fingerprint $pin"
if [[ -n ${EXPECTED_SIGNING_PIN:-} && $pin != "$EXPECTED_SIGNING_PIN" ]]; then
    echo 'Unexpected public fingerprint. No GitHub changes made.'; exit 1
fi
echo 'Enrollment will upload the signing key as a protected GitHub environment secret.'
echo 'The public fingerprint will be committed and a signing request may start.'
read -r -p 'Type ENROLL to proceed: ' consent
[[ $consent == ENROLL ]] || exit 1
existing=$(gh api "repos/$repo/environments" --paginate --jq ".environments[] | select(.name==\"$envname\") | .name")
if [[ -z $existing ]]; then
    printf '{"reviewers":[{"type":"User","id":%s}],"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}' "$owner" |
      gh api -X PUT "$endpoint" --input - --silent
    gh api -X POST "$endpoint/deployment-branch-policies" -f name="$branch" -f type=branch --silent
fi
[[ $(gh api "$endpoint" --jq '.protection_rules[] | select(.type=="required_reviewers") | .reviewers[].reviewer.id') == "$owner" ]]
[[ $(gh api "$endpoint" --jq '.deployment_branch_policy.custom_branch_policies') == true ]]
[[ $(gh api "$endpoint/deployment-branch-policies" --jq '.branch_policies[] | .name') == "$branch" ]]
prior=$(gh api "$endpoint/variables" --paginate --jq '.variables[] | select(.name=="PROTECT_SIGNING_PIN") | .value')
present=$(gh api "$endpoint/secrets" --paginate --jq '.secrets[] | select(.name=="PROTECT_LAB_KEY") | .name')
if [[ -n "$prior" && "$prior" != "$pin" ]]; then echo 'Refusing to change the enrolled fingerprint.'; exit 1; fi
if [[ -n "$present" ]]; then echo 'Signing secret already exists. No replacement performed.'; exit 1; fi
gh variable set PROTECT_SIGNING_PIN --env "$envname" --repo "$repo" --body "$pin"
echo 'Unlock the backup once more for encrypted transfer to the protected GitHub environment.'
# Keep all cleartext key material in process memory and the pipe.
material=$(openssl pkey -in "$key")
[[ $material == '-----BEGIN PRIVATE KEY-----'* ]] || exit 1
actual=$(printf '%s\n' "$material" | openssl pkey -pubout -outform DER | openssl dgst -sha256 -r | cut -d' ' -f1)
[[ $actual == "$pin" ]] || exit 1
printf '%s\n' "$material" | gh secret set PROTECT_LAB_KEY --env "$envname" --repo "$repo"
unset material
gh variable set PROTECT_LAB_ENROLLED --repo "$repo" --body "$pin"
content=$(printf '%s\n' "$pin" | openssl base64 -A)
gh api -X PUT "repos/$repo/contents/os/appliance/lab-signing.pin" -f branch="$branch" -f message='Enroll lab signing public fingerprint' -f content="$content" --silent
echo 'Enrollment finished. Retain both encrypted copies. Review signing jobs before approval.'
