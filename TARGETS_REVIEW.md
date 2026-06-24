# Target List Review

Generated from the user-provided Syfe program scope pasted on 2026-06-24.

## Summary

- Active workflow targets in `targets.txt`: 7
- Scope denylist entries in `targets_excluded.txt`: 0 explicit host exclusions provided
- Mobile/app assets left for separate workflows: 2
- Supporting APK left for manual mobile/dynamic testing: 1
- Production signup path left for manual browser testing: 1

## Active Web/API Targets

```text
www.syfe.com
uat-bugbounty.nonprod.syfe.com
mark8.syfe.com
api.syfe.com
api-uat-bugbounty.nonprod.syfe.com
alfred.syfe.com
alfred-uat-31.nonprod.syfe.com
```

## Important Scope Controls

This is a Syfe-only replacement target set. Prior Exodus, Agoda, and Passkeys targets were removed from `targets.txt` because the user explicitly said to forget the old target.

Do not add `*.syfe.com`, `*.nonprod.syfe.com`, `syfe.com`, or other Syfe hosts unless the program explicitly authorizes wildcard testing. The pasted scope lists exact domains.

Production testing on `www.syfe.com` should use only the program-approved self-signup flow:

```text
https://www.syfe.com/create-account?utm_source=bug_bounty&medium=bug_bounty
```

Use only the required `@wearehackerone.com` address for production account testing. Do not test with real customer accounts or credentials.

UAT/non-production credentials are only valid for the matching non-production environment:

```text
uat-bugbounty.nonprod.syfe.com
api-uat-bugbounty.nonprod.syfe.com
alfred-uat-31.nonprod.syfe.com
```

Findings on UAT should be checked for production applicability before submission, per the pasted program note.

Trading, payment, KYC, order, or portfolio actions should stay low-impact and should only use program-provided test credentials or the approved researcher account. Do not place real trades, transfer real funds, or modify other users' data.

## Manual/Separate Review Items

These are eligible assets in the pasted scope, but they are not web/domain targets for this workflow:

```text
https://apps.apple.com/sg/app/syfe-stay-invested/id1497156434
com.syfe
APK for dynamic testing against alfred-uat-31.nonprod.syfe.com
```

The APK note is narrow: use it only to support dynamic testing against `alfred-uat-31.nonprod.syfe.com`. Static-analysis findings such as exported components, manifest issues, insecure storage, root detection bypasses, SSL pinning issues, and hardcoded secrets need validation against the latest production build before reporting.

## Recommended First Run

Start with UAT and API surfaces first, preserving file order and avoiding production account workflows:

```bash
gh workflow run secret-scan.yml -f target_domain='api-uat-bugbounty.nonprod.syfe.com,uat-bugbounty.nonprod.syfe.com,alfred-uat-31.nonprod.syfe.com' -f target_order=file -f batch_size=3
```

After reviewing the generated scope files and artifacts, run the full Syfe target list:

```bash
gh workflow run secret-scan.yml -f target_order=file -f batch_size=0
```

Useful artifact checks after a run:

```bash
gh run download <run_id> --repo Dylrobar/authorized-secret-scan --dir downloaded-scan-<run_id>
jq . downloaded-scan-<run_id>/scan-output/reports/good_findings.json
sed -n '1,220p' downloaded-scan-<run_id>/scan-output/reports/good_findings.txt
```
