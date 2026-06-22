# Target List Review

Generated from the existing `targets.txt` plus the attached pasted target list.

## Summary

- Total unique normalized targets: 1118
- Invalid/non-target lines excluded: 4
- Sensitive-looking hostnames flagged for manual scope review: 182

## Important

Do not launch the workflow against this full list until you confirm every hostname is explicitly authorized by the program scope. This list contains internal-looking names such as corp, vpn, bastion, ldap, mysql, mongo, db, private, staging, dev, and test.

## Files

- `targets.txt` - deduped workflow input.
- `targets_invalid_lines.txt` - excluded lines and parse errors.
- `TARGETS_REVIEW.md` - this summary.

## First 40 Sensitive-Looking Targets To Review

```text
https://jira-cdn-staging.uberinternal.com
https://t3-cdn-staging.uberinternal.com
test.click.uber.com
private.auth.uber.com
staging.cn-phx2.cfe.uber.com
tb-static-staging.uber.com
oci-dubai-dev.uber.com
staging-us.gighub.uber.com
vpn.click.uber.com
hopping-rabbit-test.uber.com
prod.business.uber.com
bastion.uber.com
phx2-cp01.corp.uber.com
ldap.uber.com
vpn.health.uber.com
rtc-streaming.dev.oci-me-dubai-1.uber.com
staging.help.uber.com
staging.android.mobile-config.uber.com
pki-command-test.uber.com
db.central.uber.com
rtc-streaming.prod.oci-me-dubai-1.uber.com
private.ibm.uber.com
test.android.mobile-config.uber.com
staging.cn-cloudflare.uber.com
sip.prod.oci-me-dubai-1.uber.com
peopletech-dev.uber.com
turn.rtc-streaming.prod.oci-me-dubai-1.uber.com
bastion-geo.uber.com
dev.delivery.uber.com
hopping-bunny-hop-test.uber.com
internal.cn-cloudflare.uber.com
uprotect-signing-test.service.uber.com
vpn.helix-go-migration.uber.com
db.email.mgm.uber.com
dca1-cp02.clearpass.corp.uber.com
bastion-dca8.uber.com
phx1-resilient.corp.uber.com
test-https-lb.cfe.uber.com
dev.cn-dc1.uber.com
vpn.bonjour.uber.com
```

## Recommended First Run

For a cautious first run, pass one known-authorized target manually instead of scanning the full `targets.txt` list:

```bash
gh workflow run secret-scan.yml -f target_domain=https://example-authorized-target.com
```

After you confirm the target list is in scope, run the workflow without `target_domain` to use all of `targets.txt`.
