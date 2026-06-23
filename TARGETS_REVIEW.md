# Target List Review

Generated from `C:\Users\Demon\Downloads\scopes_for_exodus_at_2026-06-23_01_49_38_UTC.csv`.

## Summary

- CSV scope rows reviewed: 23
- Active workflow targets in `targets.txt`: 5
- Scope denylist entries in `targets_excluded.txt`: 9
- Eligible non-domain/app assets left for manual workflows: 6
- Path-scoped eligible URL left for manual review: 1

## Active Web Targets

```text
exodus.io
a.exodus.io
exodus.com
wallet.passkeys.foundation
my.passkeys.network
```

## Important Scope Controls

`targets_excluded.txt` is intentionally checked by the workflow after passive discovery and before httpx probing. Keep it with `targets.txt` so broad wildcards like `*.exodus.com` and `*.a.exodus.io` do not drift into explicit out-of-scope hosts.

The `www.exodus.com` host is conservatively denylisted because the CSV excludes `http://www.exodus.com/contact-support` and `www.exodus.com/job-application/*`, while this workflow scans host roots and generated paths rather than honoring path-only exclusions.

The CSV also excludes `http://exodus.com/keybase.txt`; do not add that path to any custom wordlist or manual probe set.

## Excluded Host Patterns

```text
support.exodus.com
get.exodus.*
support-helpers.a.exodus.io
www.exodus.com
slack-invite.exodus.com
*.atp-exodus.com
exodus.atlassian.net
exodusstore.blob.core.windows.net
safeguard.a.exodus.io
```

## Manual/Separate Review Items

These are eligible in the program CSV, but they are not domain targets for this web secret-exposure workflow:

```text
exodus-movement.exodus
Exodus Desktop Wallet
https://apps.apple.com/us/app/exodus-crypto-bitcoin-wallet/id1414384820
https://play.google.com/store/apps/details?id=exodusmovement.exodus&hl=en_IN
https://play.google.com/store/apps/details?id=com.exodus.grateful
https://apps.apple.com/us/app/grateful-by-exodus/id6754093889
```

Path-specific eligible item kept out of `targets.txt`:

```text
https://passkeys.foundation/playground
```

## Recommended First Run

For a cautious first run, scan one known-authorized target manually:

```bash
gh workflow run secret-scan.yml -f target_domain=exodus.io
```

After the target and denylist files are reviewed, run the workflow without `target_domain` to use `targets.txt`.
