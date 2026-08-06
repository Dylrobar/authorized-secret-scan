# Target List Review

Generated from HackerOne scope screenshots for the Crypto.com / mona.co program (reviewed 2026-07-22).

## Summary

- Active workflow targets in `targets.txt`: 4
- Scope denylist entries in `targets_excluded.txt`: 0 (pending review, see below)
- Eligible non-domain/app assets left for manual workflows: 7

## Active Web Targets

```text
crypto.com
mona.co
og.com
nadex.com
```

`crypto.com` and `mona.co` are listed as root domains because the program scope covers them via wildcards (`*.crypto.com`, `*.mona.co`). Subfinder enumerates subdomains from a root, so listing the roots covers every in-scope subdomain seen in the reviewed scope, including:

```text
web.crypto.com
merchant.crypto.com
travel.crypto.com
tax.crypto.com
js.crypto.com
developer.crypto.com
developer-platform-api.crypto.com
developer-api.crypto.com
app.mona.co
```

`og.com` and `nadex.com` are standalone in-scope domains not covered by either wildcard.

Note: `tax.crypto.com` and `nadex.com` are marked in the program scope as accepting only Critical/High severity reports. This workflow does not filter by severity — treat any findings on those hosts as informational unless they clearly meet that bar.

## Important Scope Controls

`targets_excluded.txt` is intentionally checked by the workflow after passive discovery and before httpx probing, the same way it was for the previous program. **This file is currently empty.** The "Excluded Assets" section of the HackerOne scope page was not visible during this review (collapsed in the source screenshots) — pull that list from the program page and populate `targets_excluded.txt` with exact hosts / simple wildcard patterns before relying on it for a live run.

## Manual/Separate Review Items

These are in-scope per the program screenshots, but they are not domain targets for this web secret-exposure workflow:

```text
com.monaco.mobile (iOS App Store)
co.mona.android (Android Play Store, package: co.mona.android)
com.defi.wallet (iOS App Store)
com.defi.wallet (Android Play Store)
Crypto.com Wallet Extension (browser extension, not a domain)
Crypto.com mobile app APIs that require an account (qualitative API scope, no fixed host)
Crypto.com Exchange APIs that require an account (qualitative API scope, no fixed host)
```

Smart-contract assets are also in scope on the program page but are out of reach of this recon tool (subfinder/httpx/ffuf/nuclei/trufflehog/gitleaks target web hosts, not on-chain contracts):

```text
https://explorer.cronos.org/token/0x2e53c5586e12a99d4CAE366E9Fc5C14fE9c6495d
https://etherscan.io/token/0xfe18ae03741a5b84e39c295ac9c856ed7991c38e
```

The Android deep-link recon add-on in this workflow (`android_deeplinks` input, opt-in) could be pointed at `co.mona.android` for a manual run — pass `-f android_package=co.mona.android` explicitly, since the workflow no longer hardcodes a program-specific default.

## Recommended First Run

For a cautious first run, scan one known-authorized target manually:

```bash
gh workflow run secret-scan.yml -f target_domain=crypto.com
```

After `targets_excluded.txt` is populated with the program's real out-of-scope list, run the workflow without `target_domain` to use `targets.txt`.
