# Changelog

### 2.2.0

FEATURES:

- `createResolver(options)` gives the records of any type, validated like the addresses: MX, TXT, NS, SRV, CAA, SOA,
PTR, NAPTR, and any other type as the canonical data. `resolve(name, type)` answers `{records, ttl, secure}`. The
errors are the ones of `createLookup`, and `ENODATA` / `ENOTFOUND` come with a validated proof of denial (`error.secure` is true when the signatures prove it). See the README
- The data of NS, PTR, MX, SRV, SOA, NAPTR, TXT and CAA records is read (names uncompressed and in lowercase, as
they are signed); before, only the addresses could be validated

### 2.1.1

No change of the library.

- The package holds only what is needed: no CI files or tests.
- Published to npm by GitHub from the version tag (trusted publishing, with provenance).
- Development: dependencies of the test tools updated (security advisories), a test fixed.

### 2.1.0

FEATURES:

- DNSSEC support. `createLookup({dnssec: 'validate'})` verifies the signatures of the answers by itself, up to the
root keys. `createLookup({dnssec: 'trust-ad'})` trusts the validation done by the DNS server. See the README
- `createLookup(options)` makes a `lookup` function with its own cache and settings
- With DNSSEC `{all: true}` results have the `secure` field, and the `requireSecure` option rejects the hosts that
are not protected

### 2.0.0

BREAKING CHANGES:

- Node.js 20 or newer is required

IMPROVEMENTS:

- No runtime dependencies anymore (`lodash` and `rr` were removed)
- Parallel lookups of the same host share one promise instead of adding event listeners per call
- Cache expiration is checked in constant time, expired entries are removed from the cache
- Removed the per-hostname retry counter that was growing with every new hostname
- Dev dependencies were bumped (mocha 12, eslint 10, chai 6, sinon 22), `istanbul` was replaced with `c8`
- npm scripts work on Windows


### 1.0.4

IMPROVEMENTS:

- Dependencies was bumped

### 1.0.3

IMPROVEMENTS:

- Dependencies was bumped [[GH-1](https://github.com/LCMApps/dns-lookup-cache/pull/1),
[GH-8](https://github.com/LCMApps/dns-lookup-cache/pull/8), [GH-9](https://github.com/LCMApps/dns-lookup-cache/pull/9)]

BUG FIXES:

- Fix "uncaughtException" error on task error for parallel requests
[[GH-7](https://github.com/LCMApps/dns-lookup-cache/pull/7)]
