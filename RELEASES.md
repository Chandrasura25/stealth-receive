# Release records

One row per published npm version of `@ephmoney/stealth-receive`: the exact bytes that npm serves, and the commit they were built from. Anyone can check a download against this file without trusting the registry page.

Maintainer: Sirius (@siriusthemaster)

## 0.5.2 (npm `latest`)

| | |
|---|---|
| Package | `@ephmoney/stealth-receive@0.5.2` |
| Tarball | `ephmoney-stealth-receive-0.5.2.tgz` |
| SHA256 | `bfae1419ba7b6d6ddba395b11be166151ca0e5b2f5644b8cc94e26937b94e941` |
| npm integrity | `sha512-mdQ/ERcSlqDexJ/Q2Uff4kn+Syp8RxpkTvcphNrvAu9miz9w+7yVxov3Ix/0A6HaqsB17PsyKXPd6ZmD3bMgvA==` |
| npm shasum (SHA1) | `cb201cc929f725a24c7ac620ea53efef92dcb43a` |
| Source commit | `f8788b641d5ad53061e788475ddbbcf2e94e2e6b` (npm `gitHead`, also the commit of tag `v0.5.2`, on `main`) |
| Published | 2026-12-15T16:50:12Z (npm `time`) |

### How this record was made (17 Dec 2026)

1. `npm pack @ephmoney/stealth-receive@0.5.2` into an empty directory, then `shasum -a 256` and `openssl dgst -sha512 -binary | base64` on the tarball. The SHA512 and SHA1 equal `dist.integrity` and `dist.shasum` from `npm view @ephmoney/stealth-receive@0.5.2`.
2. A second download after `npm cache clean --force` gave the same SHA256 and SHA512.
3. Rebuild from source: `git archive f8788b6`, `npm ci`, `npm run build` (Node 22, `SOURCE_DATE_EPOCH` = commit time). All 160 files under `dist/` in the published tarball are byte-identical to the rebuilt `dist/`. `package.json`, `README.md`, `CHANGELOG.md`, `INTEGRATION.md` and `LICENSE` in the tarball are byte-identical to the files at that commit.

### What this does not prove

- The tarball SHA256 itself was not reproduced from source. `npm pack` writes timestamps and order of its own, so a local pack of the same files gives other tarball bytes. The match is file by file, after extraction.
- The `gitHead` field is written by the publishing machine. The rebuild shows that this commit produces the same files; it does not show who published them or on which machine.
- No review of the code at that commit is implied. This is an integrity record, not an audit.

### Check a download

```bash
npm pack @ephmoney/stealth-receive@0.5.2
shasum -a 256 ephmoney-stealth-receive-0.5.2.tgz
# bfae1419ba7b6d6ddba395b11be166151ca0e5b2f5644b8cc94e26937b94e941
```

For a build from an exact commit with `COMMIT` and `SHA256SUMS`, see [docs/REPRODUCIBLE-RELEASE.md](docs/REPRODUCIBLE-RELEASE.md). That script needs GNU `tar` and `sha256sum`; it was not used for this record.
