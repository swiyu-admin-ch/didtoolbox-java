# DID Toolbox changelog

## Next

### Added
- HTTP URLs for did logs are no longer allowed, must now be HTTPS `(#1037)`
- `--verbose` CLI flag to print the full cause chain of an error `(#1034)`
- Add support for creating proof of possessions with a private stored in a Java KeyStore `(#1345)`

### Removed
- Create command option `--method-version, -m ` removed, because TDW creation has been removed, newly created did logs use `did:webvh:1.0` `(#1194)
- Support for DID TDW has been removed along the strategy pattern used for a unified WEBVH/TDW interface `(#1032)`

### Fixed
- Create and update no longer return a DID log that cannot be resolved: the generated log is verified before it is returned, and with key pre-rotation active the update keys are checked against the pre-rotation keys (nextKeyHashes)

### Changed
- Generate per default Ed25519 keys instead of P-256 for authorization and assertion methods `(#1143)`
- When creating a DID, the host of the identifier registry URL is converted to lower case and trailing slashes of its path are dropped, so that the DID can be resolved
- Improved internal handling of passwords `(#1038)`
- Deactivating a DID Log with active key pre-rotation generates an intermediate log entry in order to deactivate key pre-rotation before deactivating the log. `(#1137`
- "iss" claim no longer added or verified in Proof of Possessions according to swiss-profile-anchor 1.0 `(#1187)`
- Merge VerificationMaterial into VerificationMethod `(#1197)`
- CLI returns differentiated exit codes (`2` usage, `3` I/O/environment, `4` crypto/verification/DID log, `1` unexpected) and `--verbose` also prints the stack trace `(#1031)`
- Internal: moved command execution from `JCommanderRunner` into the CLI command classes and key-source handling (PEM / JKS / Primus) into dedicated `KeyMaterialLoader` implementations in their own package `(#1033)`
- Complete overhaul of internal package structure and refactoring of the toolbox.

### Removed
- Unreachable duplicate Primus parameter validation `(#1029)`

## 2.3.2 - 2026-12-08

### Fixed
- Allow creation of Ed25519 PoP through the CLI and fix its validation `(#1664)`

## 2.3.1 - 2026-12-02

### Changed
- POP JWTs now set in the header "alg" to "Ed25519" instead of "EdDSA" `(#1603)`
- Verification methods of Ed25519 keys now include `alg` attribute set to `Ed25519` `(#1603)`

### Fixed
- Individual TDW updates keys can be removed when setting new ones `(#1513)`

## 2.3.0 - 2026-07-31

### Added
- Expand DID log creation and updating to support Ed25519 keys as verification material.
- Expand cryptographic algorithms for proof of possession creation and verification with Ed25519.

## 2.2.1 - 2026-07-03

### Fixed
- Fix incorrect path for generated keys causing `AccessDeniedException`

## 2.2.0 - 2026-05-27

### Added
- Proof of Possessions can be signed with keys from Primus Cluster
- Generation of new update keys with and without pre-rotation when updating a did log

### Changed
- New update keys must not be active update keys
- Next key hashes must not match a current update key

## 2.1.0 - 2026-05-27

### Added
- WEBVH Did Logs are now Swiss Profile conform
  - adds property `profile_version` with current Swiss Profile Anchor version (`swiss-profile-anchor:1.0.0`) to webvh did documents

### Fixed
- Removed unsupported algorithm from proof of possession whitelist
- Properly populate pre-rotation parameters when updating a did log through the CLI
- Removed context from updated did logs

## Older Versions
| Version   | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
|-----------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| **2.0.0** | **Feature**: Added `controller` to verification methods in DID Document. Removed `@context` from DID Document (**BREAKING CHANGE**). Requires [didresolver](https://github.com/swiyu-admin-ch/didresolver/) version 2.7.0 and newer for DID Log resolving.                                                                                                                                                                                                                                                                                                                                                                                                                             |
| **1.9.1** | **FIX**: Deps updated. PMD warnings fixed. Vulnerable publish workflow fixed. A home-grown `base58btc` encoder/decoder (helper) implemented                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| 1.9.0     | **FEATURE**: The DID Toolbox Java API enhanced - supplying [verification material](https://www.w3.org/TR/did-1.0/#verification-material) for [verification methods](https://www.w3.org/TR/did-1.0/#verification-methods) (of a DID Document) unambiguously (no default values) using new and more potent fluent methods `assertionMethods`/`authentications` (for `DidLog[Creator\|Updater]Context` classes). Deprecations introduced accordingly.<p/>**FEATURE**: Changed [Proof-of-Possession (PoP)](https://www.rfc-editor.org/rfc/rfc7800.html) creation to include a resolvable `kid` in the JWT header.                                                                          |
| 1.8.0     | **FEATURE**: The DID Toolbox Java API enhanced - supplying [DID method parameters](https://identity.foundation/didwebvh/v1.0/#didwebvh-did-method-parameters) `updateKeys`/`nextKeyHashes` via new Java interfaces `UpdateKeysDidMethodParameter`/`NextKeyHashesDidMethodParameter` (in case of `DidLog[Creator\|Updater]Context` classes). Deprecations introduced accordingly. <p/>**REFACTORING**: Reusing crypto-logic already implemented in Rust (DID Resolver) - e.g. new [cryptosuite](https://www.w3.org/TR/vc-di-eddsa/#eddsa-jcs-2022) class introduced (`EdDsaJcs2022VcDataIntegrityCryptographicSuite`) in favor of deprecated `Ed25519VerificationMethodKeyProviderImpl` |
| 1.7.0     | Support for the [_post-quantum safe_](https://didwebvh.info/latest/implementers-guide/prerotation-keys/#post-quantum-attacks) technique called [Key Rotation with Pre-Rotation](https://didwebvh.info/latest/implementers-guide/prerotation-keys) introduced: A value for the `nextKeyHashes` DID method parameter can now also be supplied via new `-w` CLI option, in the fashion similar to supplying `updateKeys` values                                                                                                                                                                                                                                                           |
| 1.6.0     | Support for [DID Web + Verifiable History (`did:webvh`) - v1.0](https://identity.foundation/didwebvh/v1.0/) introduced, which is now the default DID method when running `create` command (instead of legacy `did:tdw:0.3`). Running DID method operations via appropriate contexts (`ch.admin.bj.swiyu.didtoolbox.context.DidLog*Context`)                                                                                                                                                                                                                                                                                                                                            |
| 1.5.0     | New utility commands introduced to support creation/verification of [Proof-of-Possession (PoP)](https://www.rfc-editor.org/rfc/rfc7800.html) JWTs: `create-pop` and `verify-pop`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| 1.4.2     | Using latest [io.github.swiyu-admin-ch:didresolver:2.1.3.0](https://github.com/swiyu-admin-ch/didresolver-kotlin/releases/tag/2.1.3.0), backward compatible with some legacy (rather ancient) versions of DID Toolbox, e.g. [1.1.0](https://github.com/swiyu-admin-ch/didtoolbox-java/packages/2420331?version=1.1.0) (Feb 27, 2025) or even earlier (deprecated) [1.0.0](https://github.com/e-id-admin/didtoolbox-java/releases/tag/1.0.0) (Jan 16, 2025)                                                                                                                                                                                                                             |
| 1.4.1     | Storing/exporting generated private keys into files with restricted access, regardless of the file system attributes standard (e.g. POSIX or ACLs). CLI param validation enhanced extensively to prevent ambiguity, illegal values or confusion. Enable native access for all code on the classpath, as required by the latest JDKs - from the JDK 24 onwards (JEP 472). Added support for macOS on Intel x86-64 CPUs                                                                                                                                                                                                                                                                  |
| 1.4.0     | Allow [deactivation (revoke)](https://identity.foundation/didwebvh/v0.3/#deactivate-revoke) of existing DIDs [Trust DID Web - did:tdw - v0.3](https://identity.foundation/didwebvh/v0.3/). Enforcement of the eID-specific DID log/doc conformity                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| 1.3.1     | Enhancement of the Java API, so that key material ma be supplied in various other ways: Further (overloaded) constructors introduced for `Ed25519VerificationMethodKeyProviderImpl`. Publishing release packages into the [Maven Central Repository](https://central.sonatype.com/artifact/io.github.swiyu-admin-ch/didtoolbox)                                                                                                                                                                                                                                                                                                                                                        |
| 1.3.0     | Supplying multiple `updateKeys` via existing `-v` CLI param. Loading signing/verifying keys from the [Securosys Primus HSM KeyStore](https://www.securosys.com/de/hsm/hsm-overview) via new `--primus-*` CLI params                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| 1.2.0     | Various security issues fixed for Public Beta, e.g. [Swiss e-ID interop profile](https://github.com/e-id-admin/open-source-community/blob/main/tech-roadmap/swiss-profile.md#didtdwdidwebvh). New safety flag (`-f`) for `create` command                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| 1.1.0     | Allow update of existing DIDs [Trust DID Web - did:tdw - v0.3](https://identity.foundation/didwebvh/v0.3/)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| 1.0.0     | Allow creation of new DIDs supporting method [Trust DID Web - did:tdw - v0.3](https://identity.foundation/didwebvh/v0.3/)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
