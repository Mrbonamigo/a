# Signing the release governance artifacts

The release is signed with two hybrid post-quantum key pairs (ML-DSA-65 + SLH-DSA-SHA2-128s,
both required):

| Role | Issuer id | Key id | Private bundle (outside the repo) | Public trust store (in the repo) |
|---|---|---|---|---|
| Release authority | `aipc-release-authority` | `aipc-release-v3-1` | `aipc-release-v3-1.secret.json` | `release/governance/trust/release-trust-store.json` |
| Independent verifier | `aipc-independent-build-verifier` | `aipc-independent-v3-1` | `aipc-independent-v3-1.secret.json` | `release/governance/trust/independent-trust-store.json` |

The v2 keys (`e22-release-pqc-1`) were not recovered and are not trusted by anything in v3.

## Sign

```powershell
pwsh scripts/release/sign-release.ps1 -SecretsDir D:\aipc-keys
```

The first run creates both private bundles in `-SecretsDir` and publishes their public trust
stores. Every run regenerates the self-governance evidence, signs, attests and verifies,
re-hashing each signed file. Then commit `release/governance/` and `release/evidence/e22/`.
CI verifies the committed signature against the committed trust stores on every push.

## Keep the private keys

A private bundle is a small JSON file. Whoever has it can sign a release; whoever loses it
cannot, and the only way back is a new key id and a new trust store.

1. Right after the first run, store both `*.secret.json` files as attachments in the
   organisation's password manager, in a vault shared with at least one other person.
2. Keep one offline copy (encrypted USB drive) in a different physical place.
3. `-SecretsDir` on the build machine is a working copy, not the archive. Keep it out of
   synced folders and out of the repository (the script refuses a directory inside it, and
   `*.secret.json` is git-ignored).
4. The two roles exist so that one party cannot both sign and attest. Until a second machine
   or person holds the independent key, the signature honestly reports
   `sameHostReferenceOnly: true`.

## Replace a key

Delete its trust store file under `release/governance/trust/`, bump the key id constant in
`release/dotnet/Aipc.Release.Signer/Program.cs`, run the script and commit. Anyone verifying
older releases needs the older trust store from git history.
