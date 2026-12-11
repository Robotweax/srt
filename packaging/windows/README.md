# Windows SDK installers — Robotweax Transport

This SDK is for application developers. Separate OpenSSL and
[BCrypt](../../docs/windows-bcrypt.md) installers contain static
Robotweax Transport for Debug/Release × Win32/x64/Arm64. Consumers use `/MDd` for Debug
and `/MD` for Release. Debug binaries are development-only; applications must
deploy the appropriate Microsoft runtime for Release. AES-GCM preview is disabled.
The library's complete public documentation, including the current release notes,
is installed under `share/doc/robotweax_srt/` and included in payload checksums.

Published downloads and their qualification evidence are available from
[GitHub releases](https://github.com/Robotweax/transport/releases). Release installers
are Authenticode-signed by Robotweax GmbH using Microsoft Artifact Signing and
trusted timestamps. Qualify your application's deployment on its target Windows
machines; CI installation checks are not universal target-machine acceptance.

Build each variant using `build-sdk.ps1` in the corresponding Visual Studio
developer environment. The default `-CryptoBackend openssl` requires
`-OpenSSLRoot` with matching static OpenSSL headers/library and its `LICENSE.txt`.
Use `-CryptoBackend bcrypt` without `-OpenSSLRoot` for a native Windows package;
this disables OpenSSL discovery and ships no OpenSSL library or license file.
For example, from a matching x64 developer shell:

```powershell
./packaging/windows/build-sdk.ps1 -Platform x64 -Configuration Release -CryptoBackend bcrypt -OutputRoot C:/srt-sdk-bcrypt
```

Do not mix architectures or CRT profiles. The script refuses
existing build/stage directories. Combine the six SDK variants only after
checking that shared headers and license files are identical. Each variant's
`build.json` records its backend; `package.ps1` rejects mixed backends and OpenSSL
files in BCrypt inventories. Distribute `srt-backend.props` alongside `srt.props`;
it supplies the package's backend-specific link dependencies.

Compile `sdk.iss` with Inno Setup 6.4 or newer, supplying `/DSdkRoot=...`,
`/DProductVersion=...` and `/DCryptoBackend=openssl` or `bcrypt`.
The supplied SDK must match this backend. Do not publish until Windows install/uninstall and all
six consumer link checks pass. Compiled candidates are unsigned until they pass
the separate signing job. No existing release assets are modified.

The `Windows SDK installers` workflow builds six variants per backend and uploads
short-lived candidate artifacts. OpenSSL uses a pinned 3.6.3 dependency; BCrypt
skips that dependency entirely. Package regression tests reject mixed or
incorrectly labelled backend inventories.
It verifies the PE machine of the linked public C consumers. Win32 and x64
consumers run on the x64 runner, and ARM64 consumers run on a native ARM64
runner. OpenSSL assembly is enabled using
NASM for Win32/x64 and the `VC-WIN64-CLANGASM-ARM` target (MSVC C compiler,
clang-cl assembler) for ARM64. Missing assemblers or disabled assembly fail the
build; assembler versions and OpenSSL configuration are recorded in CI logs.
This is **not a performance qualification**; production throughput still needs
measurement on the target hardware. This workflow runs manually or for
PRs changing Windows packaging, and on `v*` tags, but not ordinary branch pushes.
Tags must exactly match `v` plus the CMake project version and refer to a commit
on main history. Both candidates pass their existing installation tests first.
The protected signing job then signs both final executables, verifies their
publisher and timestamps, generates `SHA256SUMS`, and repeats the side-by-side
installation tests on those exact signed bytes. Only the verified signed pair
and its checksums can be attached to a draft release. Publishing remains a manual review step;
an existing published release is never modified. Re-running an upload with
existing asset names fails rather than replacing them. Manual runs only produce
CI artifacts. For the normal 0.3.5 release sequence, perform protected signing
once from the final tag, after pre-tag checks; do not request a second signed
qualification run beforehand. The alternative manual `sign=true` path remains
main-only for deliberately requested diagnostics, requires the existing signing
environment approval and never creates a release.
The default manual run and packaging PR runs produce unsigned installers. Historical
v0.2.4 release assets remain unsigned and unchanged.

## Signing configuration and operations

Robotweax GmbH owns the Microsoft Artifact Signing account, Azure subscription,
identity validation and certificate profile. Maintainers approve service costs,
profile changes and each signing run. This repository does not provision Azure
resources, change pricing tiers or store signing private keys.

Configure the `windows-release-signing` GitHub Environment with a required
maintainer reviewer and selected deployment policies: branch `main` and tags
`v*`. PR refs and other branches must not be permitted. The designated maintainer
can approve their own manually initiated run; review is still an explicit action.
Environment protection and the job's event/ref checks both apply. OIDC
`id-token: write` is granted only to the signing job. PR jobs have no signing
environment or Azure credentials. Do not change this workflow to use
`pull_request_target` or sign artifacts supplied by a different workflow run.

Environment secrets (OIDC identifiers, not client passwords):

| Name | Value source |
|---|---|
| `AZURE_CLIENT_ID` | Entra signing application's Application ID |
| `AZURE_TENANT_ID` | Directory ID of the owning tenant |
| `AZURE_SUBSCRIPTION_ID` | Subscription containing the signing account |

Environment variables:

| Name | Configured signing resource |
|---|---|
| `SIGNING_ACCOUNT_NAME` | `Robotweax-Code-Signing` |
| `SIGNING_CERTIFICATE_PROFILE` | `Robotweax-SRT-Runtime` (Public Trust) |
| `SIGNING_ENDPOINT` | `https://neu.codesigning.azure.net` (North Europe) |

The Entra application needs `Artifact Signing Certificate Profile Signer` on
the intended signing resource. Its federated credential uses issuer
`https://token.actions.githubusercontent.com`, audience
`api://AzureADTokenExchange` and the exact GitHub subject:

```text
repo:Robotweax@309742787/srt@1360228841:environment:windows-release-signing
```

This repository uses immutable owner/repository IDs in its OIDC subject. Check
the repository OIDC settings again after a rename or transfer. Do not substitute
the older name-only subject. Azure Login and Artifact Signing actions are pinned
to full commits; review updates before changing those pins.

Each final executable must have a valid embedded Authenticode signature with
the exact publisher CN `Robotweax GmbH`, Code Signing EKU, and a trusted timestamp.
The verifier also runs Windows SDK SignTool with `/pa /all /v /tw`; every
nonzero exit, including timestamp warnings, fails the job. Certificates rotate,
so validation does not pin a short-lived leaf thumbprint. The workflow uses
SHA-256 for both file and RFC3161 timestamp digests. The checksum manifest is
generated after signing, compared again after installation, and checked with
signature validation again immediately before release upload. No unsigned or
partially signed pair is a release fallback.

`test-signing.ps1` runs on Windows even for PRs. It builds isolated executable
fixtures and temporarily trusts its own one-day test certificate in the current
user's personal store and the disposable runner's machine trust stores, removing
it in `finally`. The fixture test requires an elevated Windows session. Real unsigned, modified, unapproved
publisher and untimestamped signatures are rejected. Synthetic timestamp records
exercise policy only; a successful real Microsoft signing run is still needed
to qualify the service integration. Pair/manifest tests reject missing, extra,
duplicate and modified artifacts.

Maintainers must monitor Azure identity-validation expiry and renewal notices.
Renew the identity validation and follow Microsoft's profile reassociation
procedure before expiry; otherwise certificate renewal and signing can stop.
Keep the approver and Azure account ownership current. Failed login, expired
validation, unavailable timestamping or failed signature/install checks block
the signed artifact and release upload. Investigate and rerun after correction;
never disable checks to publish an unsigned fallback.

Sources: [Artifact Signing OIDC](https://github.com/Azure/artifact-signing-action/blob/main/docs/OIDC.md),
[identity renewal](https://learn.microsoft.com/en-us/azure/artifact-signing/how-to-renew-identity-validation),
[GitHub immutable subjects](https://docs.github.com/en/actions/reference/security/oidc#immutable-subject-claims).

## Portable zips

Releases with portable SDK support carry `robotweax-srt-VERSION-windows-sdk-openssl-portable.zip`
and `robotweax-srt-VERSION-windows-sdk-bcrypt-portable.zip`. A zip holds one
folder with exactly the files the matching installer copies, including
`checksums.json`. Nothing is installed: no environment variable, uninstaller or
upgrade checks. Extract it anywhere and import its `srt.props` directly, or set
the backend variable yourself:

```xml
<Import Project="C:\sdk\robotweax-srt-VERSION-windows-sdk-openssl\srt.props" />
```

`package-portable.ps1` refuses a tree whose files differ from `checksums.json`,
sorts entries and stamps them with the source commit time, so the same tree
gives the same bytes. The installer candidate job and the protected rebuild cut
the zips from the same SDK tree as the installers; no second build exists.
`test-portable.ps1` extracts each zip to a path with spaces, rechecks every
file, and builds and runs the MSBuild consumer for Debug and Release x64.

The zips contain static libraries, which Authenticode cannot sign. The rebuild
job records their SHA-256 digests. The draft job verifies the installers and
zips, writes `SHA256SUMS-portable`, and rechecks the release tag before uploading
the complete set to the draft. Verify a download with:

```powershell
(Get-FileHash .\robotweax-srt-VERSION-windows-sdk-openssl-portable.zip).Hash
```

## WinGet

[`../winget`](../winget/README.md) generates WinGet manifests for the published
installers (`Robotweax.TransportSDK.OpenSSL`, `Robotweax.TransportSDK.BCrypt`).

## Installing the SDK

Interactive installation shows the installer UI. Unattended installation:

```powershell
$process = Start-Process -Wait -PassThru -FilePath .\robotweax-srt-VERSION-windows-sdk-openssl.exe -ArgumentList '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG="sdk-install.log"'
if ($process.ExitCode -ne 0) {
    throw "SDK installation failed (exit $($process.ExitCode)); see sdk-install.log"
}
```

Use `/DIR="C:\custom\Robotweax-SRT"` to select another directory. The installer
sets machine-wide `ROBOTWEAX_SRT_OPENSSL` or `ROBOTWEAX_SRT_BCRYPT`; open a new
shell to observe the change. Default folders are `Robotweax-SRT-openssl` and
`Robotweax-SRT-bcrypt` under Program Files. Select exactly one backend by importing
its props after project compiler settings (replace OPENSSL with BCRYPT as needed):

```xml
<Import Project="$(ROBOTWEAX_SRT_OPENSSL)\srt.props" />
```

For the library lookup, `srt.props` also maps a project platform named `x86`
to the packaged `Win32` SDK and `Win64` to the packaged `x64` SDK. This does
not configure a Visual C++ toolset for a custom project platform; the consumer
project must select the intended compiler architecture separately.

Header includes remain `<srt/srt.h>`; the root is private to this SDK and does
not install over a system Haivision installation. For OpenSSL packages, Crypto is an explicit
static link dependency. Applications with another OpenSSL dependency must resolve
version/link compatibility; static linkage does not remove symbol conflicts.
BCrypt packages instead link the Windows `bcrypt.lib` system import library.

The SDK workflow also builds the public C consumer through
`consumer/consumer.vcxproj`, importing the staged `srt.props` for all six
combinations. It runs both the direct and MSBuild consumers for each architecture
and deliberately checks that a static-CRT profile is rejected.

The installers do not set or change the legacy `ROBOTWEAX_SRT` variable.
Existing projects may explicitly set that variable to the selected SDK root.
This does not change the CMake default backend (OpenSSL).

Newer SDK installers upgrade an existing installation of the same backend in
its registered directory. Running the same version again repairs its files.
Downgrades and changing the directory of an existing installation are rejected;
uninstall first for either operation. Legacy backend-neutral candidates also
require uninstalling first. Different backends coexist in separate folders;
updating one does not change the other's files or environment variable.

Upgrade preflight uses Windows PowerShell 5.1 from the Windows system directory
and the previous SDK's `checksums.json`. It validates backend metadata and both
file inventories before changing files. Obsolete files listed in the old
inventory are removed only if their contents still match that inventory.
Untracked files are preserved. A modified obsolete file, invalid or missing
inventory, or a path through a junction/symlink blocks the upgrade with an error;
preserve your changes and uninstall before reinstalling in that case. Obsolete
files are backed up during installation and restored on a normal failed or
cancelled install; this is not a transactional guarantee across process crashes
or power loss. Do not run SDK builds concurrently with installation.

Use `/LOG` and check the process exit code for unattended installs. Suppressing
message boxes does not turn a failed install into success. Setup preflight
rejection normally returns 7; treat any nonzero exit as failure with the options
above. A newly opened shell observes machine environment changes. CI exercises
real earlier-release upgrades, repair, rejection and backend coexistence, then
builds and runs a consumer against the installed SDK. For 0.3.5,
the earlier inputs are the published signed 0.3.7 OpenSSL/BCrypt installers,
checked against their fixed SHA-256 values and valid Authenticode signatures.
The historical [0.3.0 final tag SDK run](https://github.com/Robotweax/transport/actions/runs/38624266358)
passed installer, coexistence, independent-rebuild and signing checks for 0.3.0;
see its [publication record](../../docs/release-process-0.3.0.md#publication-record). Uninstall removes the
backend environment variable only when it still points to this installation.

References: [Inno Setup command-line options](https://jrsoftware.org/ishelp/topic_setupcmdline.htm),
[OpenSSL Windows build notes](https://github.com/openssl/openssl/blob/openssl-3.6.3/NOTES-WINDOWS.md).

### Source provenance and tag identity

Signing uses a fresh independent rebuild in the protected
`windows-release-signing` environment. That runner checks out the exact event
commit and pinned OpenSSL source, rebuilds all twelve backend/configuration/
architecture variants, packages both installers, and tests the resulting pair.
It does not download ordinary producer artifacts or use their caches. It has
read-only repository permissions and no OIDC signing authority.

The signer downloads only the immutable artifact ID output by this rebuild job
and verifies its recorded hashes, run and source identity before Azure login.
The original unsigned build jobs remain qualification checks; their EXEs are
never signed. This selects independently built bytes rather than asserting
byte-for-byte reproducibility of MSVC/OpenSSL/Inno output. Compromise of the
protected rebuild runner or approved source is still inside the trusted
boundary. Reviewers must approve this source/build boundary, not just filenames.

The protected rebuild can take up to three hours and may require a separate
environment approval before the signing job's existing approval. Both approvals
use the existing environment policy; no credentials or permissions are added.
An end-to-end Windows rebuild must be qualified before relying on release
signing. No signing operation is performed by local regression tests.

Before creating a draft and immediately before uploading its assets, the
workflow now resolves the live release tag through the GitHub API, peels
annotated tags and requires the exact tested commit. The second check also
requires the same tag object. `tag-provenance.json` records both immutable IDs
as a release asset. Keep the active `v*` update/deletion protection: these
checks add defense in depth but cannot make a remote tag lookup and upload an
atomic transaction. API errors or missing tags fail closed.

### One independent rebuild per release

Complete source, version, documentation, package inputs and upgrade fixtures
before the final tag. For the normal release path, do not dispatch `sign=true`
on main beforehand: pushing the final tag performs the one protected independent
rebuild, tests it, signs its exact artifact ID and uploads the tested signed bytes
to a draft. PRs retain the ordinary twelve-variant build and installer checks;
they do not automatically repeat the independent recipe rebuild.

The manual `qualify_rebuild=true` input is reserved for explicitly requested
unsigned recipe diagnostics. It cannot be combined with `sign=true`. Neither its
artifacts nor ordinary producer artifacts can become signing inputs. The existing
protected environment approvals, fresh source/OpenSSL build, no-cache/no-OIDC
rebuild, source/run/hash binding and signed-byte retests remain required. If the
frozen product changes or the rebuild fails, the previous result cannot qualify
the new product; retain the failure and reassess before another full run.

If the tagged workflow cannot reach signing, a reviewed workflow on `main`
can recover the existing annotated tag with a fresh protected rebuild:

```sh
gh workflow run windows-sdk.yml --ref main -f sign=true -f recovery_tag=vX.Y.Z
```

The recovery dispatch validates the live tag object and version and requires
the tagged commit to be on main history. Both the normal build checks and the
protected rebuild use that commit. Signing still waits for the rebuilt native
ARM64 consumers and the protected environment approval. Recovery for a tag
that predates portable SDK support uploads the signed installers and their
provenance and checksums. The workflow rechecks
the original tag object before signing and draft upload, and leaves publication
to the release owner.
