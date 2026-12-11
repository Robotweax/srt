# WinGet manifests

The Windows SDK is offered to WinGet as two packages, one per crypto backend.
Each points at the signed installer of a published GitHub release:

| Package identifier | Installer | Apps & Features product code |
|---|---|---|
| `Robotweax.TransportSDK.OpenSSL` | `robotweax-srt-VERSION-windows-sdk-openssl.exe` | `Robotweax.SRT.SDK.openssl_is1` |
| `Robotweax.TransportSDK.BCrypt` | `robotweax-srt-VERSION-windows-sdk-bcrypt.exe` | `Robotweax.SRT.SDK.bcrypt_is1` |

An installer contains static libraries for Win32, x64 and Arm64, so each is
listed once with architecture `neutral`. Both are Inno Setup installers for
machine scope that elevate themselves. `UpgradeBehavior: install` matches the
installer's in-place upgrade. Users install with, for example:

```powershell
winget install Robotweax.TransportSDK.OpenSSL
```

The portable zips are not listed. WinGet's zip support installs executables,
and these zips contain only libraries, headers and MSBuild props.

## Generating and checking

`generate_manifests.py` writes manifests in the microsoft/winget-pkgs layout
(`manifests/r/Robotweax/TransportSDK/<Backend>/<version>/`, schema 1.28.0). It
takes installer hashes from the release's `SHA256SUMS`, which the protected
signing job writes. `validate_manifests.py` checks them against the official
schemas, using the hash-pinned `tools/requirements/winget.txt`.

The `WinGet manifests` workflow (`.github/workflows/winget.yml`) runs when a
release is published, on manual dispatch for any published tag, and on pull
requests that change this tooling (for the latest release). It:

1. refuses drafts and prereleases, then generates and validates the manifests;
2. on Windows, downloads each `InstallerUrl`, checks `InstallerSha256` and the
   Robotweax GmbH Authenticode signature, installs with WinGet's Inno Setup
   switches (`/SP- /VERYSILENT /SUPPRESSMSGBOXES /NORESTART`), checks that the
   Apps & Features entry matches `ProductCode`, `DisplayName`,
   `DisplayVersion` and `Publisher`, and uninstalls;
3. keeps the manifests as the `winget-manifests-VERSION` artifact.

Hosted runners have no `winget` client, so step 2 does what `winget install`
would do rather than calling it.

## Submitting

Nothing here submits to WinGet. Submitting opens a pull request in
`microsoft/winget-pkgs` under the submitter's GitHub account, and Microsoft
validates and reviews it. After the workflow succeeds, download the
artifact and submit each package directory, for example with
[wingetcreate](https://github.com/microsoft/winget-create):

```powershell
wingetcreate submit --token <token> .\manifests\r\Robotweax\TransportSDK\OpenSSL\VERSION
wingetcreate submit --token <token> .\manifests\r\Robotweax\TransportSDK\BCrypt\VERSION
```

Run `winget validate --manifest <directory>` first where a WinGet client is
available. Later versions can use `wingetcreate update` with the new installer
URL instead.
