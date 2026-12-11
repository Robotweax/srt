"""Static guardrails for the Windows-only SDK build workflow."""
from pathlib import Path
import re
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]


class WindowsSdkTests(unittest.TestCase):
    def test_crypto_assembly_is_required_for_every_target(self):
        script = (ROOT / 'packaging/windows/build-ci.ps1').read_text()
        self.assertNotIn("'no-asm'", script)
        self.assertIn('VC-WIN64-CLANGASM-ARM', script)
        self.assertIn('nasm.exe', script)
        self.assertIn('clang-cl.exe', script)
        self.assertIn('Required assembler missing', script)
        self.assertIn('$configdata::disabled{asm}', script)
        self.assertIn('$configdata::target{asm_arch}', script)

    def test_msbuild_probe_imports_shipped_props(self):
        project = ET.parse(ROOT / 'packaging/windows/consumer/consumer.vcxproj')
        namespace = {'m': 'http://schemas.microsoft.com/developer/msbuild/2003'}
        imports = [entry.attrib['Project'] for entry in project.findall('m:Import', namespace)]
        self.assertIn('$(ROBOTWEAX_SRT)\\srt.props', imports)
        toolset = project.find('m:PropertyGroup[@Label="Configuration"]/m:PlatformToolset', namespace)
        self.assertIsNotNone(toolset)
        self.assertEqual(toolset.text, '$(DefaultPlatformToolset)')
        ET.parse(ROOT / 'packaging/windows/srt.props')

    def test_existing_install_is_guarded_independent_of_destination(self):
        script = (ROOT / 'packaging/windows/sdk.iss').read_text()
        self.assertIn('RegKeyExists(HKLM,', script)
        self.assertIn('Robotweax.SRT.SDK_is1', script)

    def test_public_c_consumer_uses_c11(self):
        script = (ROOT / 'packaging/windows/build-ci.ps1').read_text()
        self.assertIn("Run cl @('/nologo','/std:c11'", script)

    def test_sdk_consumers_verify_machine_and_run_on_the_target(self):
        script = (ROOT / 'packaging/windows/build-ci.ps1').read_text()
        self.assertIn("@{Win32='14C'; x64='8664'; Arm64='AA64'}[$Platform]", script)
        self.assertIn('Assert-Machine "$Root/consumer.exe"', script)
        self.assertIn('Assert-Machine $PropsConsumer', script)
        self.assertIn('Run "$Root/consumer.exe" @()', script)
        self.assertIn('Run $PropsConsumer @()', script)
        self.assertLess(script.index('Copy-Item $PropsConsumer'), script.index('$WrongRuntime ='))

        workflow = (ROOT / '.github/workflows/windows-sdk.yml').read_text()
        build = workflow.split('\n  build:\n', 1)[1].split('\n  arm64-runtime:\n', 1)[0]
        runtime = workflow.split('\n  arm64-runtime:\n', 1)[1].split('\n  installer:\n', 1)[0]
        artifact = 'sdk-runtime-${{ matrix.backend }}-${{ matrix.configuration }}-Arm64'
        self.assertIn("if: matrix.platform == 'Arm64'", build)
        self.assertIn(f'name: {artifact}', build)
        self.assertIn(f'name: {artifact}', runtime)
        self.assertIn('needs: [validate, build]', runtime)
        self.assertIn('runs-on: windows-11-arm', runtime)
        self.assertIn("$env:RUNNER_ARCH -ne 'ARM64'", runtime)
        self.assertIn('backend: [openssl, bcrypt]', runtime)
        self.assertIn('configuration: [Debug, Release]', runtime)
        self.assertIn("@('consumer.exe', 'sdk-consumer.exe')", runtime)
        self.assertIn('if ($LASTEXITCODE -ne 0)', runtime)
        installer = workflow.split('\n  installer:\n', 1)[1].split('\n  coexistence:\n', 1)[0]
        self.assertIn('needs: [validate, build, arm64-runtime]', installer)
        signing = workflow.split('\n  sign:\n', 1)[1].split('\n  release-draft:\n', 1)[0]
        self.assertIn('needs: [validate, rebuild, rebuild-arm64-runtime]', signing)
        rebuilt_arm64 = workflow.split('\n  rebuild-arm64-runtime:\n', 1)[1]
        self.assertIn('runs-on: windows-11-arm', rebuilt_arm64)
        self.assertIn('artifact-ids: ${{ steps.probes.outputs.artifact-id }}', rebuilt_arm64)
        self.assertNotIn('id-token:', rebuilt_arm64)

    def test_unsigned_qualification_runs_its_own_rebuilt_probes(self):
        workflow = (ROOT / '.github/workflows/windows-sdk.yml').read_text()
        qualification = workflow.split('\n  rebuild-qualification:\n', 1)[1].split('\n  rebuild:\n', 1)[0]
        self.assertIn('inputs.qualify_rebuild && !inputs.sign', qualification)
        self.assertIn('-Arm64ProbeDestination "$PWD/rebuilt-arm64-probes"', qualification)
        self.assertIn('path: rebuilt-arm64-probes/', qualification)
        self.assertIn('arm64-runtime-artifact-id: ${{ steps.upload_arm64_probes.outputs.artifact-id }}', qualification)
        self.assertNotIn('environment:', qualification)
        runtime = workflow.split('\n  rebuild-arm64-runtime:\n', 1)[1]
        self.assertIn('needs: [validate, rebuild, rebuild-qualification]', runtime)
        self.assertIn('!cancelled() &&', runtime)
        self.assertIn("needs.rebuild-qualification.result == 'success'", runtime)
        self.assertIn('needs.rebuild.outputs.arm64-runtime-artifact-id || needs.rebuild-qualification.outputs.arm64-runtime-artifact-id', runtime)
        for variants in ("@('openssl', 'bcrypt')", "@('Debug', 'Release')", "@('consumer.exe', 'sdk-consumer.exe')"):
            self.assertIn(variants, runtime)

    def test_tag_signing_ignores_only_the_skipped_unsigned_rebuild(self):
        workflow = (ROOT / '.github/workflows/windows-sdk.yml').read_text()
        signing = workflow.split('\n  sign:\n', 1)[1].split('\n  release-draft:\n', 1)[0]
        condition = signing.split('if: >-', 1)[1].split('needs:', 1)[0]
        self.assertIn('!cancelled() &&', condition)
        for job in ('validate', 'rebuild', 'rebuild-arm64-runtime'):
            self.assertIn(f"needs.{job}.result == 'success'", condition)
        draft = workflow.split('\n  release-draft:\n', 1)[1].split('\n  rebuild-arm64-runtime:\n', 1)[0]
        self.assertIn('!cancelled() &&', draft)
        self.assertIn("needs.sign.result == 'success'", draft)
        self.assertIn("needs.validate.outputs.tag != ''", draft)
        gate = workflow.split('\n  release-gate:\n', 1)[1]
        self.assertIn('needs: release-draft', gate)
        self.assertIn('test "$DRAFT_RESULT" = success', gate)

    def test_recovery_binds_signing_to_the_frozen_tag_source(self):
        workflow = (ROOT / '.github/workflows/windows-sdk.yml').read_text()
        validate = workflow.split('\n  validate:\n', 1)[1].split('\n  build:\n', 1)[0]
        self.assertIn('"$GITHUB_REF" != refs/heads/main', validate)
        self.assertIn('"$SIGN_REQUESTED" != true || "$QUALIFY_REBUILD" == true', validate)
        self.assertIn("echo 'Tag recovery requires a signing dispatch on main' >&2\n              exit 1", validate)
        self.assertIn('git rev-parse --verify "refs/tags/${tag}^{tag}"', validate)
        self.assertIn('git rev-parse --verify "refs/tags/${tag}^{commit}"', validate)
        self.assertIn('git merge-base --is-ancestor "$revision" refs/remotes/origin/main', validate)
        self.assertIn('--commit "$revision" --object "$tag_object"', validate)
        self.assertIn('git checkout --detach "$revision"', validate)
        signing = workflow.split('\n  sign:\n', 1)[1].split('\n  release-draft:\n', 1)[0]
        self.assertIn('ref: ${{ needs.validate.outputs.revision }}', signing)
        self.assertIn('$env:SDK_VERSION $env:SOURCE_REVISION $env:GITHUB_RUN_ID', signing)
        self.assertLess(signing.index('--object "$TAG_OBJECT"'), signing.index('uses: azure/login@'))

    def test_portable_support_is_selected_from_the_recovery_checkout(self):
        workflow = (ROOT / '.github/workflows/windows-sdk.yml').read_text()
        validate = workflow.split('\n  validate:\n', 1)[1].split('\n  build:\n', 1)[0]
        self.assertLess(validate.index('git checkout --detach "$revision"'), validate.index('portable=false'))
        self.assertIn('if [[ -n "$RECOVERY_TAG" && ! -e packaging/windows/package-portable.ps1', validate)
        candidate = workflow.split('\n  installer:\n', 1)[1].split('\n  coexistence:\n', 1)[0]
        self.assertEqual(candidate.count("if: needs.validate.outputs.portable == 'true'"), 2)
        rebuild = workflow.split('\n  rebuild:\n', 1)[1].split('\n  sign:\n', 1)[0]
        self.assertIn("if ($env:PORTABLE_SDK -eq 'true') { $options.PortableDestination", rebuild)
        self.assertEqual(rebuild.count("if: needs.validate.outputs.portable == 'true'"), 2)

    def test_msvc_crypto_configurations_are_explicit(self):
        script = (ROOT / 'packaging/windows/build-sdk.ps1').read_text()
        for config in ('DEBUG', 'RELEASE'):
            self.assertIn(f'-DLIB_EAY_{config}:FILEPATH=$Crypto', script)
        self.assertIn('Unexpected OpenSSL selection', script)

    def test_child_shell_uses_same_powershell_runtime(self):
        workflow = (ROOT / '.github/workflows/windows-sdk.yml').read_text()
        self.assertIn("Join-Path $PSHOME 'pwsh.exe'", workflow)
        self.assertNotIn('&& powershell ', workflow)

    def test_signing_workflow_uses_only_immutable_actions(self):
        workflow = (ROOT / '.github/workflows/windows-sdk.yml').read_text()
        references = re.findall(r'uses: ([^\s]+)', workflow)
        self.assertTrue(references)
        for reference in references:
            self.assertRegex(reference, r'^[^@]+@[0-9a-f]{40}$')

    def test_unsigned_provenance_is_verified_before_oidc(self):
        workflow = (ROOT / '.github/workflows/windows-sdk.yml').read_text()
        signing = workflow.split('\n  sign:\n', 1)[1].split('\n  release-draft:\n', 1)[0]
        self.assertIn('needs.rebuild.outputs.installer-provenance', signing)
        self.assertLess(signing.index('Assert-SdkInstallerProvenance'), signing.index('uses: azure/login@'))


    def test_signer_consumes_only_independent_rebuild_artifact_id(self):
        workflow = (ROOT / '.github/workflows/windows-sdk.yml').read_text()
        rebuild = workflow.split('\n  rebuild:\n', 1)[1].split('\n  sign:\n', 1)[0]
        signing = workflow.split('\n  sign:\n', 1)[1].split('\n  release-draft:\n', 1)[0]
        self.assertIn('environment: windows-release-signing', rebuild)
        self.assertIn('contents: read', rebuild)
        self.assertNotIn('id-token:', rebuild)
        self.assertNotIn('download-artifact', rebuild)
        self.assertNotIn('actions/cache', rebuild)
        self.assertIn('ref: ${{ needs.validate.outputs.revision }}', rebuild)
        self.assertIn('rebuild-installers.ps1', rebuild)
        self.assertIn('overwrite: false', rebuild)
        self.assertIn('artifact-ids: ${{ needs.rebuild.outputs.artifact-id }}', signing)
        self.assertNotIn('pattern:', signing)
        self.assertLess(signing.index('Missing rebuilt artifact ID'), signing.index('uses: actions/download-artifact@'))
        self.assertNotIn('needs.coexistence', signing)
        qualification = workflow.split('\n  rebuild-qualification:\n', 1)[1].split('\n  rebuild:\n', 1)[0]
        self.assertIn('rebuild-installers.ps1', qualification)
        self.assertNotIn('environment:', qualification)
        self.assertNotIn('id-token:', qualification)


    def test_independent_recipe_rebuild_requires_explicit_unsigned_dispatch(self):
        workflow = (ROOT / '.github/workflows/windows-sdk.yml').read_text()
        qualification = workflow.split('\n  rebuild-qualification:\n', 1)[1].split('\n  rebuild:\n', 1)[0]
        self.assertIn("if: github.event_name == 'workflow_dispatch' && inputs.qualify_rebuild && !inputs.sign", qualification)
        self.assertNotIn("github.event_name == 'pull_request'", qualification)
        self.assertIn("if ($env:SIGN_REQUESTED -eq 'true' -and $env:QUALIFY_REBUILD -eq 'true')", workflow)
        rebuild = workflow.split('\n  rebuild:\n', 1)[1].split('\n  sign:\n', 1)[0]
        self.assertIn("github.event_name == 'push' && github.ref_type == 'tag'", rebuild)
        self.assertIn('Test the rebuilt unsigned pair', rebuild)

    def test_sdk_stages_and_validates_the_public_documentation_component(self):
        script = (ROOT / 'packaging/windows/build-sdk.ps1').read_text()
        self.assertIn("'--component','documentation'", script)
        self.assertIn('check_documentation.py', script)
        installed = (ROOT / 'packaging/windows/test-installers.ps1').read_text()
        self.assertIn('docs/release-notes-$Version.md', installed)
        self.assertIn('share/doc/robotweax_srt/$Document', installed)
