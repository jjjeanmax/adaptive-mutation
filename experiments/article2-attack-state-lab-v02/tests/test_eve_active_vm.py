"""Test only preparation helper functions against temporary Windows fixtures."""
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest


POWERSHELL = shutil.which("powershell.exe")
DEPLOYMENT = pathlib.Path(__file__).resolve().parents[1] / "deployment/eve-ng"
HELPER = DEPLOYMENT / "prepare-eve-ng.ps1"
RECOVERED = "vm-recovered-20261104T114701Z"
HARNESS = r'''
param([string]$HelperPath,[string]$FixtureRoot,[switch]$CheckVmx,
      [string]$JunctionName,[string]$JunctionTarget)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$targetRoot = [IO.Path]::GetFullPath($FixtureRoot)
$tokens = $null; $parseErrors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($HelperPath,[ref]$tokens,[ref]$parseErrors)
if ($parseErrors.Count) { throw 'Preparation helper has PowerShell syntax errors.' }
$names = @('Assert-ContainedPath','Assert-ExistingFile','Resolve-ActiveVm','Assert-ManagedVmx')
$functions = @($ast.FindAll({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst]},$true) |
    Where-Object { $_.Name -in $names })
if ($functions.Count -ne $names.Count) { throw 'Required function definitions are missing.' }
foreach ($definition in $functions) { . ([scriptblock]::Create($definition.Extent.Text)) }
if ($JunctionName) {
    New-Item -ItemType Junction -Path (Join-Path $targetRoot $JunctionName) -Target $JunctionTarget | Out-Null
}
$selected = Resolve-ActiveVm
if ($CheckVmx) {
    $vmxPath = Join-Path $selected.Directory 'EVE-NG-Lab02.vmx'
    $memoryMB = $selected.MemoryMB
    Assert-ManagedVmx
}
$selected | ConvertTo-Json -Compress
'''


@unittest.skipUnless(os.name == "nt" and POWERSHELL, "Windows PowerShell is required")
class EveActiveVmTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="eve-active-vm-")
        self.base = pathlib.Path(self.temp.name)
        self.root = self.base / "eve-root"
        self.root.mkdir()
        self.harness = self.base / "resolve-fixture.ps1"
        self.harness.write_text(HARNESS, encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def pointer(self, **extra):
        return {"schema_version": 1, "status": "ready", "vm_directory": RECOVERED,
                "memory_mb": 24576, **extra}

    def write_pointer(self, value):
        (self.root / "active-vm.json").write_text(json.dumps(value), encoding="utf-8")

    def recovered_files(self, memory=24576):
        directory = self.root / RECOVERED
        directory.mkdir(exist_ok=True)
        text = (DEPLOYMENT / "EVE-NG-Lab02.vmx.template").read_text(encoding="utf-8")
        text = text.replace('memsize = "32768"', f'memsize = "{memory}"')
        (directory / "EVE-NG-Lab02.vmx").write_text(text, encoding="utf-8")
        (directory / "EVE-NG-Lab02.vmdk").write_text("fixture-descriptor", encoding="utf-8")
        return directory

    def invoke(self, check_vmx=False, junction_name=None):
        command = [POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(self.harness),
                   "-HelperPath", str(HELPER), "-FixtureRoot", str(self.root)]
        if check_vmx:
            command.append("-CheckVmx")
        if junction_name:
            outside = self.base / "outside"
            outside.mkdir()
            command.extend(["-JunctionName", junction_name, "-JunctionTarget", str(outside)])
        return subprocess.run(command, capture_output=True, text=True, timeout=15)

    def test_no_pointer_retains_legacy_directory_and_32_gib_without_creating_anything(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        selected = json.loads(result.stdout)
        self.assertEqual(pathlib.Path(selected["Directory"]), self.root / "vm")
        self.assertEqual(selected["MemoryMB"], 32768)
        self.assertIs(selected["FromPointer"], False)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_verified_pointer_selects_only_recovered_vm_with_matching_16_24_or_32_gib(self):
        for memory in (16384, 24576, 32768):
            with self.subTest(memory=memory):
                directory = self.recovered_files(memory)
                self.write_pointer(self.pointer(memory_mb=memory))
                before = {p: p.read_bytes() for p in directory.iterdir()}
                result = self.invoke(check_vmx=True)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                selected = json.loads(result.stdout)
                self.assertEqual(pathlib.Path(selected["Directory"]), directory)
                self.assertEqual(selected["MemoryMB"], memory)
                self.assertIs(selected["FromPointer"], True)
                self.assertEqual({p: p.read_bytes() for p in directory.iterdir()}, before)

    def test_invalid_schemas_types_status_and_paths_fail_without_legacy_fallback(self):
        invalid = [None, [], [self.pointer()], "ready", self.pointer(schema_version=2),
                   self.pointer(schema_version=True), self.pointer(schema_version=1.0),
                   self.pointer(schema_version="1"), self.pointer(status="READY"),
                   self.pointer(status="pending"), self.pointer(status=True),
                   self.pointer(memory_mb="24576"), self.pointer(memory_mb=24576.0),
                   self.pointer(memory_mb=True), self.pointer(memory_mb=16383),
                   self.pointer(memory_mb=16385), self.pointer(memory_mb=8192),
                   self.pointer(memory_mb=32769),
                   self.pointer(vm_directory="vm"), self.pointer(vm_directory="../vm"),
                   self.pointer(vm_directory=r"C:\other"),
                   self.pointer(vm_directory=RECOVERED + r"\child"),
                   self.pointer(vm_directory="vm-recovered-20261340T256199Z"),
                   self.pointer(vm_directory=None), self.pointer(cpu=12),
                   self.pointer(vmx_file="EVE-NG-Lab02.vmx")]
        missing = self.pointer()
        missing.pop("status")
        invalid.append(missing)
        for value in invalid:
            with self.subTest(value=value):
                self.write_pointer(value)
                before = (self.root / "active-vm.json").read_bytes()
                result = self.invoke()
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual((self.root / "active-vm.json").read_bytes(), before)
                self.assertFalse((self.root / "vm").exists())

    def test_duplicate_malformed_and_oversized_json_are_rejected(self):
        values = ['{"schema_version":1,"status":"pending","status":"ready",'
                  f'"vm_directory":"{RECOVERED}","memory_mb":24576}}',
                  "{invalid-json}", " " * 16385]
        for value in values:
            with self.subTest(value=value[:80]):
                (self.root / "active-vm.json").write_text(value, encoding="utf-8")
                self.assertNotEqual(self.invoke().returncode, 0)

    def test_missing_recovered_files_never_select_the_original_vm(self):
        self.write_pointer(self.pointer())
        self.assertNotEqual(self.invoke().returncode, 0)
        directory = self.root / RECOVERED
        directory.mkdir()
        self.assertNotEqual(self.invoke().returncode, 0)
        (directory / "EVE-NG-Lab02.vmx").write_text("fixture")
        self.assertNotEqual(self.invoke().returncode, 0)
        self.assertFalse((self.root / "vm").exists())

    def test_pointer_cannot_relax_cpu_or_actual_vmx_memory_validation(self):
        directory = self.recovered_files(memory=32768)
        for memory in (16384, 24576):
            with self.subTest(memory=memory):
                self.write_pointer(self.pointer(memory_mb=memory))
                before = {path: path.read_bytes() for path in directory.iterdir()}
                result = self.invoke(check_vmx=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("memsize", result.stderr)
                self.assertEqual({path: path.read_bytes() for path in directory.iterdir()}, before)
        self.write_pointer(self.pointer(memory_mb=32768))
        vmx = directory / "EVE-NG-Lab02.vmx"
        vmx.write_text(vmx.read_text().replace('numvcpus = "12"', 'numvcpus = "8"'))
        self.assertNotEqual(self.invoke(check_vmx=True).returncode, 0)

    def test_actual_recovered_display_label_is_accepted_but_foreign_label_is_not(self):
        directory = self.recovered_files()
        self.write_pointer(self.pointer())
        vmx = directory / "EVE-NG-Lab02.vmx"
        original = vmx.read_text()
        vmx.write_text(original.replace('displayName = "EVE-NG-Lab02"',
                                        'displayName = "EVE-NG-Lab02 (recovered)"'))
        accepted = self.invoke(check_vmx=True)
        self.assertEqual(accepted.returncode, 0, accepted.stdout + accepted.stderr)
        vmx.write_text(original.replace('displayName = "EVE-NG-Lab02"',
                                        'displayName = "Foreign-VM"'))
        rejected = self.invoke(check_vmx=True)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("displayName", rejected.stderr)

    def test_reparse_selected_directory_is_rejected_before_following_external_files(self):
        self.write_pointer(self.pointer())
        try:
            result = self.invoke(junction_name=RECOVERED)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("reparse point", result.stderr)
        finally:
            junction = self.root / RECOVERED
            if junction.exists():
                junction.rmdir()  # Remove only the test junction, never its target tree.

    def test_reparse_pointer_is_rejected(self):
        try:
            result = self.invoke(junction_name="active-vm.json")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("reparse point", result.stderr)
        finally:
            junction = self.root / "active-vm.json"
            if junction.exists():
                junction.rmdir()


if __name__ == "__main__":
    unittest.main()
