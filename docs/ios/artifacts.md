# Check multiple iOS acquisitions

Use `mvt-ios check-artifacts` to analyze an extracted, decrypted iOS backup
and a sysdiagnose from the same device in one run. You can also supply either
one alone. Input order and filenames do not matter. MVT recognizes a backup
by its manifest and device information, and a sysdiagnose by its contents
in a directory or gzip-compressed tar archive. Supply at most one acquisition
of each type. Verify that the inputs belong together before interpreting
combined results.

```sh
mvt-ios check-artifacts -i indicators.stix2 -H -o results backup/ diagnostics.tar.gz
```

Choose a new or empty output directory outside the acquisitions. The
`backup/` and `sysdiagnose/` subdirectories contain individual reports and,
with `-H`, hashes. The root contains `artifacts.json` mapping each input to
its output, plus combined timelines, alerts and URLs when available. Events
can occur in both sources. MVT does not deduplicate them.

The built-in sysdiagnose module records device details. Install additional
modules for forensic checks. By default the command combines extraction
results without applying any cross-acquisition detection rules.

## Compare device identifiers

Save the following example as `compare_devices.py`. It compares serial
numbers when both are available, without copying them into the summary.

```python
from mvt.plugin import CorrelationModule
from mvt.ios.modules.backup.backup_info import BackupInfo
from mvt.ios.modules.sysdiagnose.sysdiagnose_info import SysdiagnoseInfo


class CompareDevices(CorrelationModule):
    required_artifacts = ("backup", "sysdiagnose")

    def run(self):
        try:
            backup = self.artifacts["backup"].get_module(BackupInfo).results
            diagnostic = self.artifacts["sysdiagnose"].get_module(SysdiagnoseInfo).results
        except KeyError:
            self.log.warning("Device information was not extracted")
            return
        left = backup.get("Serial Number")
        right = diagnostic.get("SerialNumber")
        if left and right:
            self.results = [{"serial_numbers_match": left == right}]
        else:
            self.log.warning("Cannot compare devices without both serial numbers")
```

```sh
mvt-ios check-artifacts --load-module compare_devices.py -o comparison backup/ diagnostics.tar.gz
```

Use `--list-modules` to inspect eligible modules, `--no-correlate` to run
only extraction, or `--correlation-module CompareDevices` to select a
correlation module and its dependencies. Selection leaves extraction intact.
Correlation modules can also register through `mvt.modules`.

Declare at least two distinct required types. Other inputs are accessible
through `self.artifacts`. Each context resolves module replacements and
offers `iter_results(ModuleClass)` to read individual records, including
streamed `.jsonl` and `.jsonl.gz` files named after the module slug.
Temporary extraction directories are gone by this stage. Validate the
records you use, as a module can run without successfully parsing its input.

## Add an acquisition type

Register an object from your plugin in its `pyproject.toml`.

```toml
[project.entry-points."mvt.ios.artifacts"]
snapshot = "my_plugin.snapshot:provider"
```

In that module, export `provider = ArtifactProvider(detect, SnapshotCommand)`
using `ArtifactProvider` and `Command` from `mvt.plugin`. The detector accepts
a resolved `pathlib.Path` and returns the acquisition path or `None`.
Built-in matches take precedence over plugins. Ambiguous plugin matches and
duplicate type names are rejected. The entry point name is the results
directory and the key used in `required_artifacts`.

The command must accept the standard `Command` arguments for the target,
results, indicators, module options, hashes and custom modules. It can honor
`module_options["compress"]` for streamed output. Commands whose `finish()`
only releases resources can set `finish_on_error = True` to clean up even
if initialization or extraction fails.
