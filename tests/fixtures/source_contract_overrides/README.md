# Source-located contract overrides

The selectors in this fixture identify a Rust crate, an exact Cargo package
version, and a package-relative source path with an inclusive range of definition
start lines. Keep the selectors in sync when moving the selected definitions.

| Configuration | Expected behavior |
| --- | --- |
| `sniff-test.toml` | The selected local function and dependency function receive panic contracts. The same dependency at another version (`dep/dependency-v2`, 2.0.0) keeps its concrete panic. A bodyless trait method also receives its contract. The adjacent function retains its concrete panic. The source selector replaces the conflicting namespace override. |
| `justified/sniff-test.toml` | Complete named `PANIC` justifications discharge local, dependency, and trait-method obligations. No findings remain. |
| `generic_effects/sniff-test.toml` | Source selectors supply safety, allocation, and file contracts. Each missing requirement is reported; the fully justified callers remain quiet. Run with `--effect safety --effect allocation --effect file`. |
| `inactive/sniff-test.toml` | Selectors for another version, an unloaded source path, or an unloaded crate remain inactive. The namespace fallback remains active. |
| `reject-missing.toml` | A line window with no definition start fails closed. |
| `reject-ambiguous.toml` | A line window containing two definition starts fails closed and names both. |
| `reject-overlap.toml` | Two selectors whose windows contain the same definition fail closed. |

Regenerate the diagnostics for a named case from the repository root:

```sh
cargo bless source_contract_overrides
```

The `reject-*.toml` manifests are not blessed because analysis aborts; CLI
regressions check their errors. They also reject a loaded source file whose
selected function no longer exists, and a marker-free dependency cache whose
source hash no longer matches the available file:

```sh
cargo test -p sniff-test --test cli source_override
```
