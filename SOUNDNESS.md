# Known soundness gaps

sniff-test aims to prove the absence of reachable panics and unjustified
unsafe operations. The gaps below are places where the analysis knowingly
under-approximates (can miss real problems) or leans on assumptions. Each
entry states the mechanism, when it bites, and its current status.

## Deliberate under-approximation

### Trait declaration contracts summarize unresolved dispatch

When rustc resolves a concrete trait implementation, sniff-test traces that
implementation and uses its contract for each effect domain, falling back to
the corresponding trait declaration contract when the implementation has no
contract in that domain. When the implementation remains unresolved, an
available trait declaration contract is the only caller-visible summary for
that domain; the unknown implementation is not attributed or traced. If the
declaration has no contract in that domain, the call remains an unresolved
coverage gap. Nothing verifies that every implementation obeys the declaration
contract, so an implementation that has stronger effects than the trait
promises can still escape through a documented-looking boundary.

### Safety precondition asserts are not panic evidence

Inside an unsafe function with an effective `# Safety` contract, compiler
assertions for null-pointer dereference, misaligned-pointer dereference, and
invalid-enum construction are excluded from panic findings. The caller-facing
safety obligation comes from the function contract and is enforced at call
sites; the assertions themselves are not safety-operation findings. Every other
compiler assertion—including bounds, arithmetic, and coroutine-resume
checks—remains panic evidence, as do configured panic sinks.

### Ignored panic macro paths are branch-local

`[panic].ignored-namespaces` also matches macro definition paths recorded in
panic-source and invocation provenance. A matching expansion terminates only
that panic branch, including documented panic obligations introduced by a
helper call inside the expansion. It does not hide unrelated panics in the
containing function and it has no effect on safety analysis. The built-in panic
ignore for `core::ub_checks::assert_unsafe_precondition` uses this same rule; an
explicit `ignored-namespaces` list replaces the built-in list, and `[]` disables
it.

### Ignored safety macro paths are branch-local

`[safety].ignored-namespaces` also matches macro definition paths recorded in
safety-source and invocation provenance. A matching expansion terminates only
that safety branch, including documented safety obligations introduced by a
helper call inside the expansion. It does not hide unrelated safety behavior in
the containing function and has no effect on panic analysis.

### Trusted boundary documentation is assumed complete

`[panic].trusted-boundary-namespaces` and
`[safety].trusted-boundary-namespaces` make matching implementations opaque in
their respective domains. PanicEffect or SafetyEffect sources owned by the
implementation do not escape, and same-domain CommentEffect contracts reached
only through its internal calls stop there as well. The matched API's own
`# Panics` or `# Safety` contract remains visible to a non-trusted caller. In
the panic domain, an undocumented matching API is trusted as having no
caller-visible panic behavior. In the safety domain, missing `# Safety`
documentation means only that no documentation-derived CommentEffect
obligations are exposed; an unsafe signature still makes a direct invocation
written outside the boundary a SafetyEffect source, so it still needs a local
`// SAFETY:` justification. This does not suppress `missing-safety-docs` on an
exported unsafe function selected as a report root. An incomplete external
contract can therefore hide real behavior. The default configuration
configures `core`, `alloc`, and `std` as trusted boundaries in both domains;
users can override the list in `sniff-test.toml`, for example with `[]`, to
audit those internals. Direct calls to their APIs still expose documented panic and
safety obligations as described above. Use narrow audited patterns and contract
override files when source documentation is missing. Source-located overrides
match extraction-time crate/version, package-relative path, source hash, and
definition-start metadata. They take precedence over namespace overrides.
Inactive crate/version/path selectors have no effect; once a selected source
path is present, missing or ambiguous definitions and overlapping selectors
fail closed. Available dependency sources must match their cached source hash
before their definition locations are used. Source paths follow physical
package containment, including when a source path uses symlinks.

Source-selector entries starting with a registered justification header inject
explicit audit claims at matching call/effect start lines. They use the same
requirement matching and marker-ambiguity checks as source comments. Their
crate/version ownership is preserved independently of source-file identity;
consumer instantiations use the definition's owning crate. Selected sources must
be available and content-verified before line ranges are interpreted. Unused
markers do not force extraction of unselected bodies or effects. These claims
are trusted user policy and can hide real effects when incorrect. They modify
only the composed interpretation facts, never reusable artifact caches.

### Build scripts and proc macros are skipped

Units whose crate name is Cargo's `build_script_build` and units whose crate
type is `proc-macro` are skipped. Proc-macro externs are also excluded from the
consumer's runtime artifact graph; target code generated by a proc macro is
still analyzed as part of the consuming crate. Both kinds of tool code run at
build time on the developer machine, where panics fail builds loudly on their
own. Holding them to target-code reporting policy would deny the ordinary
panic-on-error idiom.

## Analysis limits

### MIR availability bounds external descent

The frontend enables MIR encoding for driver-built units. When rustc exposes
dependency MIR to a consuming unit, that unit can record an
exact-instantiation overlay for dispatch selected by consumer-local types. The
defining artifact cache supplies the generic body and source-level THIR facts.

`core`, `alloc`, and `std` are not driver-built, have no defining artifact
cache, and are not managed by the composed lookup. If one of their bodies is
unavailable, traversal stops without an incomplete-analysis finding. Contracts,
panic-sink, trusted-boundary, ignored-namespace, and unsafe-call signature
policies still apply at the entering edge. When rustc exposes MIR for an exact
sysroot instantiation, panic analysis can traverse its calls and compiler
assertions. Safety analysis cannot recover that definition's THIR
unsafe-operation or unsafe-scope facts; the overlay only relays calls back into
managed bodies. Broad trusted globs assume complete documentation and can hide
undocumented effects.

### Workspace propagation reaches a fixed point

Propagation tracks each effect source, report root, and remaining obligations.
It revisits a function when the effect state or a surviving diagnostic endpoint
changes. Recursive calls terminate when they stop contributing new states.

### Missing managed bodies are incomplete analysis

Failure to produce, validate, or persist required artifact facts is a tool error.
During interpretation, an absent reached body emits an incomplete finding only
when its stable crate ID is owned by the local facts or a loaded artifact.
`[panic.coverage].analysis-incomplete` controls panic missing-body, trace-depth,
and state-budget findings; `[safety.coverage].analysis-incomplete` controls the
corresponding safety findings.
Unmanaged compiler-crate bodies have the behavior described above.

### Unresolved callable targets remain unknown

Callable targets are never inferred by globally joining values with the same
erased type. A compiler-resolved implementation is traced directly. An
unresolved generic or dyn call uses an available trait declaration contract as
its API summary; without one, it remains a coverage gap. An unresolved
function-pointer call always remains a coverage gap because it has no
declaration fallback. Creating another trait object or function pointer
elsewhere in the analyzed graph cannot add a candidate target to the call. This
avoids cross-root false positives, but can miss effects hidden behind a contract
summary or an allowed unresolved-target finding.

### Marker suppression is source-anchored

`// PANIC:` and `// SAFETY:` markers are matched against compiler spans according
to `marker-probing` under `[analysis]`. Its default,
`macro-definition-first`, checks the macro definition first, then expansion
callsites outward, then the final source callsite. At each provenance location,
lookup is deliberately bounded: a marker attached to the effect/callee line
wins; otherwise the marker immediately preceding the containing statement-like
unit is considered; lookup then stops. It never climbs through enclosing blocks
or unrelated statements. Explicit unsafe-scope markers are associated through
SafetyEffect's compiler-derived effect groups rather than generic AST ascent.
Requirement names are normalized; duplicates produce
`ambiguous-panic-requirement` or `ambiguous-safety-requirement`, both denied by
default through `[panic.lints].ambiguous-requirement` and
`[safety.lints].ambiguous-requirement`, respectively.

## Toolchain-pinned assumptions

### The unsafe-operation set mirrors rustc's checker

`crates/sniff-test/src/compiler/safety.rs` ports rustc's
`check_unsafety.rs` arm for arm; the pinned toolchain in
`rust-toolchain.toml` is the source of truth. On toolchain bumps, diff the
port against rustc's file — a new `UnsafeOpKind` variant means a new
detection arm and a fixture. The `unsafe_ops` fixture covers the stable op
kinds, and `target_feature_call_safety` covers caller-relative
`#[target_feature]` calls, including a nested inline closure. Layout-constrained
types, `unsafe_fields`, and `unsafe_binders` are ported but have no fixture
canaries yet (nightly-feature crates).

The port is intentionally applied only to runtime function-like bodies.
Direct unsafe-operation discovery skips standalone const/static initializers
and inline const bodies. Calls in inline and anonymous const bodies participate
in ordinary effect and obligation propagation.

### Rustflags composition masks config-file target flags

The frontend owns `CARGO_ENCODED_RUSTFLAGS`, folding in the user's env
rustflags and best-effort `build.rustflags` from config files. Config-file
`target.<triple>.rustflags` / `target.<cfg>.rustflags` entries are not
recovered and do not apply to the analysis build, which can make the analyzed
cfg set differ from the shipped build's.

### Artifact facts validity rides on rustc identity

Persisted artifact facts is addressed by rustc's stable crate ID plus strict
version hash (SVH). The cache envelope validates its tool and rustc versions,
exact artifact identity, stable function identities, dependency artifact
identities, and source-range structure. A behavior-changing replacement of a
fixed-name rlib has a different SVH and therefore selects a different cache
path; transitive edges likewise name the exact rustc artifact selected by their
parent. Multiple SVHs for the same stable crate ID may remain cached across
builds, but one composed rustc graph rejects that ambiguous combination.

Ordinary `// PANIC:` and `// SAFETY:` comments are deliberately outside rustc's
SVH even though they contribute marker facts to sniff-test facts. Before
interpretation, sniff-test verifies every marker-bearing source file whose
recorded path still exists against the content hash stored in its sidecar and
rejects a mismatch or reload failure. If that path is absent, the marker facts
remain trusted as part of the exact artifact sidecar. This relies on loadable
artifacts and their sidecars being produced together by the sniff-test driver;
replacing an artifact outside the driver while hiding its source is outside the
validation model.

The workspace's compiler profile is not compared with dependency fingerprints:
Cargo package-profile overrides may compile them differently. The dependency's
own compiler settings contribute to its rustc identity.
Lint levels, report roots, and other interpretation-only policy deliberately do
not invalidate persisted artifact facts; the workspace reinterprets the same facts
under the active configuration. Sharing a cache with a modified toolchain that
misreports the same version and produces colliding rustc identities remains
outside this validation model.

Local in-memory facts and loaded artifact facts are composed into one lookup and
interpreted together. Findings carry no cache provenance, and the active
configuration resolves severity from `FindingKind`; equivalent facts therefore
produce the same human diagnostics and JSON policy regardless of where their
body was loaded. Source availability can still determine whether a diagnostic
has a verified span, as described below.

### Cached source spans require the original source

Artifact facts stores stable source-file identity, filename, exact content hash,
normalized byte length, and file-relative byte ranges. A workspace loads the
recorded file into rustc's active source map and uses its span only when every
value matches. Apart from the pre-interpretation marker check above, missing,
edited, remapped-to-a-different-identity, or malformed source degrades to an
unspanned diagnostic. This preserves diagnostic honesty but loses the source
snippet and precise location.
