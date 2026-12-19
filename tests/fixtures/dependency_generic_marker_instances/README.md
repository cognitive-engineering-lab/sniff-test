A source-located `PANIC:` override justifies the one call to `checked` in `marker_instances_dep::generic<T>`.
The root crate and `dep/left` each instantiate `generic::<u8>`, so each artifact extracts its own copy of
that call. `through_two_crates` reaches both copies and should report nothing: it is one source
call.

The extra call in `through_two_crates` makes the artifact-local `CallSiteId` values differ.
Marker grouping must recognize the shared source location across artifacts. Keep the override
in `overrides.toml` because an inline comment bypasses the regression.

The same callers instantiate a generic function with an assertion and a loop.
The assertion has an artifact-local effect group. The loop's implicit calls to
`into_iter` and `next` can share a span, even when the compiler assigns them
separate call sites in the defining crate.
