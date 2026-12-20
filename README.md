# sniff-test

`sniff-test` is a static effect analyzer for Rust. It traces effects across function calls,
and helps you document caller-visible effects and justify them. 

## Install
```sh
git clone https://github.com/cognitive-engineering-lab/sniff-test.git
cd sniff-test
cargo install --path crates/sniff-test
```

## Use

From the root of your Rust project, run the check:

```sh
cargo sniff-test
```

By default, `sniff-test` checks `panic` and `safety`.
Use `-e` to select a particular effect from: `panic`, `safety`, `allocation`, or `file`.

```sh
cargo sniff-test -e panic
cargo sniff-test -e allocation
```

Pass Cargo arguments after `--`:

```sh
cargo sniff-test -- --all-features
```

Run `cargo sniff-test --help` for options.

### Select Report Roots
A report root is a function where an effect trace starts. The default roots are
publicly exported functions and methods, plus `main` in a binary.

To select specific report roots, add `sniff-test-attrs` to your project.

```sh
cargo add sniff-test-attrs
```

Then annotate the functions you want to check with effect kind and lint level:

```rust
// Shorthand for `#[sniff_test::warn(panic)]`
#[sniff_test::panic]
pub fn foo(n: usize) -> usize {
    42 / n
}

#[sniff_test::deny(panic, safety)]
pub fn first(v: &[usize]) -> usize {
    v[0]
}
```
If there is no attribute selects a root for an effect, `sniff-test` will fallback to the default selection rule.


### Configuration
To change a [default setting](crates/sniff-test-core/default-config.toml), create a
`sniff-test.toml` and set the keys you want to overwrite.
The meta variable `"$default"` can be used to reference the items in the default list.
```toml
[panic]
trusted-boundary-namespaces = ["$default", "tokio"]  # core, alloc, std, tokio
ignored-namespaces = []                              # no ignored namespaces
```

`sniff-test` looks for `sniff-test.toml` from the current directory up to the
workspace root. Pass `--manifest <PATH>` to use a different file.

## Effect Examples 
Use an obligation markdown section to document when callers may observe an effect: 
```rust
/// # Panics
/// Panics if `flag` is false
pub fn boom(flag: bool) {
    assert!(flag);
}
```
Use justification comment to discharge effects:
```rust
// PANIC: `block_size` was checked above and cannot be zero.
let block_cnt = total_size / block_size;

let pointer = &42_usize as *const usize;
// SAFETY: `pointer` comes from a live reference and is properly aligned and non-null.
let value = unsafe { pointer.read() };
```

## Acknowledgments

See [ACKNOWLEDGMENTS.md](ACKNOWLEDGMENTS.md).
