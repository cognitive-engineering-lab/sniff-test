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

From the root of your Rust project, create the default configuration and run
the check:

```sh
cargo sniff-test init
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

## Effect Examples 
Use an obligation markdown section to document when callers may observe an effect: 
```rust
/// # Panics
/// Panics if `flag` is false
pub fn boom(flag: bool) {
    assert!(flag);
}
```

```rust
// PANIC: `block_size` was checked above and cannot be zero.
let block_cnt = total_size / block_size;

let pointer = &42_usize as *const usize;
// SAFETY: `pointer` comes from a live reference and is properly aligned and non-null.
let value = unsafe { pointer.read() };
```

## Acknowledgments

See [ACKNOWLEDGMENTS.md](ACKNOWLEDGMENTS.md).
