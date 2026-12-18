# Sniff-test: find Rust code with unexpected effects

Sniff-test is a call-graph linter focused on effects, such as panics and allocations. It helps you (a) find unexpected effects reachable from your code, and (b) enforce Rust's documentation conventions around effects. For example, say you're maintaining a library like this:

```rust
pub fn entry_point(flag: bool) {
    if flag {
        sneaky_panic();
    }
}

fn sneaky_panic() {
    panic!("Whoops!");
}
```

Clippy won't raise any warnings about this code. But if you run `cargo sniff-test`, you'll get warnings that look like this:

<img width="700"  src="https://github.com/user-attachments/assets/0f5edcc6-2a91-49e9-8bf1-663ed580bc6a" />

You can then edit your code to document the panic, like this:

```rust
/// # Panics
/// Panics if `flag` is true.
pub fn entry_point(flag: bool) { /* ... */ }
```

Sniff-test can do this analysis for panics, undefined behavior, allocations, and file effects. Sniff-test is an experimental tool being actively built by the [Cognitive Engineering Lab].

## Installation

Sniff-test is a Rustc/Cargo plugin, so it only runs on a specific nightly. You can install it using this command:

```sh
rustup toolchain install nightly-2026-05-01 && \
  cargo +nightly-2026-05-01 install \
    --git https://github.com/cognitive-engineering-lab/sniff-test.git \
    --branch main sniff-test
```

## Usage

### Basic usage

From the root of your Rust project, run:

```sh
cargo sniff-test
```

To work with sniff-test, you will use _obligations_ and _justifications_. An obligation is a doc-comment describing an effect in a function, such as the `# Panics` comment on `entry_point`. A justification is a plain comment describing why an effect _won't_ happen. For example, in the code below, the call to `entry_point(false)` will never panic because the obligation is satisfied. This fact is documented as a `// PANIC: ...` comment.

```rust
/// # Panics
/// Panics if `flag` is true.
pub fn entry_point(flag: bool) { /* ... */ }

pub fn another_fn() {
    // PANIC: flag is false.
    entry_point(false);
}
```

### Structured comments

If a function has multiple preconditions for an effect, sniff-test can check that each precondition is justified. For example, if you write a structured obligation:

```rust
/// # Panics
/// - flag: panics if `flag` is true.
/// - n: panics if `n` == 0
pub fn entry_point(flag: bool, n: usize) { /* ... */ }

pub fn another_fn() {
    // PANIC: flag is false.
    entry_point(false, 1);
} 
```

Then sniff-test will raise a warning:

<img width="700" src="https://github.com/user-attachments/assets/30f04931-498a-4576-85c8-2d1115ac21b2" />

Which is eliminated by writing a structured justification:

```rust
pub fn another_fn() {
    // PANIC: 
    // - flag: flag is false.
    // - n: n > 0
    entry_point(false, 1);
}
```

### Entry points

Sniff-test constructs call graphs rooted as _entry points_ in your codebase. By default, this is either `main` (for binaries) or every public function (for libraries). It can be useful to restrict the set of entry points to a handful of annotated functions. This can either be (a) when you aren't trying to be strict about documentation conventions, or (b) when you are trying to limit the number of diagnostics for [triage](#triage). You can do this with the `sniff-test-attrs` crate. First, add it:

```
cargo add sniff-test-attrs
```

Then use it similar to the [`#[warn]`][rust-warn] attribute:

```rust
use sniff_test_attrs as sniff_test;

#[sniff_test::warn(alloc)]
pub fn entry_point() {
  vec![1, 2, 3];
}

pub fn another_fn() {
  vec![1, 2, 3];
}
```


### Overrides

Sometimes you will want to attach obligations and justifications to your dependencies, without modifying their source code. Sniff-test provides an _overrides_ mechanism in its configuration format. For example, say that you have this dependency at version 0.1.0:

```rust
// dep/src/lib.rs
pub fn entry_point(flag: bool) {
    if flag {
        sneaky_panic();
    }        
}

pub fn another_fn() {
    entry_point(false);
}

fn sneaky_panic() {
    panic!("Whoops!");
}
```

Then you can attach the `entry_point` obligation and `another_fn` justification by writing a `sniff-test.toml` like this:

```toml
# sniff-test.toml
[contracts.overrides.crates."dep"."0.1.0"]
"entry_point" = """
# Panics
- flag: panics if `flag` is true.
- n: panics if `n` == 0
"""
"src/lib.rs:9" = """
PANIC:
- flag: flag is false.
- n: n > 0
"""
```

Obligations can be attached by the function's name (or path if nested). Justifications must be attached by line number. These overrides are pinned to a specific version of the crate.

Overrides are not a pleasant way to use sniff-test, especially given that they are invalidated on every version bump. Overrides are designed as a temporary location to put annotations until your dependencies can improve their documentation.

## Correctness

One could write an incorrect comment, which sniff-test will accept on its face. So what guarantees exactly does sniff-test provide? Sniff-test attempts to construct a fully correct call graph for your program. If an effect is reachable from your code, sniff-test should find it, with these exceptions:
  - _Correctness limitation:_ sniff-test operates on Rust source code. Effects may be missed due to FFI, such as an effect in an external C library.
  - _Correctness limitation:_ functions which are called indirectly using unsafe code must be handled individually in sniff-test. For example, sniff-test handles `thread::spawn` and `tokio::spawn`, but similar such functions require annotations by hand.
  - _Accuracy limitation:_ when using dynamic dispatch (on trait objects), sniff-test makes a conservative estimate on which types could be involved. Dynamic dispatch can generate impossible edges in the sniff-test call graph.

Sniff-test then analyzes effects in the call-graph. This first requires axioms saying where effects happen, such as `panic!` and div-by-zero cause a panic, or `<File as Write>::write` causes a file effect. Then second, these effects are propagated through the call graph, except where limited by a justification. Sniff-test may therefore miss effects due to incorrect justifications or missing axioms.

## Triage

TODO: section about handling large numbers of diagnostics.

## AI Disclosure

All prose in this repository, including this README, are lovingly human-written. The code is a mixture of AI and human written, always with human review.

[Cognitive Engineering Lab]: https://cel.cs.brown.edu/
[rust-warn]: https://doc.rust-lang.org/std/attribute.warn.html