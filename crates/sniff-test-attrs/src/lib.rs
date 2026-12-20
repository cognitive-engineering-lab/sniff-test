//! Choose where [sniff-test](https://github.com/cognitive-engineering-lab/sniff-test)
//! starts effect tracking for your Rust project.
//!
//! Run `cargo add sniff-test-attrs` to use these attributes with `cargo sniff-test`.
//!
//! `#[sniff_test::panic]` is shorthand for `#[sniff_test::warn(panic)]`.
//!
//! ```rust
//! #[sniff_test::panic]
//! pub fn first(values: &[u8]) -> u8 {
//!     values[0]
//! }
//! ```
//!
//! Deny both `panic` and `safety` effects in a module.
//!
//! ```rust
//! #[sniff_test::deny(panic, safety)]
//! pub mod parser {
//!     pub fn parse(input: &str) -> Option<u16> {
//!         input.parse().ok()
//!     }
//! }
//! ```

use proc_macro::{Delimiter, Group, Ident, Span, TokenStream, TokenTree};

fn analyzing() -> bool {
    std::env::current_exe().is_ok_and(|path| {
        path.file_stem()
            .is_some_and(|name| name == "sniff-test-driver")
    })
}

fn lint(level: &str, effects: TokenStream, item: TokenStream) -> TokenStream {
    let mut names = TokenStream::new();
    let mut expect_name = true;
    for token in effects {
        match &token {
            TokenTree::Ident(_) if expect_name => {
                names.extend(spanned("sniff_test::", token.span()));
            }
            TokenTree::Punct(p) if !expect_name && p.as_char() == ',' => {}
            _ => return error("expected comma-separated effect names", token.span()),
        }
        names.extend([token]);
        expect_name = !expect_name;
    }
    if names.is_empty() {
        return error("expected at least one effect name", Span::call_site());
    }

    let attr = TokenStream::from_iter([
        TokenTree::Ident(Ident::new(level, Span::call_site())),
        TokenTree::Group(Group::new(Delimiter::Parenthesis, names)),
    ]);
    let mut output = "#".parse::<TokenStream>().unwrap();
    output.extend([TokenTree::Group(Group::new(Delimiter::Bracket, attr))]);
    output.extend(item);
    output
}

fn error(message: &str, span: Span) -> TokenStream {
    spanned(&format!("compile_error!({message:?});"), span)
}

fn spanned(source: &str, span: Span) -> TokenStream {
    source
        .parse::<TokenStream>()
        .unwrap()
        .into_iter()
        .map(|mut token| {
            token.set_span(span);
            token
        })
        .collect()
}

macro_rules! levels {
    ($($level:ident),*) => {$(
        #[proc_macro_attribute]
        pub fn $level(args: TokenStream, item: TokenStream) -> TokenStream {
            if !analyzing() {
                return item;
            }
            lint(stringify!($level), args, item)
        }
    )*};
}

levels!(allow, warn, deny, forbid, expect);

macro_rules! effects {
    ($($effect:ident),*) => {$(
        #[doc = concat!("Shorthand for `#[sniff_test::warn(", stringify!($effect), ")]`.")]
        #[proc_macro_attribute]
        pub fn $effect(args: TokenStream, item: TokenStream) -> TokenStream {
            if !args.is_empty() {
                return error("expected no arguments", Span::call_site());
            }
            warn(spanned(stringify!($effect), Span::call_site()), item)
        }
    )*};
}

effects!(panic, safety, allocation, file);
