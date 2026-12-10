fmt:
    cargo fmt --check

unit:
    cargo test -q --workspace

bless *case:
    cargo bless {{case}}

cli:
    cargo test -p sniff-test --test cli

clippy:
    cargo clippy -q --workspace --all-targets -- -D warnings -D clippy::pedantic

check: fmt unit clippy
