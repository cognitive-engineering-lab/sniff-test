//! ```bless
//! case source_justification_chains
//!
//! case source_justification_override_method_lines
//! args --manifest method-lines.toml
//!
//! case source_justification_override_second_link_and_statements
//! args --manifest second-link-and-statements.toml
//!
//! case source_justification_override_shared_receiver_line
//! args --manifest shared-receiver-line.toml
//!
//! case source_justification_override_both_method_lines
//! args --manifest both-method-lines.toml
//!
//! case source_justification_override_method_shadows_receiver
//! args --manifest method-shadows-receiver.toml
//!
//! case source_justification_override_two_headers_cover_shared_receiver
//! args --manifest two-headers-cover-shared-receiver.toml
//!
//! case source_justification_override_three_headers_stay_ambiguous
//! args --manifest three-headers-stay-ambiguous.toml
//! ```
// The override files select source lines in this fixture.
// Keep their ranges in sync when moving code.

pub struct Widget;

impl Widget {
    /// # Panics
    /// The first condition must hold.
    pub fn first(&self) -> &Self {
        self
    }

    /// # Panics
    /// The second condition must hold.
    pub fn second(&self) -> &Self {
        self
    }
}

#[rustfmt::skip]
#[warn(sniff_test::panic)]
pub fn chain(widget: &Widget) {
    widget
        .first()
        .second();
}

#[rustfmt::skip]
#[warn(sniff_test::panic)]
pub fn statement(widget: &Widget) {
    let _result = (
        widget.first(),
    );
}

#[rustfmt::skip]
#[warn(sniff_test::panic)]
pub fn source_link(widget: &Widget) {
    widget
        // PANIC: the first condition has been checked.
        .first()
        .second();
}

#[rustfmt::skip]
#[warn(sniff_test::panic)]
pub fn source_statement(widget: &Widget) {
    // PANIC: both conditions have been checked.
    let _value = widget
        .first()
        .second();
}

#[rustfmt::skip]
#[warn(sniff_test::panic)]
pub fn source_each_link(widget: &Widget) {
    widget
        // PANIC: the first condition has been checked.
        .first()
        // PANIC: the second condition has been checked.
        .second();
}

#[rustfmt::skip]
#[warn(sniff_test::panic)]
pub fn operation(denominator: usize) -> usize {
    let value = (
        12 / denominator,
    );
    value.0
}

#[warn(sniff_test::panic)]
pub fn ordinary_block(widget: &Widget) {
    {
        let _unrelated = 0;
        widget.first();
    }
}
