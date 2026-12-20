//! Rustc diagnostic emission for interpreted workspace findings.

use rustc_errors::{Diag, DiagInner, EmissionGuarantee, Level, MultiSpan, Style};
use rustc_middle::ty::TyCtxt;
use sniff_test_core::config::LintLevel;

use super::findings::{DiagnosticMessage, FindingDiagnostic};

pub fn emit_finding_diagnostic(
    tcx: TyCtxt<'_>,
    level: LintLevel,
    lint_code: &str,
    diagnostic: FindingDiagnostic,
    show_lint_code: bool,
    trace_id: Option<&str>,
) {
    let message = if show_lint_code {
        lint_coded_message(lint_code, &diagnostic.message)
    } else {
        diagnostic.message
    };
    let message = match trace_id {
        Some(id) => format!("[{id}] {message}"),
        None => message,
    };
    let spans = diagnostic.span.map(|primary| {
        let mut spans = MultiSpan::from_span(primary);
        if let Some(second) = diagnostic.second_primary_span {
            spans.push_primary_span(second);
        }
        spans
    });
    match (level, spans) {
        (LintLevel::Allow, _) => {}
        (LintLevel::Warn, Some(span)) => {
            let mut emitted = tcx.dcx().struct_span_warn(span, message);
            decorate(&mut emitted, lint_code, diagnostic.messages);
            emitted.emit();
        }
        (LintLevel::Warn, None) => {
            let mut emitted = tcx.dcx().struct_warn(message);
            decorate(&mut emitted, lint_code, diagnostic.messages);
            emitted.emit();
        }
        (LintLevel::Deny, Some(span)) => {
            let mut emitted = tcx.dcx().struct_span_err(span, message);
            decorate(&mut emitted, lint_code, diagnostic.messages);
            let _ = emitted.emit();
        }
        (LintLevel::Deny, None) => {
            let mut emitted = tcx.dcx().struct_err(message);
            decorate(&mut emitted, lint_code, diagnostic.messages);
            let _ = emitted.emit();
        }
    }
}

/// `FailureNote` is the one rustc diagnostic level that omits the trailing
/// blank separator. Supply the ordinary note label and style explicitly so a
/// footer keeps rustc's green `note:` presentation without an empty line.
pub fn emit_footer_note(tcx: TyCtxt<'_>, message: &str) {
    tcx.dcx().emit_diagnostic(DiagInner::new_with_messages(
        Level::FailureNote,
        vec![
            ("note".into(), Style::Level(Level::Note)),
            ((": ".to_owned() + message).into(), Style::NoStyle),
        ],
    ));
}

fn lint_coded_message(lint_code: &str, message: &str) -> String {
    format!("[{lint_code}] {message}")
}

fn decorate<G: EmissionGuarantee>(
    diagnostic: &mut Diag<'_, G>,
    lint_code: &str,
    messages: Vec<DiagnosticMessage>,
) {
    diagnostic.is_lint(lint_code.to_owned(), false);
    let alternative_count = messages
        .iter()
        .filter(|message| {
            matches!(
                message,
                DiagnosticMessage::AlternativeHelp(_)
                    | DiagnosticMessage::SpanAlternativeHelp(_, _)
            )
        })
        .count();
    let mut alternative_index = 0;
    for message in messages {
        match message {
            DiagnosticMessage::Note(note) => {
                diagnostic.note(note);
            }
            DiagnosticMessage::SpanNote(span, note) => {
                diagnostic.span_note(span, note);
            }
            DiagnosticMessage::SpanLabel(span, label) => {
                diagnostic.span_label(span, label);
            }
            DiagnosticMessage::SpanHelp(span, help) => {
                diagnostic.span_help(span, help);
            }
            DiagnosticMessage::Help(help) => {
                diagnostic.help(help);
            }
            DiagnosticMessage::AlternativeHelp(help) => {
                alternative_index += 1;
                diagnostic.help(alternative_help(help, alternative_count, alternative_index));
            }
            DiagnosticMessage::SpanAlternativeHelp(span, help) => {
                alternative_index += 1;
                diagnostic.span_help(
                    span,
                    alternative_help(help, alternative_count, alternative_index),
                );
            }
        }
    }
}

fn alternative_help(help: String, alternative_count: usize, alternative_index: usize) -> String {
    if alternative_count > 1 {
        format!("[option {alternative_index}] {help}")
    } else {
        help
    }
}
