use std::error::Error;
use std::io::{self, IsTerminal};

use annotate_snippets::{AnnotationKind, Group, Level, Renderer, Snippet};
use sniff_test_core::config::ConfigError;

use super::args::ColorChoice;

pub(super) fn emit(error: &ConfigError, color: ColorChoice) {
    let mut group = Group::with_title(Level::ERROR.primary_title("failed to load configuration"));
    match error {
        ConfigError::Parse {
            path,
            input,
            source,
        }
        | ConfigError::OverrideParse {
            path,
            input,
            source,
        } => {
            if let Some(span) = source.span() {
                let mut lines = source.message().lines();
                group = group.element(
                    Snippet::source(input.as_str())
                        .path(path.to_string_lossy())
                        .annotation(
                            AnnotationKind::Primary
                                .span(span)
                                .label(lines.next().unwrap_or_default()),
                        ),
                );
                for line in lines {
                    group = group.element(Level::NOTE.message(line));
                }
            } else {
                group =
                    group.element(Level::NOTE.message(format!("{error}: {}", source.message())));
            }
        }
        _ => {
            group = group.element(Level::NOTE.message(error.to_string()));
            let mut causes = error.source();
            while let Some(cause) = causes {
                group = group.element(Level::NOTE.message(cause.to_string()));
                causes = cause.source();
            }
        }
    }
    if let Some(help) = error.help() {
        group = group.element(Level::HELP.message(help));
    }
    let styled = match color {
        ColorChoice::Auto => io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none(),
        ColorChoice::Always => true,
        ColorChoice::Never => false,
    };
    let renderer = if styled {
        Renderer::styled()
    } else {
        Renderer::plain()
    };
    eprintln!("{}", renderer.render(&[group]));
}
