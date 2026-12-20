pub mod boundaries;
pub mod concrete;
pub mod obligation;
pub mod provenance;
pub mod source_filter;
pub mod visit;

use std::collections::BTreeSet;
use std::marker::PhantomData;

use crate::artifact::EffectKey;
#[cfg(test)]
use crate::artifact::{AnnotationFactKind, AnnotationRole};
use serde::{Deserialize, Serialize};

use crate::config::EffectConfig;

use self::visit::EffectPassRegistry;

/// Minimal stand-ins for the built-in effects, so core's own tests can name
/// an effect without depending on `sniff-test-effects`.
#[cfg(test)]
macro_rules! test_effect {
    ($module:ident, $ty:ident, $name:literal, $obligation:literal, $justification:literal, $enclosing:literal) => {
        pub mod $module {
            pub struct $ty;
            impl super::EffectSpec for $ty {
                const EFFECT_NAME: &'static str = $name;
                const OBLIGATION: &'static str = $obligation;
                const JUSTIFICATION: &'static str = $justification;
                const USES_ENCLOSING_SCOPE_MARKER: bool = $enclosing;

                fn default_config() -> crate::config::EffectConfig {
                    crate::config::EffectConfig::default()
                }

                fn register_passes(_: &mut super::visit::EffectPassRegistry) {}
            }
        }
    };
}

#[cfg(test)]
test_effect!(panic, Panic, "panic", "Panics", "PANIC", false);
#[cfg(test)]
test_effect!(safety, Safety, "safety", "Safety", "SAFETY", true);

#[cfg(test)]
#[must_use]
pub fn selected_effect_objects<'config>(
    selection: &EffectSelection,
    config: &'config crate::config::SniffTestConfig,
) -> Vec<Box<dyn Effect + 'config>> {
    [
        effect::<panic::Panic>(config.effect("panic")),
        effect::<safety::Safety>(config.effect("safety")),
    ]
    .into_iter()
    .filter(|effect| selection.selects(effect.key()))
    .collect()
}

#[cfg(test)]
#[must_use]
pub fn registered_effect_configs() -> std::collections::BTreeMap<String, EffectConfig> {
    [
        ("panic", panic::Panic::default_config()),
        ("safety", safety::Safety::default_config()),
    ]
    .into_iter()
    .map(|(name, config)| (name.to_owned(), config))
    .collect()
}

#[cfg(test)]
#[must_use]
pub fn selected_effects(selection: &EffectSelection) -> Vec<EffectMetadata> {
    selected_effect_objects(selection, &crate::config::test_config())
        .into_iter()
        .map(|effect| effect.metadata().clone())
        .collect()
}

/// Built-in effect definition. Compiler passes only discover concrete seeds;
/// obligation and justification semantics are supplied by shared tracking.
pub trait EffectSpec: 'static {
    const EFFECT_NAME: &'static str;
    const OBLIGATION: &'static str;
    const JUSTIFICATION: &'static str;
    const USES_ENCLOSING_SCOPE_MARKER: bool = false;
    /// Whether a run without `-e` checks this effect at the default roots
    /// when no lint attribute selects roots for this effect.
    const CHECKED_BY_DEFAULT: bool = false;

    fn default_config() -> EffectConfig;
    fn register_passes(registry: &mut EffectPassRegistry);
}

/// Object-safe effect definition with its invocation's read-only configuration.
///
/// Framework code uses this interface after registration so adding an effect
/// does not require another type-directed branch in extraction or reporting.
pub trait Effect: Send + Sync {
    fn metadata(&self) -> &EffectMetadata;
    fn config(&self) -> &EffectConfig;

    fn register_passes(&self, registry: &mut EffectPassRegistry);

    fn checked_by_default(&self) -> bool;

    fn key(&self) -> &EffectKey {
        &self.metadata().key
    }
}

struct EffectAdapter<'config, E: EffectSpec> {
    metadata: EffectMetadata,
    config: &'config EffectConfig,
    marker: PhantomData<fn() -> E>,
}

impl<'config, E: EffectSpec> EffectAdapter<'config, E> {
    fn new(config: &'config EffectConfig) -> Self {
        Self {
            metadata: EffectMetadata::of::<E>(),
            config,
            marker: PhantomData,
        }
    }
}

impl<E: EffectSpec> Effect for EffectAdapter<'_, E> {
    fn metadata(&self) -> &EffectMetadata {
        &self.metadata
    }

    fn config(&self) -> &EffectConfig {
        self.config
    }

    fn register_passes(&self, registry: &mut EffectPassRegistry) {
        E::register_passes(registry);
    }

    fn checked_by_default(&self) -> bool {
        E::CHECKED_BY_DEFAULT
    }
}

#[must_use]
pub fn effect<E: EffectSpec>(config: &EffectConfig) -> Box<dyn Effect + '_> {
    Box::new(EffectAdapter::<E>::new(config))
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EffectMetadata {
    pub key: EffectKey,
    pub obligation: &'static str,
    pub justification: &'static str,
    pub uses_enclosing_scope_marker: bool,
}

impl EffectMetadata {
    #[must_use]
    pub fn of<E: EffectSpec>() -> Self {
        assert!(!E::EFFECT_NAME.is_empty(), "effect name must not be empty");
        assert!(
            !E::OBLIGATION.is_empty(),
            "obligation heading must not be empty"
        );
        assert!(
            !E::JUSTIFICATION.is_empty(),
            "justification marker must not be empty"
        );
        Self {
            key: EffectKey::new(E::EFFECT_NAME),
            obligation: E::OBLIGATION,
            justification: E::JUSTIFICATION,
            uses_enclosing_scope_marker: E::USES_ENCLOSING_SCOPE_MARKER,
        }
    }
}

#[must_use]
#[cfg(test)]
pub fn annotation_kind<E: EffectSpec>(role: AnnotationRole) -> AnnotationFactKind {
    AnnotationFactKind::new(EffectKey::new(E::EFFECT_NAME), role)
}

/// Effects enabled for one sniff-test invocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectSelection {
    /// `None` selects every registered effect.
    #[serde(default)]
    only: Option<BTreeSet<EffectKey>>,
}

impl EffectSelection {
    #[must_use]
    pub const fn all() -> Self {
        Self { only: None }
    }

    #[must_use]
    pub fn only(effects: impl IntoIterator<Item = EffectKey>) -> Self {
        Self {
            only: Some(effects.into_iter().collect()),
        }
    }

    #[must_use]
    pub fn selects(&self, effect: &EffectKey) -> bool {
        self.only
            .as_ref()
            .is_none_or(|selected| selected.contains(effect))
    }
}

impl Default for EffectSelection {
    fn default() -> Self {
        Self::all()
    }
}

/// The effects a user asked one invocation to check.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum EffectRequest {
    /// Without `-e`, check default effects and any additional tagged effects.
    /// Tagged roots replace the default roots only for the effect they select.
    #[default]
    Auto,
    /// `-e` flags in command-line order. Each effect uses its tagged roots,
    /// or the default roots when nothing tags it.
    Explicit(Vec<EffectKey>),
}

impl EffectRequest {
    #[must_use]
    pub fn from_flags(effects: Vec<EffectKey>) -> Self {
        if effects.is_empty() {
            Self::Auto
        } else {
            Self::Explicit(effects)
        }
    }

    /// Whether this request admits `effect`. `Auto` admits every effect;
    /// root selection decides which ones are actually checked.
    #[must_use]
    pub fn admits(&self, effect: &EffectKey) -> bool {
        match self {
            Self::Auto => true,
            Self::Explicit(keys) => keys.contains(effect),
        }
    }

    /// The `-e` flags to repeat in follow-up commands.
    #[must_use]
    pub fn flags(&self) -> &[EffectKey] {
        match self {
            Self::Auto => &[],
            Self::Explicit(keys) => keys,
        }
    }

    /// A stable identifier for build-cache separation. Flag order and
    /// repetition do not change which effects run, so they are ignored.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
        const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

        let Self::Explicit(keys) = self else {
            return String::from("auto");
        };
        let selected = keys.iter().map(EffectKey::as_str).collect::<BTreeSet<_>>();
        let hash = selected.iter().fold(FNV_OFFSET_BASIS, |mut hash, effect| {
            for byte in effect.len().to_le_bytes().iter().chain(effect.as_bytes()) {
                hash = (hash ^ u64::from(*byte)).wrapping_mul(FNV_PRIME);
            }
            hash
        });
        format!("explicit_{hash:016x}")
    }
}
