//! Source-local marker injections applied after loading policy-neutral caches.

use std::collections::BTreeMap;

use crate::artifact::{
    AnnotationFact, AnnotationFactKind, AnnotationProbingFact, AnnotationRole,
    AnnotationSatisfactionFact, AnnotationTargetFact, ArtifactFacts, EffectKey, MarkerId,
    SourceFileId, SourceRangeFact,
};
use crate::contracts::SourceContractSelector;
use crate::source_markers::OverrideJustifications;
use crate::source_overrides::{SourceOverrideError, describe_selector};

#[derive(Default)]
pub(crate) struct SourceJustificationOverrides {
    by_crate: BTreeMap<u64, BTreeMap<SourceFileId, Vec<SourceJustification>>>,
}

struct SourceJustification {
    justification_count: usize,
    identity: String,
    range: SourceRangeFact,
    effect: EffectKey,
    satisfactions: Vec<AnnotationSatisfactionFact>,
}

impl SourceJustificationOverrides {
    /// Records one entry's justifications for the selected lines of one crate's source.
    pub(crate) fn insert(
        &mut self,
        owner: u64,
        selector: &SourceContractSelector,
        range: &SourceRangeFact,
        markers: &OverrideJustifications,
    ) -> Result<(), SourceOverrideError> {
        let entries = self
            .by_crate
            .entry(owner)
            .or_default()
            .entry(range.file.clone())
            .or_default();
        for (effect, parsed) in markers {
            if entries.iter().any(|entry| {
                entry.effect == *effect
                    && entry.range.byte_start < range.byte_end
                    && range.byte_start < entry.range.byte_end
            }) {
                return Err(SourceOverrideError::new(format!(
                    "overlapping justification overrides for {} at {}",
                    effect.as_str(),
                    describe_selector(selector)
                )));
            }
            entries.push(SourceJustification {
                justification_count: parsed.justification_count,
                identity: format!(
                    "source-justification|{owner:016x}|{}|{}",
                    describe_selector(selector),
                    effect.as_str()
                ),
                range: range.clone(),
                effect: effect.clone(),
                satisfactions: parsed
                    .satisfactions
                    .iter()
                    .map(|satisfaction| AnnotationSatisfactionFact {
                        requirement: satisfaction.requirement.clone(),
                        reason: satisfaction.reason.clone(),
                        structural_path: satisfaction.path.clone(),
                    })
                    .collect(),
            });
        }
        Ok(())
    }

    /// Looks up each call/effect in the small per-file override index.
    pub(crate) fn apply(&self, artifact: &mut ArtifactFacts) -> Result<(), SourceOverrideError> {
        if self.by_crate.is_empty() {
            return Ok(());
        }
        for body in &mut artifact.functions {
            let owner = body.function.def_path_hash.stable_crate_id();
            if !self.by_crate.contains_key(&owner) {
                continue;
            }
            let mut selected = Vec::new();
            for call in &body.calls {
                for entry in self.for_anchors(
                    owner,
                    call.marker_anchor_ranges
                        .iter()
                        .chain(call.source_range.iter()),
                ) {
                    selected.push((AnnotationTargetFact::Call(call.id), entry));
                }
            }
            for effect in &body.effects {
                for entry in self
                    .for_anchors(
                        owner,
                        effect
                            .marker_anchor_ranges
                            .iter()
                            .chain(effect.source_range.iter()),
                    )
                    .into_iter()
                    .filter(|entry| entry.effect == effect.effect)
                {
                    selected.push((AnnotationTargetFact::Effect(effect.id), entry));
                }
            }
            let next_id = body
                .markers
                .iter()
                .map(|marker| marker.id.index())
                .max()
                .map_or(0, |id| u64::from(id) + 1);
            for (offset, (target, entry)) in selected.into_iter().enumerate() {
                let id =
                    u32::try_from(next_id + u64::try_from(offset).expect("marker index fits u64"))
                        .map_err(|_| {
                            SourceOverrideError::new("too many injected markers in one function")
                        })?;
                let kind =
                    AnnotationFactKind::new(entry.effect.clone(), AnnotationRole::Justification);
                body.unverified_marker_probes
                    .retain(|probe| probe.kind != kind || probe.target != target);
                body.markers.push(AnnotationFact {
                    justification_count: entry.justification_count,
                    id: MarkerId::new(id),
                    identity: entry.identity.clone(),
                    kind,
                    source_range: Some(entry.range.clone()),
                    target,
                    applicable_probing: vec![
                        AnnotationProbingFact::SourceCallsite,
                        AnnotationProbingFact::MacroDefinitionFirst,
                    ],
                    satisfactions: entry.satisfactions.clone(),
                    requirements: Vec::new(),
                });
            }
        }
        Ok(())
    }

    fn at<'a>(
        &'a self,
        owner: u64,
        range: &SourceRangeFact,
    ) -> impl Iterator<Item = &'a SourceJustification> + use<'a> {
        let start = range.byte_start;
        self.by_crate
            .get(&owner)
            .and_then(|files| files.get(&range.file))
            .into_iter()
            .flatten()
            .filter(move |entry| (entry.range.byte_start..entry.range.byte_end).contains(&start))
    }

    /// Keep only the first matching anchor for each effect. A method-specific
    /// override therefore shadows a broader call/statement override locally.
    fn for_anchors<'a>(
        &'a self,
        owner: u64,
        anchors: impl IntoIterator<Item = &'a SourceRangeFact>,
    ) -> Vec<&'a SourceJustification> {
        let mut selected = BTreeMap::new();
        for anchor in anchors {
            for entry in self.at(owner, anchor) {
                selected.entry(&entry.effect).or_insert(entry);
            }
        }
        selected.into_values().collect()
    }
}