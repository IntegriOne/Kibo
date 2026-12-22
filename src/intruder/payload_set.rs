//! Payload set container pairing one generator with a `PayloadProcessor` (from `intruder.PayloadSet`).

use crate::intruder::{
    bit_flipper_generator::BitFlipperGenerator, brute_forcer_generator::BruteForcerGenerator,
    case_substitution_generator::CaseSubstitutionGenerator,
    character_blocks_generator::CharacterBlocksGenerator,
    character_frobber_generator::CharacterFrobberGenerator,
    character_substitution_generator::CharacterSubstitutionGenerator,
    custom_iterator_generator::CustomIteratorGenerator, dates_generator::DatesGenerator,
    null_payloads_generator::NullPayloadsGenerator, numbers_generator::NumbersGenerator,
    payload_generator::PayloadGenerator, payload_processor::PayloadProcessor,
    runtime_file_generator::RuntimeFileGenerator, simple_list_generator::SimpleListGenerator,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// One Intruder payload set: the selected generator and its processing chain.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PayloadSet {
    pub simple: SimpleListGenerator,
    pub runtime_file: RuntimeFileGenerator,
    pub numbers: NumbersGenerator,
    pub dates: DatesGenerator,
    pub brute_forcer: BruteForcerGenerator,
    pub null_payloads: NullPayloadsGenerator,
    pub character_substitution: CharacterSubstitutionGenerator,
    pub case_substitution: CaseSubstitutionGenerator,
    pub custom_iterator: CustomIteratorGenerator,
    pub character_blocks: CharacterBlocksGenerator,
    pub character_frobber: CharacterFrobberGenerator,
    pub bit_flipper: BitFlipperGenerator,
    pub selected: usize,
    pub processor: PayloadProcessor,
}

impl PayloadSet {
    /// A fresh set on the simple list generator.
    pub fn new() -> Self {
        Self::default()
    }

    /// The twelve generator types in the order the payload-type combo shows them.
    pub const LABELS: [&'static str; 12] = [
        "Simple list",
        "Runtime file",
        "Numbers",
        "Dates",
        "Brute forcer",
        "Null payloads",
        "Character substitution",
        "Case substitution",
        "Custom iterator",
        "Character blocks",
        "Character frobber",
        "Bit flipper",
    ];

    fn generator(&self, index: usize) -> &dyn PayloadGenerator {
        match index {
            0 => &self.simple,
            1 => &self.runtime_file,
            2 => &self.numbers,
            3 => &self.dates,
            4 => &self.brute_forcer,
            5 => &self.null_payloads,
            6 => &self.character_substitution,
            7 => &self.case_substitution,
            8 => &self.custom_iterator,
            9 => &self.character_blocks,
            10 => &self.character_frobber,
            _ => &self.bit_flipper,
        }
    }

    fn generator_mut(&mut self, index: usize) -> &mut dyn PayloadGenerator {
        match index {
            0 => &mut self.simple,
            1 => &mut self.runtime_file,
            2 => &mut self.numbers,
            3 => &mut self.dates,
            4 => &mut self.brute_forcer,
            5 => &mut self.null_payloads,
            6 => &mut self.character_substitution,
            7 => &mut self.case_substitution,
            8 => &mut self.custom_iterator,
            9 => &mut self.character_blocks,
            10 => &mut self.character_frobber,
            _ => &mut self.bit_flipper,
        }
    }

    pub fn current(&self) -> &dyn PayloadGenerator {
        self.generator(self.selected.min(11))
    }

    pub fn current_mut(&mut self) -> &mut dyn PayloadGenerator {
        let index = self.selected.min(11);
        self.generator_mut(index)
    }

    pub fn set_base(&mut self, base: Vec<String>) {
        for index in 0..12 {
            self.generator_mut(index).set_base(base.clone());
        }
    }

    pub fn count(&self) -> Option<usize> {
        self.current().count()
    }

    pub fn uses_base(&self) -> bool {
        self.processor.uses_base()
    }

    /// Returns `true` if at least one generated payload survives processing,
    /// without materializing the full payload list when no `Skip` rule can drop entries.
    pub fn has_any(&self, base: &str) -> bool {
        let generator = self.current();
        let has_skip = self
            .processor
            .rules
            .iter()
            .any(|r| r.enabled && r.kind == crate::intruder::payload_processor::RuleKind::Skip);
        if !has_skip && let Some(count) = generator.count() {
            return count > 0;
        }
        generator
            .generate()
            .into_iter()
            .any(|raw| self.processor.process(&raw, base).is_some())
    }

    /// The processed payloads for a position whose own value in the request is `base`.
    pub fn payloads(&self, base: &str) -> Vec<String> {
        self.current()
            .generate()
            .into_iter()
            .filter_map(|raw| self.processor.process(&raw, base))
            .collect()
    }

    /// Materialises processed payloads and records `sent -> pre-encoded` mapping for payload grep.
    pub fn payloads_with_originals(&self, base: &str) -> (Vec<String>, HashMap<String, String>) {
        let generated = self.current().generate();
        let mut out = Vec::with_capacity(generated.len());
        let mut originals = HashMap::new();
        for raw in generated {
            let Some(plain) = self.processor.process_plain(&raw, base) else {
                continue;
            };
            let encoded = if self.processor.encode_enabled {
                crate::intruder::payload_processor::url_encode_chars(
                    &plain,
                    &self.processor.url_chars,
                )
            } else {
                plain.clone()
            };
            if encoded != plain {
                originals.entry(encoded.clone()).or_insert(plain);
            }
            out.push(encoded);
        }
        (out, originals)
    }
}
