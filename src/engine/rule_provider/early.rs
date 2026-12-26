//! Restricted provider lookup for intercepted DNS questions and TCP SYNs.
use super::{CompiledSet, HeadlessRule, RuleMatchInput, RuleProviderManager};

impl CompiledSet {
    // Called before publication, including refreshes. Keep the early path
    // independent of the number of conditions in a compressed domain/IP set.
    pub(super) fn supports_pre_matching(&self) -> bool {
        let index = &self.index;
        index.rejected.is_empty()
            && index.asn.numbers.is_empty()
            && index.regexes.is_empty()
            && !index.wants_process
            && !self.rules.wants_process
            && index
                .classical
                .iter()
                .chain(self.rules.rules())
                .all(HeadlessRule::supports_pre_matching)
    }

    fn pre_matches(&self, input: &RuleMatchInput<'_>) -> Option<bool> {
        let index = &self.index;
        if index.matches_indexed(input) {
            return Some(true);
        }
        let mut unknown = (input.domain.is_none()
            && (!index.domains.is_empty()
                || !index.domain_wildcards.is_empty()
                || !index.keywords.is_empty()))
            || (input.dst_ip.is_none()
                && (!index.dst.is_empty() || !index.dst_no_resolve.is_empty()))
            || (input.src_ip.is_none() && !index.src.is_empty());
        let query = input.ruleset_input();
        for rule in index.classical.iter().chain(self.rules.rules()) {
            match rule.pre_matches(&query) {
                Some(true) => return Some(true),
                None => unknown = true,
                Some(false) => (),
            }
        }
        (!unknown).then_some(false)
    }
}

impl RuleProviderManager {
    pub(in crate::engine) fn pre_matches(
        &self,
        name: &str,
        input: &RuleMatchInput<'_>,
    ) -> Option<bool> {
        let providers = self.providers.read();
        let provider = providers.entries.get(name).filter(|p| p.pre_matching)?;
        provider.set.read().pre_matches(input)
    }
}
