//! Named tables share compiled predicates and one lookup budget per flow.
use super::{
    CompiledRule, HashSet, MAX_RULE_DEPTH, MatchContext, RouteDecision, Router, RuleTable, RuleType,
};

pub(super) struct Rematch {
    pub(super) name: Option<Box<str>>,
    pub(super) table: Option<Box<str>>,
}

struct Search<'a, 'b> {
    fuel: u64,
    missed: HashSet<(&'a str, bool)>,
    observer: super::Observer<'b>,
    skipped: bool,
}

impl<'b> Search<'_, 'b> {
    fn new(observer: super::Observer<'b>) -> Self {
        Self {
            fuel: super::wasm::ROUTE_FUEL,
            missed: HashSet::new(),
            observer,
            skipped: false,
        }
    }
}

impl Router {
    /// Re-enter a table only after changing the matching state. A rematch is
    /// a tail jump, while SUB-RULE resumes its caller on a miss. Both share
    /// the original request's DNS answer, WASM fuel and root rule accounting.
    pub(super) fn follow_rules<'a>(
        &self,
        root: &'a RuleTable,
        context: &mut MatchContext<'a>,
        observer: super::Observer<'_>,
        local: bool,
    ) -> Option<RouteDecision> {
        use std::sync::atomic::Ordering;
        let mut search = Search::new(observer);
        let mut table = root;
        let mut table_name = None;
        let mut origin = None;
        let mut visited = Vec::new();
        'restart: loop {
            let mut next = table.cursor(context);
            while let Some(index) = next(context) {
                let Some(matched) =
                    self.select_rule(&table[index], root, context, &mut search, table_name, index)
                else {
                    return Some(RouteDecision::new(
                        "REJECT".into(),
                        origin.or(Some(index)),
                        Some(RuleType::Wasm),
                    ));
                };
                let Some(rule) = matched else { continue };
                let first = *origin.get_or_insert(index);
                if let Some(action) = root.rematches.get(&rule.outbound) {
                    if let Some(name) = action.name.as_deref() {
                        context.rematch_name = (!name.is_empty()).then_some(name);
                    }
                    if let Some(name) = action.table.as_deref() {
                        table = root.named.get(name).unwrap_or(root);
                        table_name = Some(name);
                    }
                    let state = (
                        std::ptr::from_ref(table),
                        context.rematch_name,
                        context.resolved.is_some(),
                    );
                    if visited.len() >= MAX_RULE_DEPTH || visited.contains(&state) {
                        return Some(RouteDecision::new(
                            "REJECT".into(),
                            origin,
                            Some(rule.rule_type),
                        ));
                    }
                    visited.push(state);
                    // A previously missed table can now match REMATCH-NAME.
                    search.missed.clear();
                    continue 'restart;
                }
                if local {
                    let defaults = self.defaults.read();
                    if !defaults.permits_local(&rule.outbound, context) {
                        return Some(RouteDecision::new(defaults.direct.clone(), None, None));
                    }
                }
                if search.observer.trace.is_some() {
                    return Some(RouteDecision::new(
                        rule.outbound.clone(),
                        origin,
                        Some(rule.rule_type),
                    ));
                }
                root[first].hits.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(first, kind = ?rule.rule_type, outbound = %rule.outbound, "Rule matched");
                let mut decision =
                    RouteDecision::new(rule.outbound.clone(), origin, Some(rule.rule_type));
                if rule.outbound == "REJECT" {
                    let mut policy =
                        root.rejections
                            .action(rule.reject_drop, context.domain, context.dst_ip);
                    // A rejection after SYN-ACK can also generate a reset.
                    // Share the same limit with pre-matching SYN responses.
                    if !rule.reject_tinygif
                        && context.network == super::Network::Tcp
                        && context.inbound.inbound_type == Some("TUN")
                    {
                        policy = root.rejections.syn(policy);
                    }
                    decision.reject_drop = policy == super::PreRejection::Drop;
                    decision.reject_tinygif = rule.reject_tinygif && !decision.reject_drop;
                }
                return Some(decision);
            }
            // Neither a skipped UDP-incompatible action nor an unfinished jump may
            // accidentally turn into implicit direct access.
            return (search.skipped || origin.is_some())
                .then(|| RouteDecision::new("REJECT".into(), origin, None));
        }
    }

    /// A failed predicate aborts the whole route. A table miss resumes its
    /// caller at the next rule. Repeated misses on a shared table are memoized
    /// so a branching DAG cannot multiply work exponentially.
    fn select_rule<'a>(
        &self,
        rule: &'a CompiledRule,
        root: &'a RuleTable,
        context: &mut MatchContext<'_>,
        search: &mut Search<'a, '_>,
        table_name: Option<&str>,
        index: usize,
    ) -> Option<Option<&'a CompiledRule>> {
        if !self.matches_rule_with(rule, context, &mut search.fuel)? {
            search.observer.visit(table_name, index, rule, "miss");
            return Some(None);
        }
        if rule.rule_type != RuleType::SubRule {
            if root.rematches.contains_key(&rule.outbound)
                || (search.observer.accepts)(&rule.outbound)
            {
                search.observer.visit(table_name, index, rule, "match");
                return Some(Some(rule));
            }
            search.observer.visit(table_name, index, rule, "ineligible");
            search.skipped = true;
            return Some(None);
        }
        let name = rule.outbound.as_str();
        search.observer.visit(table_name, index, rule, "enter");
        // A miss before a DNS lookup does not imply a miss afterwards.
        let key = (name, context.resolved.is_some());
        if !search.missed.contains(&key) {
            let table = root.named.get(name)?;
            let mut next = table.cursor(context);
            while let Some(index) = next(context) {
                if let Some(hit) =
                    self.select_rule(&table[index], root, context, search, Some(name), index)?
                {
                    return Some(Some(hit));
                }
            }
            search.missed.insert(key);
        }
        search.observer.visit(table_name, index, rule, "resume");
        Some(None)
    }
}
