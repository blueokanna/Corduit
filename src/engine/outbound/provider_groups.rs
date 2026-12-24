//! Stage new policy state only for groups whose reachable endpoints changed.
use super::{
    GroupOutbound, OutboundManager, OutboundProxy, ProviderSnapshot, RegistryState, Result,
};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

impl RegistryState {
    pub(super) fn matches_snapshot(
        &self,
        snapshot: &ProviderSnapshot,
        registry: &HashMap<String, Arc<dyn OutboundProxy>>,
        list: &[Arc<dyn OutboundProxy>],
    ) -> bool {
        // A public registry handle can replace or remove a node independently
        // of the provider. Skip staging only when both views still agree.
        self.published.len() == snapshot.len()
            && self
                .published
                .iter()
                .zip(snapshot)
                .all(|((a, old), (b, new))| a == b && Arc::ptr_eq(old, new))
            && registry.len() == list.len()
            && list.iter().all(|proxy| {
                registry
                    .get(proxy.tag())
                    .is_some_and(|live| Arc::ptr_eq(live, proxy))
            })
    }
}

impl OutboundManager {
    pub(super) fn refresh_groups(
        &self,
        bindings: &RegistryState,
        snapshot: &ProviderSnapshot,
        current: &HashMap<String, Arc<dyn OutboundProxy>>,
    ) -> Result<Vec<Arc<GroupOutbound>>> {
        // A provider can replace credentials or an endpoint without changing
        // its tag. Pointer identity also covers a replacement provider instance.
        let replaced: HashSet<_> = snapshot
            .values()
            .flat_map(|nodes| nodes.iter())
            .filter(|node| {
                !current
                    .get(node.tag())
                    .is_some_and(|old| Arc::ptr_eq(old, node))
            })
            .map(|node| node.tag())
            .collect();
        let mut changes = HashMap::new();
        for template in &bindings.templates {
            let mut config = template.clone();
            Self::expand_provider_use(&mut config, snapshot)?;
            if bindings.groups[&template.tag].members()
                != GroupOutbound::configured_members(&config)?
            {
                changes.insert(template.tag.as_str(), config);
            }
        }
        if changes.is_empty() && replaced.is_empty() {
            return Ok(Vec::new());
        }

        // Track reverse edges only between groups. Large subscriptions do not
        // need another adjacency list per node. A parent can precede its child.
        let mut parents = HashMap::<&str, Vec<&str>>::new();
        let mut pending = Vec::new();
        for (tag, group) in &bindings.groups {
            if changes.contains_key(tag.as_str())
                || group
                    .members()
                    .iter()
                    .any(|m| replaced.contains(m.as_str()))
            {
                pending.push(tag.as_str());
                continue;
            }
            for member in group.members() {
                if bindings.groups.contains_key(member) {
                    parents.entry(member).or_default().push(tag);
                }
            }
        }
        let mut affected = HashSet::new();
        while let Some(tag) = pending.pop() {
            if affected.insert(tag)
                && let Some(above) = parents.remove(tag)
            {
                pending.extend(above);
            }
        }
        let mut staged = Vec::with_capacity(affected.len());
        for &tag in &affected {
            let previous = &bindings.groups[tag];
            let config = changes
                .remove(tag)
                .unwrap_or_else(|| previous.expanded_config().clone());
            let group = self.build_group(config)?;
            group.inherit_health(previous, |name| {
                !replaced.contains(name) && !affected.contains(name)
            });
            staged.push(group);
        }
        Ok(staged)
    }
}
