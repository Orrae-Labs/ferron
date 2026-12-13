use std::cmp::Ordering;
use std::collections::BTreeMap;

use ferron_core::config::ServerConfigurationMatcherExpr;
use ferron_http::HttpContext;

use super::matcher::{evaluate_matcher_conditions, CompiledMatcherExpr};

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) struct ConditionalLookupKey {
    pub exprs: Vec<ServerConfigurationMatcherExpr>,
    pub negated: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) enum HostLookupKey {
    IsLoopback,
    IPv4Octet(u8),
    IPv6Octet(u8),
    HostDomainLevel(String),
    HostDomainLevelWildcard,
    HostnameEnd,
    LocationSegment(String),
    Conditional(ConditionalLookupKey),
}

impl HostLookupKey {
    #[inline]
    const fn is_predicate(&self) -> bool {
        matches!(self, Self::HostDomainLevelWildcard | Self::Conditional(_))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct HostLookupMultiKey(Vec<HostLookupKey>);

impl PartialOrd for HostLookupMultiKey {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Orders by the first differing key. A key sequence that is a prefix of the
/// other compares equal, so a lookup with one key finds the edge whose key
/// sequence starts with it.
impl Ord for HostLookupMultiKey {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.0
            .iter()
            .zip(other.0.iter())
            .map(|(left, right)| left.cmp(right))
            .find(|ordering| ordering.is_ne())
            .unwrap_or(Ordering::Equal)
    }
}

#[derive(Debug, Clone)]
pub(in crate::config::resolver) struct ConditionalMatcher {
    compiled_exprs: Vec<CompiledMatcherExpr>,
    negated: bool,
}

impl ConditionalMatcher {
    #[inline]
    fn compile(key: &ConditionalLookupKey) -> Option<Self> {
        let compiled_exprs: Result<Vec<_>, _> = key
            .exprs
            .iter()
            .cloned()
            .map(CompiledMatcherExpr::new)
            .collect();

        compiled_exprs.ok().map(|compiled_exprs| Self {
            compiled_exprs,
            negated: key.negated,
        })
    }

    #[inline]
    fn matches(&self, ctx: &HttpContext) -> bool {
        let matched = evaluate_matcher_conditions(&self.compiled_exprs, ctx);
        if self.negated {
            !matched
        } else {
            matched
        }
    }
}

#[derive(Debug, Clone)]
pub(super) enum PredicateMatcher {
    HostDomainWildcard,
    Conditional(ConditionalMatcher),
}

impl PredicateMatcher {
    #[inline]
    pub(super) fn from_key(key: &HostLookupKey) -> Option<Self> {
        match key {
            HostLookupKey::HostDomainLevelWildcard => Some(Self::HostDomainWildcard),
            HostLookupKey::Conditional(conditional) => {
                ConditionalMatcher::compile(conditional).map(Self::Conditional)
            }
            HostLookupKey::IsLoopback
            | HostLookupKey::IPv4Octet(_)
            | HostLookupKey::IPv6Octet(_)
            | HostLookupKey::HostDomainLevel(_)
            | HostLookupKey::HostnameEnd
            | HostLookupKey::LocationSegment(_) => None,
        }
    }

    #[inline]
    fn consumed_input_len(
        &self,
        input: &[HostLookupKey],
        index: usize,
        ctx: &HttpContext,
    ) -> Option<usize> {
        match self {
            Self::HostDomainWildcard => {
                if !matches!(input.get(index), Some(HostLookupKey::HostDomainLevel(_))) {
                    return None;
                }

                let mut consumed = 0;
                while matches!(
                    input.get(index + consumed),
                    Some(HostLookupKey::HostDomainLevel(_))
                ) {
                    consumed += 1;
                }

                Some(consumed)
            }
            Self::Conditional(conditional) => conditional.matches(ctx).then_some(0),
        }
    }
}

#[derive(Debug)]
struct PredicateChild<T> {
    key: HostLookupKey,
    matcher: PredicateMatcher,
    node: HostLookupNode<T>,
}

#[derive(Debug)]
struct HostLookupNode<T> {
    value: Option<T>,
    children_fixed: BTreeMap<HostLookupMultiKey, Self>,
    children_predicate: Vec<PredicateChild<T>>,
}

impl<T> Default for HostLookupNode<T> {
    #[inline]
    fn default() -> Self {
        Self {
            value: None,
            children_fixed: BTreeMap::new(),
            children_predicate: Vec::new(),
        }
    }
}

#[derive(Debug)]
pub(super) struct HostLookupTree<T> {
    root: HostLookupNode<T>,
}

#[derive(Debug)]
pub(super) struct HostLookupMatch<'a, T> {
    pub value: &'a T,
    pub matched_keys: Vec<HostLookupKey>,
    pub consumed_input_len: usize,
}

impl<T> Default for HostLookupTree<T> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<T> HostLookupTree<T> {
    #[inline]
    #[must_use]
    pub(super) fn new() -> Self {
        Self {
            root: HostLookupNode::default(),
        }
    }

    /// Returns the value slot for `key`, creating the nodes on its path.
    /// Returns `None` if a conditional key in `key` does not compile (an
    /// invalid regex); nodes for the keys before it may already exist then,
    /// with empty values.
    #[inline]
    pub(super) fn insert_node(&mut self, key: Vec<HostLookupKey>) -> Option<&mut Option<T>> {
        let mut current_node = &mut self.root;
        let mut key_iter = key.into_iter();
        let mut key_option = key_iter.next();

        while let Some(key) = key_option.take() {
            if key.is_predicate() {
                let existing = current_node
                    .children_predicate
                    .iter()
                    .position(|child| child.key == key);
                let child = if let Some(index) = existing {
                    current_node.children_predicate.get_mut(index)
                } else {
                    let matcher = PredicateMatcher::from_key(&key)?;
                    current_node.children_predicate.push(PredicateChild {
                        key,
                        matcher,
                        node: HostLookupNode::default(),
                    });
                    current_node.children_predicate.last_mut()
                }?;

                current_node = &mut child.node;
                key_option = key_iter.next();
                continue;
            }

            let probe = HostLookupMultiKey(vec![key]);
            // How the keys that follow match the fixed edge that starts with
            // `key`: `None` if no edge starts with it, `Some(None)` if they
            // match the whole edge, `Some(Some(index))` if they diverge at
            // `index`. The edge is only read here; the tree is changed below.
            let edge_match =
                current_node
                    .children_fixed
                    .get_key_value(&probe)
                    .map(|(edge_key, _)| {
                        for index in 1..edge_key.0.len() {
                            key_option = key_iter.next();
                            if key_option.as_ref() != edge_key.0.get(index) {
                                return Some(index);
                            }
                        }
                        key_option = key_iter.next();
                        None
                    });

            match edge_match {
                Some(None) => {
                    current_node = current_node.children_fixed.entry(probe).or_default();
                }
                Some(Some(split_index)) => {
                    let Some((mut existing_key, existing_value)) =
                        current_node.children_fixed.remove_entry(&probe)
                    else {
                        // The edge was found just above, so it is present.
                        return None;
                    };
                    let existing_right = HostLookupMultiKey(existing_key.0.split_off(split_index));
                    let mut children_fixed = BTreeMap::new();
                    children_fixed.insert(existing_right, existing_value);

                    current_node = current_node
                        .children_fixed
                        .entry(existing_key)
                        .or_insert_with(|| HostLookupNode {
                            value: None,
                            children_fixed,
                            children_predicate: Vec::new(),
                        });
                }
                None => {
                    let mut multi_key = probe;
                    key_option = key_iter.next();
                    while let Some(next_key) = key_option.take() {
                        if next_key.is_predicate() {
                            key_option = Some(next_key);
                            break;
                        }

                        multi_key.0.push(next_key);
                        key_option = key_iter.next();
                    }

                    current_node = current_node.children_fixed.entry(multi_key).or_default();
                }
            }
        }

        Some(&mut current_node.value)
    }

    #[inline]
    pub(super) fn get<'a>(
        &'a self,
        key: &[HostLookupKey],
        ctx: &HttpContext,
    ) -> Vec<HostLookupMatch<'a, T>> {
        let mut matches = Vec::new();
        let mut matched_keys = Vec::new();
        Self::collect_matches(&self.root, key, 0, ctx, &mut matched_keys, &mut matches);
        matches
    }

    #[inline]
    fn collect_matches<'a>(
        node: &'a HostLookupNode<T>,
        input: &[HostLookupKey],
        index: usize,
        ctx: &HttpContext,
        matched_keys: &mut Vec<HostLookupKey>,
        matches: &mut Vec<HostLookupMatch<'a, T>>,
    ) {
        if let Some(value) = node.value.as_ref() {
            matches.push(HostLookupMatch {
                value,
                matched_keys: matched_keys.clone(),
                consumed_input_len: index,
            });
        }

        for predicate_child in &node.children_predicate {
            if !matches!(
                predicate_child.matcher,
                PredicateMatcher::HostDomainWildcard
            ) {
                continue;
            }

            let Some(consumed) = predicate_child
                .matcher
                .consumed_input_len(input, index, ctx)
            else {
                continue;
            };

            matched_keys.push(predicate_child.key.clone());
            Self::collect_matches(
                &predicate_child.node,
                input,
                index + consumed,
                ctx,
                matched_keys,
                matches,
            );
            matched_keys.pop();
        }

        if let Some((child_key, child_node)) = Self::find_matching_fixed_child(node, input, index) {
            matched_keys.extend(child_key.0.iter().cloned());
            Self::collect_matches(
                child_node,
                input,
                index + child_key.0.len(),
                ctx,
                matched_keys,
                matches,
            );
            matched_keys.truncate(matched_keys.len() - child_key.0.len());
        }

        for predicate_child in &node.children_predicate {
            if !matches!(predicate_child.matcher, PredicateMatcher::Conditional(_)) {
                continue;
            }

            let Some(consumed) = predicate_child
                .matcher
                .consumed_input_len(input, index, ctx)
            else {
                continue;
            };

            matched_keys.push(predicate_child.key.clone());
            Self::collect_matches(
                &predicate_child.node,
                input,
                index + consumed,
                ctx,
                matched_keys,
                matches,
            );
            matched_keys.pop();
        }
    }

    #[inline]
    fn find_matching_fixed_child<'a>(
        node: &'a HostLookupNode<T>,
        input: &[HostLookupKey],
        index: usize,
    ) -> Option<(&'a HostLookupMultiKey, &'a HostLookupNode<T>)> {
        node.children_fixed.iter().find(|(child_key, _)| {
            input
                .get(index..)
                .is_some_and(|remaining| remaining.starts_with(&child_key.0))
        })
    }
}
