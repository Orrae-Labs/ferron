use std::borrow::Cow;
use std::collections::BTreeMap;

/// A multi-key for the hostname lookup
#[derive(Clone, Debug, Eq, PartialEq)]
struct HostnameRadixTreeMultiKey<'a>(Vec<Cow<'a, str>>);

impl PartialOrd for HostnameRadixTreeMultiKey<'_> {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for HostnameRadixTreeMultiKey<'_> {
    /// Orders by the first differing label. Keys of different lengths that
    /// agree on their common prefix compare equal, so a lookup with one label
    /// finds the child edge that starts with it. This is especially important
    /// in radix trees with `BTreeMap`s as children.
    #[inline]
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0
            .iter()
            .zip(other.0.iter())
            .map(|(a, b)| a.cmp(b))
            .find(|ordering| ordering.is_ne())
            .unwrap_or(std::cmp::Ordering::Equal)
    }
}

/// A node in the hostname radix tree
#[derive(Debug)]
struct HostnameRadixTreeNode<T> {
    /// The exact-match configuration value associated with this node, if any
    pub exact_value: Option<T>,
    /// The wildcard configuration value associated with this node, if any
    pub wildcard_value: Option<T>,
    /// The child nodes of this node
    pub children: BTreeMap<HostnameRadixTreeMultiKey<'static>, Self>,
}

impl<T> HostnameRadixTreeNode<T> {
    /// A node with no values and no children.
    const fn empty() -> Self {
        Self {
            exact_value: None,
            wildcard_value: None,
            children: BTreeMap::new(),
        }
    }
}

/// A radix tree for hostname lookups, supporting exact matches and wildcard matches
#[derive(Debug)]
pub(in crate::server) struct HostnameRadixTree<T> {
    root: HostnameRadixTreeNode<T>,
}

impl<T> Default for HostnameRadixTree<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> HostnameRadixTree<T> {
    /// Creates a new empty hostname radix tree
    #[inline]
    #[must_use]
    pub(in crate::server) const fn new() -> Self {
        Self {
            root: HostnameRadixTreeNode {
                exact_value: None,
                wildcard_value: None,
                children: BTreeMap::new(),
            },
        }
    }

    /// Inserts a configuration value into the tree based on the provided key
    #[inline]
    pub(in crate::server) fn insert(&mut self, matcher: &str, value: T) {
        let mut key: Vec<Cow<'static, str>> = Vec::new();
        let mut is_wildcard = false;
        for part in matcher.split('.').rev() {
            if part.is_empty() {
                continue;
            }
            if part == "*" {
                is_wildcard = true;
                continue;
            }
            if is_wildcard {
                is_wildcard = false;
                key.push(Cow::Owned("*".to_string()));
            }
            key.push(Cow::Owned(part.to_string()));
        }

        let mut current_node = &mut self.root;
        let mut key_iter = key.into_iter();
        let mut key_option = key_iter.next();
        while let Some(key) = key_option.take() {
            let probe = HostnameRadixTreeMultiKey(vec![key]);
            // How the labels that follow match the child edge that starts with
            // `key`: `None` if no edge starts with it, `Some(None)` if they
            // match the whole edge, `Some(Some(index))` if they diverge (or
            // run out) at `index`. The edge is only read here; the tree is
            // changed below, so no borrow of the edge outlives this lookup.
            let edge_match = current_node
                .children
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
                    // All keys match, continue with the existing multi-key
                    current_node = current_node
                        .children
                        .entry(probe)
                        .or_insert_with(HostnameRadixTreeNode::empty);
                }
                Some(Some(split_index)) => {
                    // Break the multi-key at the index and insert a new node for the remaining keys
                    let Some((mut entry_key, entry_value)) =
                        current_node.children.remove_entry(&probe)
                    else {
                        // The edge was found just above, so it is present.
                        break;
                    };
                    let entry_key_right =
                        HostnameRadixTreeMultiKey(entry_key.0.split_off(split_index));
                    let mut new_children = BTreeMap::new();
                    new_children.insert(entry_key_right, entry_value);
                    current_node = current_node.children.entry(entry_key).or_insert_with(|| {
                        HostnameRadixTreeNode {
                            exact_value: None,
                            wildcard_value: None,
                            children: new_children,
                        }
                    });
                }
                None => {
                    let mut multi_key = probe;
                    key_option = key_iter.next();
                    while let Some(key) = key_option.take() {
                        multi_key.0.push(key);
                        key_option = key_iter.next();
                    }

                    current_node = current_node
                        .children
                        .entry(multi_key)
                        .or_insert_with(HostnameRadixTreeNode::empty);
                }
            }
        }

        if is_wildcard {
            current_node.wildcard_value = Some(value);
        } else {
            current_node.exact_value = Some(value);
        }
    }

    /// Obtains a reference to the configuration value associated with the provided multi-key, if it exists
    #[inline]
    pub(in crate::server) fn get<'a>(&'a self, hostname: &'a str) -> Option<&'a T> {
        let mut key: HostnameRadixTreeMultiKey<'a> = HostnameRadixTreeMultiKey(
            hostname
                .split('.')
                .rev()
                .filter_map(|s| {
                    if s.is_empty() {
                        None
                    } else {
                        Some(Cow::Borrowed(s))
                    }
                })
                .collect(),
        );

        let mut current_node = &self.root;
        let mut previous_value = None;
        let mut value = current_node.wildcard_value.as_ref();
        while !key.0.is_empty() {
            if let Some((child_key, child)) = current_node.children.get_key_value(&key) {
                // If a fixed multi-key matches, continue with the child node and the remaining key
                if child_key.0.len() > key.0.len() {
                    // The child key is longer than the remaining key, so the fixed multi-key does not match
                    break;
                }
                current_node = child;
                key.0 = key.0.split_off(child_key.0.len());
                if current_node.wildcard_value.is_some() {
                    previous_value = value;
                    value = current_node.wildcard_value.as_ref();
                }
                continue;
            }

            // If nothing happened, probably no matching fixed multi-key found, so break the loop...
            break;
        }

        if key.0.is_empty() {
            // If the whole key is consumed, that means the whole hostname matches.
            // In this case, set the value to the exact value, since it has higher priority than
            // the wildcard value
            value = previous_value;
            if let Some(exact_value) = current_node.exact_value.as_ref() {
                value = Some(exact_value);
            }
        }

        value
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::borrow::Cow;

    #[test]
    fn test_hostname_radix_tree_multi_key_partial_ord() {
        let a = HostnameRadixTreeMultiKey(vec![Cow::Borrowed("com"), Cow::Borrowed("example")]);
        let b = HostnameRadixTreeMultiKey(vec![Cow::Borrowed("com"), Cow::Borrowed("example")]);
        let c = HostnameRadixTreeMultiKey(vec![Cow::Borrowed("com"), Cow::Borrowed("test")]);
        let d = HostnameRadixTreeMultiKey(vec![Cow::Borrowed("com")]);

        assert_eq!(a.partial_cmp(&b), Some(std::cmp::Ordering::Equal));
        assert_eq!(a.partial_cmp(&c), Some(std::cmp::Ordering::Less));
        assert_eq!(c.partial_cmp(&a), Some(std::cmp::Ordering::Greater));
        // `PartialOrd` must agree with `Ord` (std's contract for the pair), so a
        // key that is a prefix of the other compares equal here too.
        assert_eq!(a.partial_cmp(&d), Some(std::cmp::Ordering::Equal));
    }

    #[test]
    fn test_hostname_radix_tree_multi_key_ord() {
        let a = HostnameRadixTreeMultiKey(vec![Cow::Borrowed("com"), Cow::Borrowed("example")]);
        let b = HostnameRadixTreeMultiKey(vec![Cow::Borrowed("com"), Cow::Borrowed("example")]);
        let c = HostnameRadixTreeMultiKey(vec![Cow::Borrowed("com"), Cow::Borrowed("test")]);
        let d = HostnameRadixTreeMultiKey(vec![Cow::Borrowed("com")]);

        assert_eq!(a.cmp(&b), std::cmp::Ordering::Equal);
        assert_eq!(a.cmp(&c), std::cmp::Ordering::Less);
        assert_eq!(c.cmp(&a), std::cmp::Ordering::Greater);
        assert_eq!(a.cmp(&d), std::cmp::Ordering::Equal);
    }

    #[test]
    fn test_hostname_radix_tree_insert_and_get_exact() {
        let mut tree = HostnameRadixTree::new();
        tree.insert("example.com", 42);
        assert_eq!(tree.get("example.com"), Some(&42));
        assert_eq!(tree.get("test.com"), None);
    }

    #[test]
    fn test_hostname_radix_tree_insert_and_get_wildcard() {
        let mut tree = HostnameRadixTree::new();
        tree.insert("*.example.com", 42);
        assert_eq!(tree.get("test.example.com"), Some(&42));
        assert_eq!(tree.get("example.com"), None);
    }

    #[test]
    fn test_hostname_radix_tree_insert_and_get_overlap() {
        let mut tree = HostnameRadixTree::new();
        tree.insert("example.com", 42);
        tree.insert("*.example.com", 100);
        assert_eq!(tree.get("example.com"), Some(&42));
        assert_eq!(tree.get("test.example.com"), Some(&100));
    }

    #[test]
    fn test_hostname_radix_tree_insert_and_get_non_existent() {
        let mut tree = HostnameRadixTree::new();
        tree.insert("example.com", 42);
        assert_eq!(tree.get("nonexistent.com"), None);
    }

    #[test]
    fn test_hostname_radix_tree_insert_and_get_empty_key() {
        let mut tree = HostnameRadixTree::new();
        tree.insert("", 42);
        assert_eq!(tree.get(""), Some(&42));
    }
}
