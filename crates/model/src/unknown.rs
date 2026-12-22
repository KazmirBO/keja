//! Fields of the hosts file that this version of the program does not know.
//!
//! A newer version may add a field. Without this an older version would drop it at the next save,
//! and through sync the loss would reach the computer with the newer version. The kept fields are
//! never shown, exported or logged, because they may be secrets.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroize;

/// Unknown fields of one object, written back as they were (`#[serde(flatten)]`).
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Unknown(BTreeMap<String, Value>);

impl Unknown {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Joins the changes of two versions made from `base`, field by field. `None` when both
    /// changed the same field in different ways: nobody here can tell what it means.
    pub(crate) fn merge(base: &Self, local: &Self, remote: &Self) -> Option<Self> {
        let names: BTreeSet<&String> = local.0.keys().chain(remote.0.keys()).collect();
        let mut out = BTreeMap::new();
        for name in names {
            let (b, l, r) = (base.0.get(name), local.0.get(name), remote.0.get(name));
            let value = match () {
                () if l == r || r == b => l,
                () if l == b => r,
                () => return None,
            };
            out.extend(value.map(|v| (name.clone(), v.clone())));
        }
        Some(Self(out))
    }
}

impl fmt::Debug for Unknown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.0.keys()).finish()
    }
}

impl Drop for Unknown {
    fn drop(&mut self) {
        self.0.values_mut().for_each(wipe);
    }
}

/// Overwrites every text in a JSON value that may hold secrets.
pub fn wipe(value: &mut Value) {
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(wipe),
        Value::Object(o) => o.values_mut().for_each(wipe),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::{Document, Protocol};

    #[test]
    fn a_file_of_a_newer_version_keeps_its_fields() {
        let mut doc = Document::default();
        doc.tree.add_folder("F", None).unwrap();
        doc.tree.add_host("h", "h", Protocol::Ssh, None).unwrap();
        let mut raw = serde_json::to_value(&doc).unwrap();
        raw["later"] = json!({ "a": [1, 2.5, null] });
        raw["settings"]["later"] = json!(true);
        raw["tree"]["defaults"]["later"] = json!("d");
        raw["tree"]["folders"][0]["later"] = json!(1);
        raw["tree"]["folders"][0]["fields"]["later"] = json!(2);
        raw["tree"]["hosts"][0]["later"] = json!("secret-text");
        raw["tree"]["hosts"][0]["fields"]["later"] = json!({ "x": "y" });
        let doc: Document = serde_json::from_value(raw.clone()).unwrap();
        assert_eq!(serde_json::to_value(&doc).unwrap(), raw);
        let shown = format!("{doc:?}");
        assert!(shown.contains("later") && !shown.contains("secret-text"));
        // The known ones do not end up here.
        let known: Document =
            serde_json::from_value(serde_json::to_value(Document::default()).unwrap()).unwrap();
        assert!(known.unknown.is_empty() && known.settings.unknown.is_empty());
        assert!(known.tree.defaults.unknown.is_empty());
    }

    #[test]
    fn changes_of_both_sides_are_joined_by_field() {
        let of = |v: Value| serde_json::from_value::<Unknown>(v).unwrap();
        let base = of(json!({ "a": 1, "b": 1, "c": 1 }));
        let local = of(json!({ "a": 2, "b": 1, "c": 1, "same": 5 }));
        let remote = of(json!({ "a": 1, "c": 3, "same": 5 }));
        assert_eq!(
            Unknown::merge(&base, &local, &remote),
            Some(of(json!({ "a": 2, "c": 3, "same": 5 })))
        );
        let other = of(json!({ "a": 7 }));
        assert_eq!(Unknown::merge(&base, &local, &other), None);
    }

    #[test]
    fn texts_are_overwritten_at_every_level() {
        let mut v = json!({ "a": ["x", { "b": "y" }], "n": 1 });
        wipe(&mut v);
        assert_eq!(v, json!({ "a": ["", { "b": "" }], "n": 1 }));
    }
}
