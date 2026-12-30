//! Reading the host list and the reachability check, tolerantly.
//!
//! `rex hosts list --json` wraps registry entries in `hosts[].host`.
//! Flat rows from `rex api describe hosts.list` are also accepted.
//! Reachability uses the per-host status from `rex hosts check --json`.

use std::borrow::Cow;
use std::collections::HashMap;

use anyhow::{Result, bail};
use globset::GlobBuilder;
use serde::Deserialize;
use serde::de::{Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostEntry {
    /// Empty when Rex's row had no usable label; the run path reports such a row as skipped.
    pub label: String,
}

/// Borrowed JSON map key that avoids allocating a `String` for unescaped ASCII keys.
struct Key<'a>(Cow<'a, str>);

impl<'de> Deserialize<'de> for Key<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Key<'de>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON string key")
            }
            fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E> {
                Ok(Key(Cow::Borrowed(v)))
            }
            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(Key(Cow::Owned(v.to_owned())))
            }
            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(Key(Cow::Owned(v)))
            }
        }
        deserializer.deserialize_str(V)
    }
}

/// Tolerant JSON string: keeps a string and skips any other value without allocating a DOM.
struct OptStr(Option<String>);

impl<'de> Deserialize<'de> for OptStr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = OptStr;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(OptStr(Some(v.to_owned())))
            }
            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(OptStr(Some(v)))
            }
            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(OptStr(None))
            }
            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(OptStr(None))
            }
            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(OptStr(None))
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(OptStr(None))
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(OptStr(None))
            }
            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(OptStr(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(OptStr(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(OptStr(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// Tolerant JSON bool: keeps a boolean and skips any other value.
struct OptBool(Option<bool>);

impl<'de> Deserialize<'de> for OptBool {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = OptBool;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(OptBool(Some(v)))
            }
            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(OptBool(None))
            }
            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(OptBool(None))
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(OptBool(None))
            }
            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(OptBool(None))
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(OptBool(None))
            }
            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(OptBool(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(OptBool(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(OptBool(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// A `"host"` field in either `hosts list` or `hosts check`: string, wrapped object, or other.
enum HostField {
    Str(String),
    Obj { label: Option<String> },
    Other,
}

impl<'de> Deserialize<'de> for HostField {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = HostField;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a host string or object")
            }
            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(HostField::Str(v.to_owned()))
            }
            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(HostField::Str(v))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut label = None;
                while let Some(key) = map.next_key::<Key<'de>>()? {
                    if key.0 == "label" {
                        label = map.next_value::<OptStr>()?.0;
                    } else {
                        let _: IgnoredAny = map.next_value()?;
                    }
                }
                Ok(HostField::Obj { label })
            }
            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(HostField::Other)
            }
            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(HostField::Other)
            }
            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(HostField::Other)
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(HostField::Other)
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(HostField::Other)
            }
            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(HostField::Other)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(HostField::Other)
            }
        }
        deserializer.deserialize_any(V)
    }
}

struct ListRow(HostEntry);

impl<'de> Deserialize<'de> for ListRow {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = ListRow;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a host list row")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut outer_label = None;
                let mut wrapped_label = None;
                while let Some(key) = map.next_key::<Key<'de>>()? {
                    match key.0.as_ref() {
                        "label" => outer_label = map.next_value::<OptStr>()?.0,
                        "host" => {
                            wrapped_label = match map.next_value::<HostField>()? {
                                HostField::Obj { label } => label,
                                _ => None,
                            };
                        }
                        _ => {
                            let _: IgnoredAny = map.next_value()?;
                        }
                    }
                }
                Ok(ListRow(HostEntry {
                    label: wrapped_label.or(outer_label).unwrap_or_default(),
                }))
            }
            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(ListRow(HostEntry {
                    label: String::new(),
                }))
            }
            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(ListRow(HostEntry {
                    label: String::new(),
                }))
            }
            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(ListRow(HostEntry {
                    label: String::new(),
                }))
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(ListRow(HostEntry {
                    label: String::new(),
                }))
            }
            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(ListRow(HostEntry {
                    label: String::new(),
                }))
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(ListRow(HostEntry {
                    label: String::new(),
                }))
            }
            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(ListRow(HostEntry {
                    label: String::new(),
                }))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(ListRow(HostEntry {
                    label: String::new(),
                }))
            }
        }
        deserializer.deserialize_any(V)
    }
}

enum HostsArray<T> {
    Rows(Vec<T>),
    Null,
    Invalid,
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for HostsArray<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for V<T> {
            type Value = HostsArray<T>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a hosts array or null")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut rows = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(row) = seq.next_element::<T>()? {
                    rows.push(row);
                }
                Ok(HostsArray::Rows(rows))
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(HostsArray::Null)
            }
            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(HostsArray::Null)
            }
            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(HostsArray::Invalid)
            }
            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(HostsArray::Invalid)
            }
            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(HostsArray::Invalid)
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(HostsArray::Invalid)
            }
            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(HostsArray::Invalid)
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(HostsArray::Invalid)
            }
        }
        deserializer.deserialize_any(V(std::marker::PhantomData))
    }
}

struct HostsListDoc {
    hosts: Option<HostsArray<ListRow>>,
}

impl<'de> Deserialize<'de> for HostsListDoc {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = HostsListDoc;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut hosts = None;
                while let Some(key) = map.next_key::<Key<'de>>()? {
                    if key.0 == "hosts" {
                        hosts = Some(map.next_value()?);
                    } else {
                        let _: IgnoredAny = map.next_value()?;
                    }
                }
                Ok(HostsListDoc { hosts })
            }
        }
        deserializer.deserialize_map(V)
    }
}

/// Every row of `hosts` is kept, so a host Rex lists can never vanish from the plan.
pub fn parse_hosts_list(json: &str) -> Result<Vec<HostEntry>> {
    let doc: HostsListDoc = serde_json::from_str(json.trim())
        .map_err(|e| anyhow::anyhow!("rex hosts list --json was not understood: {e}"))?;
    match doc.hosts {
        Some(HostsArray::Rows(rows)) => Ok(rows.into_iter().map(|r| r.0).collect()),
        Some(HostsArray::Null) => Ok(Vec::new()),
        None | Some(HostsArray::Invalid) => {
            bail!("rex hosts list --json was not understood: it has no hosts array")
        }
    }
}

/// Splits on commas, except inside `{...}`, where a comma separates glob alternates.
pub fn split_selectors(raw: &str) -> Result<Vec<String>> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0;
    for (i, c) in raw.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(&raw[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&raw[start..]);
    let sels: Vec<String> = parts
        .into_iter()
        .map(trim_alternates)
        .filter(|s| !s.is_empty())
        .collect();
    if sels.is_empty() {
        bail!("--hosts is empty");
    }
    Ok(sels)
}

/// Trims a selector, and the whitespace around each alternate inside `{...}`: a label
/// holds no whitespace, so `{a, b}` means `{a,b}` and must not quietly select `a` alone.
fn trim_alternates(sel: &str) -> String {
    let trimmed = sel.trim();
    if !trimmed.contains('{') {
        return trimmed.to_string();
    }
    let mut out = String::with_capacity(trimmed.len());
    let mut depth = 0usize;
    let mut skip = false;
    for c in trimmed.chars() {
        match c {
            '{' => {
                depth += 1;
                skip = true;
            }
            '}' | ',' if depth > 0 => {
                out.truncate(out.trim_end().len());
                if c == '}' {
                    depth -= 1;
                }
                skip = c == ',';
            }
            c if skip && c.is_whitespace() => continue,
            _ => skip = false,
        }
        out.push(c);
    }
    out
}

fn is_literal_selector(sel: &str) -> bool {
    sel.is_ascii()
        && !sel
            .bytes()
            .any(|b| matches!(b, b'*' | b'?' | b'[' | b']' | b'{' | b'}' | b'\\'))
}

enum IndexSlot {
    One(usize),
    Many(Vec<usize>),
}

impl IndexSlot {
    fn push(&mut self, idx: usize) {
        match self {
            IndexSlot::One(first) => *self = IndexSlot::Many(vec![*first, idx]),
            IndexSlot::Many(indices) => indices.push(idx),
        }
    }

    fn indices(&self) -> &[usize] {
        match self {
            IndexSlot::One(idx) => std::slice::from_ref(idx),
            IndexSlot::Many(indices) => indices.as_slice(),
        }
    }
}

/// Hosts matching any selector (labels or globs, ignoring case as Rex does for labels),
/// in the order Rex listed them. A selector that matches nothing is an error.
pub fn select(all: &[HostEntry], selectors: &[String]) -> Result<Vec<HostEntry>> {
    let mut matched = vec![false; all.len()];
    let mut matched_count = 0usize;
    let mut unmatched = Vec::new();
    // Build a case-insensitive label index once when multiple literal selectors target a
    // non-trivial fleet, avoiding O(S * H) linear scans.
    let literal_count = selectors.iter().filter(|s| is_literal_selector(s)).count();
    let label_index: Option<HashMap<String, IndexSlot>> = (all.len() >= 16 && literal_count >= 2)
        .then(|| {
            let mut map: HashMap<String, IndexSlot> = HashMap::with_capacity(all.len());
            for (i, h) in all.iter().enumerate() {
                let key = h.label.to_ascii_lowercase();
                map.entry(key)
                    .and_modify(|slot| slot.push(i))
                    .or_insert(IndexSlot::One(i));
            }
            map
        });
    let mut key_buf = String::new();
    for sel in selectors {
        let mut any = false;
        if is_literal_selector(sel) {
            if let Some(index) = &label_index {
                let key = if sel.bytes().any(|b| b.is_ascii_uppercase()) {
                    key_buf.clear();
                    key_buf.push_str(sel);
                    key_buf.make_ascii_lowercase();
                    key_buf.as_str()
                } else {
                    sel.as_str()
                };
                if let Some(slot) = index.get(key) {
                    for &i in slot.indices() {
                        if !matched[i] {
                            matched[i] = true;
                            matched_count += 1;
                        }
                    }
                    any = true;
                }
            } else {
                for (i, h) in all.iter().enumerate() {
                    if h.label.eq_ignore_ascii_case(sel) {
                        if !matched[i] {
                            matched[i] = true;
                            matched_count += 1;
                        }
                        any = true;
                    }
                }
            }
        } else {
            let glob = GlobBuilder::new(sel)
                .case_insensitive(true)
                .literal_separator(false)
                // `web{,-1}` means `web` and `web-1`, as in a shell.
                .empty_alternates(true)
                .build()
                .map_err(|e| {
                    anyhow::anyhow!(crate::sanitize::clean_line(&format!(
                        "bad host selector {sel}: {e}"
                    )))
                })?
                .compile_matcher();
            for (i, h) in all.iter().enumerate() {
                if glob.is_match(&h.label) {
                    if !matched[i] {
                        matched[i] = true;
                        matched_count += 1;
                    }
                    any = true;
                }
            }
        }
        if !any {
            unmatched.push(crate::sanitize::clean_line(sel));
        }
    }
    if !unmatched.is_empty() {
        bail!("no host matches: {}", unmatched.join(", "));
    }
    let mut out = Vec::with_capacity(matched_count);
    for (h, m) in all.iter().zip(matched) {
        if m {
            out.push(h.clone());
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reach {
    Reachable,
    /// Anything else, with Rex's wording kept for display.
    Unreachable(String),
}

#[derive(Default)]
enum StatusField {
    #[default]
    Absent,
    Str(String),
    Unreadable,
}

impl<'de> Deserialize<'de> for StatusField {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = StatusField;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a status value")
            }
            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(StatusField::Str(v.to_owned()))
            }
            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(StatusField::Str(v))
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(StatusField::Absent)
            }
            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(StatusField::Absent)
            }
            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(StatusField::Unreadable)
            }
            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(StatusField::Unreadable)
            }
            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(StatusField::Unreadable)
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(StatusField::Unreadable)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(StatusField::Unreadable)
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(StatusField::Unreadable)
            }
        }
        deserializer.deserialize_any(V)
    }
}

#[derive(Default)]
struct CheckRow {
    label: Option<String>,
    host: Option<HostField>,
    name: Option<String>,
    detail: Option<String>,
    error: Option<String>,
    message: Option<String>,
    status: StatusField,
    state: StatusField,
    reachable: Option<bool>,
}

fn non_empty(s: &Option<String>) -> Option<&str> {
    s.as_deref().filter(|s| !s.is_empty())
}

impl CheckRow {
    fn identity(&self) -> Option<&str> {
        if let Some(s) = non_empty(&self.label) {
            return Some(s);
        }
        if let Some(HostField::Str(s)) = &self.host
            && !s.is_empty()
        {
            return Some(s.as_str());
        }
        if let Some(s) = non_empty(&self.name) {
            return Some(s);
        }
        if let Some(HostField::Obj { label }) = &self.host {
            return non_empty(label);
        }
        None
    }
}

impl<'de> Deserialize<'de> for CheckRow {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = CheckRow;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a hosts check row")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut row = CheckRow::default();
                while let Some(key) = map.next_key::<Key<'de>>()? {
                    match key.0.as_ref() {
                        "label" => row.label = map.next_value::<OptStr>()?.0,
                        "host" => row.host = Some(map.next_value()?),
                        "name" => row.name = map.next_value::<OptStr>()?.0,
                        "detail" => row.detail = map.next_value::<OptStr>()?.0,
                        "error" => row.error = map.next_value::<OptStr>()?.0,
                        "message" => row.message = map.next_value::<OptStr>()?.0,
                        "status" => row.status = map.next_value()?,
                        "state" => row.state = map.next_value()?,
                        "reachable" => row.reachable = map.next_value::<OptBool>()?.0,
                        _ => {
                            let _: IgnoredAny = map.next_value()?;
                        }
                    }
                }
                Ok(row)
            }
            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(CheckRow::default())
            }
            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(CheckRow::default())
            }
            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(CheckRow::default())
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(CheckRow::default())
            }
            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(CheckRow::default())
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(CheckRow::default())
            }
            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(CheckRow::default())
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(CheckRow::default())
            }
        }
        deserializer.deserialize_any(V)
    }
}

enum HostsCheckDoc {
    Rows(Vec<CheckRow>),
    Null,
    NoHostsArray,
    BadRoot,
}

impl<'de> Deserialize<'de> for HostsCheckDoc {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = HostsCheckDoc;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object or array")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut rows = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(row) = seq.next_element::<CheckRow>()? {
                    rows.push(row);
                }
                Ok(HostsCheckDoc::Rows(rows))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut hosts: Option<HostsArray<CheckRow>> = None;
                while let Some(key) = map.next_key::<Key<'de>>()? {
                    if key.0 == "hosts" {
                        hosts = Some(map.next_value()?);
                    } else {
                        let _: IgnoredAny = map.next_value()?;
                    }
                }
                Ok(match hosts {
                    Some(HostsArray::Rows(rows)) => HostsCheckDoc::Rows(rows),
                    Some(HostsArray::Null) => HostsCheckDoc::Null,
                    None | Some(HostsArray::Invalid) => HostsCheckDoc::NoHostsArray,
                })
            }
            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(HostsCheckDoc::BadRoot)
            }
            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(HostsCheckDoc::BadRoot)
            }
            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(HostsCheckDoc::BadRoot)
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(HostsCheckDoc::BadRoot)
            }
            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(HostsCheckDoc::BadRoot)
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(HostsCheckDoc::BadRoot)
            }
            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(HostsCheckDoc::BadRoot)
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// Rex's STATUS values (docs l.7333): `reachable`, `not reachable from here`, `down`.
/// Only an exact `reachable` counts; every other or unknown status is unreachable,
/// and so is a `reachable` status contradicted by `"reachable": false`.
pub fn parse_hosts_check(json: &str) -> Result<Vec<(String, Reach)>> {
    let doc: HostsCheckDoc = serde_json::from_str(json.trim())
        .map_err(|e| anyhow::anyhow!("rex hosts check --json was not understood: {e}"))?;
    let rows = match doc {
        HostsCheckDoc::Rows(rows) => rows,
        HostsCheckDoc::Null => return Ok(Vec::new()),
        HostsCheckDoc::NoHostsArray => bail!("rex hosts check --json has no hosts array"),
        HostsCheckDoc::BadRoot => {
            bail!("rex hosts check --json is neither an object nor an array")
        }
    };
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let Some(label) = row.identity() else {
            continue;
        };
        out.push((label.to_string(), reach_of(row)));
    }
    if out.is_empty() && !rows.is_empty() {
        bail!("rex hosts check --json rows had no label");
    }
    Ok(out)
}

fn reach_of(row: &CheckRow) -> Reach {
    let detail = [&row.detail, &row.error, &row.message]
        .into_iter()
        .flatten()
        .map(String::as_str)
        .find(|s| !s.trim().is_empty())
        .unwrap_or("");
    let statuses = [&row.status, &row.state];
    let has_status = statuses.iter().any(|s| !matches!(s, StatusField::Absent));
    let flag = row.reachable;
    // A status of the wrong type says something fleet cannot read. It is not a missing status.
    let readable = statuses
        .iter()
        .all(|s| !matches!(s, StatusField::Unreadable));
    let says_reachable = |s: &StatusField| match s {
        StatusField::Str(text) => text.trim().eq_ignore_ascii_case("reachable"),
        _ => false,
    };
    let all_reachable = statuses
        .iter()
        .filter(|s| !matches!(s, StatusField::Absent))
        .all(|s| says_reachable(s));
    if readable && all_reachable && flag != Some(false) && (has_status || flag.is_some()) {
        return Reach::Reachable;
    }
    let status = if !readable {
        "unreadable status"
    } else if statuses.iter().any(|s| says_reachable(s)) {
        if all_reachable {
            "conflicting status (reachable, but reachable=false)"
        } else {
            "conflicting status (status and state disagree)"
        }
    } else {
        statuses
            .iter()
            .find_map(|s| match s {
                StatusField::Str(text) if !text.trim().is_empty() => Some(text.as_str()),
                _ => None,
            })
            .unwrap_or("unknown status")
    };
    Reach::Unreachable(if detail.is_empty() {
        status.to_string()
    } else {
        format!("{status}: {detail}")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries(labels: &[&str]) -> Vec<HostEntry> {
        labels
            .iter()
            .map(|l| HostEntry {
                label: l.to_string(),
            })
            .collect()
    }

    #[test]
    fn a_status_that_cannot_be_read_or_disagrees_is_unreachable() {
        let reach = |row: &str| reach_of(&serde_json::from_str(row).unwrap());
        let down = |why: &str| Reach::Unreachable(why.into());
        for row in [
            r#"{"status":{"error":"down"},"reachable":true}"#,
            r#"{"status":5,"reachable":true}"#,
        ] {
            assert_eq!(reach(row), down("unreadable status"), "{row}");
        }
        for row in [
            r#"{"status":"","reachable":true}"#,
            r#"{"status":""}"#,
            "{}",
        ] {
            assert_eq!(reach(row), down("unknown status"), "{row}");
        }
        assert_eq!(
            reach(r#"{"status":"reachable","state":"down"}"#),
            down("conflicting status (status and state disagree)")
        );
        assert_eq!(
            reach(r#"{"status":"down","detail":"","error":"real reason"}"#),
            down("down: real reason")
        );
        for row in [
            r#"{"status":null,"reachable":true}"#,
            r#"{"state":" Reachable "}"#,
            r#"{"status":"reachable","state":"reachable","reachable":true}"#,
        ] {
            assert_eq!(reach(row), Reach::Reachable, "{row}");
        }
    }

    #[test]
    fn list_empty_as_observed_here() {
        let json = include_str!("../tests/fixtures/hosts_list_empty.json");
        assert!(parse_hosts_list(json).unwrap().is_empty());
    }

    #[test]
    fn list_with_hosts_and_unknown_fields() {
        let json = include_str!("../tests/fixtures/hosts_list.json");
        let hosts = parse_hosts_list(json).unwrap();
        let labels: Vec<_> = hosts.iter().map(|h| h.label.as_str()).collect();
        assert_eq!(labels, ["alpha", "bravo", "charlie", "delta", "echo"]);
    }

    #[test]
    fn lists_wrapped_registry_hosts() {
        let json = include_str!("../tests/fixtures/hosts_list_registry.json");
        let hosts = parse_hosts_list(json).unwrap();
        assert_eq!(hosts, entries(&["example-host"]));
    }

    #[test]
    fn list_garbage_is_an_error() {
        assert!(parse_hosts_list("nope").is_err());
        assert!(parse_hosts_list("").is_err());
    }

    #[test]
    fn list_keeps_rows_without_a_label_as_label_less_entries() {
        let json = include_str!("../tests/fixtures/hosts_list_label_less_rows.json");
        assert_eq!(parse_hosts_list(json).unwrap(), entries(&["alpha", "", ""]));
    }

    #[test]
    fn list_without_a_hosts_array_is_an_error() {
        for bad in [
            "{}",
            r#"{"error":"registry locked"}"#,
            r#"{"hosts":5}"#,
            r#"{"hosts":{"label":"alpha"}}"#,
            "[]",
            "42",
            "null",
        ] {
            let err = parse_hosts_list(bad).unwrap_err().to_string();
            assert!(err.contains("not understood"), "{bad:?}: {err}");
        }
        assert!(parse_hosts_list(r#"{"hosts":null}"#).unwrap().is_empty());
        assert!(parse_hosts_list(r#"{"hosts":[]}"#).unwrap().is_empty());
    }

    #[test]
    fn list_survives_odd_rows() {
        let json = include_str!("../tests/fixtures/hosts_list_odd_rows.json");
        assert_eq!(
            parse_hosts_list(json).unwrap(),
            entries(&["alpha", "", "bravo", "", "", "charlie"])
        );
    }

    #[test]
    fn selection_by_label_glob_and_case() {
        let all = entries(&["alpha", "bravo", "web-1", "web-2", "db-1"]);
        let pick = |s: &str| {
            select(&all, &split_selectors(s).unwrap())
                .unwrap()
                .into_iter()
                .map(|h| h.label)
                .collect::<Vec<_>>()
        };
        assert_eq!(pick("alpha"), ["alpha"]);
        assert_eq!(pick("ALPHA,web-*"), ["alpha", "web-1", "web-2"]);
        assert_eq!(pick("*-1"), ["web-1", "db-1"]);
        assert_eq!(pick("web-1,web-*"), ["web-1", "web-2"]);
        assert_eq!(pick("*").len(), 5);
        assert_eq!(pick("web-{1,2}"), ["web-1", "web-2"]);
        assert_eq!(pick("alpha{,-1}"), ["alpha"]);
        assert_eq!(pick("{web-1,}*2"), ["web-2"]);
        assert_eq!(pick("{alpha,db-*}, web-2"), ["alpha", "web-2", "db-1"]);
    }

    #[test]
    fn selectors_split_on_commas_outside_braces_only() {
        let split = |s: &str| split_selectors(s).unwrap();
        assert_eq!(split("a, b,,c"), ["a", "b", "c"]);
        assert_eq!(split("web-{1,2}"), ["web-{1,2}"]);
        assert_eq!(
            split("web-{1,2},db-{a,{b,c}} , x"),
            ["web-{1,2}", "db-{a,{b,c}}", "x"]
        );
        // A stray closing brace does not swallow later commas.
        assert_eq!(split("a},b"), ["a}", "b"]);
        // An unclosed brace stays one selector, which the glob parser then rejects.
        assert_eq!(split("web-{1,2"), ["web-{1,2"]);
        assert!(select(&entries(&["web-1"]), &split("web-{1,2")).is_err());
    }

    #[test]
    fn an_unmatched_selector_is_an_error_naming_it() {
        let all = entries(&["alpha"]);
        let err = select(&all, &["alpha".into(), "nope\x1b".into()])
            .unwrap_err()
            .to_string();
        assert!(err.contains("nope") && !err.contains('\x1b'), "{err}");
        assert!(select(&all, &["[".into()]).is_err());
        let bad = select(&all, &["x\x1b[".into()]).unwrap_err().to_string();
        assert!(!bad.contains('\x1b'), "{bad}");
        assert!(split_selectors(" , ").is_err());
    }

    #[test]
    fn check_statuses_from_the_docs() {
        let json = include_str!("../tests/fixtures/hosts_check_mixed.json");
        let rows = parse_hosts_check(json).unwrap();
        let get = |l: &str| rows.iter().find(|(n, _)| n == l).unwrap().1.clone();
        assert_eq!(get("alpha"), Reach::Reachable);
        assert_eq!(
            get("bravo"),
            Reach::Unreachable("not reachable from here: no route to host".into())
        );
        assert_eq!(
            get("charlie"),
            Reach::Unreachable("down: connection answered, not a Rex server".into())
        );
        assert_eq!(get("delta"), Reach::Unreachable("sleeping".into()));
        assert_eq!(get("echo"), Reach::Unreachable("unknown status".into()));
    }

    #[test]
    fn check_accepts_a_bare_array_and_bool_reachable() {
        let rows =
            parse_hosts_check(r#"[{"host":"a","reachable":true},{"name":"b","reachable":false}]"#)
                .unwrap();
        assert_eq!(rows[0], ("a".into(), Reach::Reachable));
        assert!(matches!(rows[1].1, Reach::Unreachable(_)));
    }

    #[test]
    fn a_reachable_status_contradicted_by_the_bool_is_unreachable() {
        let rows = pairs(
            r#"[
                {"label":"a","status":"reachable","reachable":false},
                {"label":"b","status":"reachable","reachable":true},
                {"label":"c","status":"down","reachable":true},
                {"label":"d","status":"reachable","reachable":false,"detail":"stale"},
                {"label":"e","status":"reachable","reachable":"false"}
            ]"#,
        );
        assert_eq!(
            rows[0].1,
            Reach::Unreachable("conflicting status (reachable, but reachable=false)".into())
        );
        assert_eq!(rows[1].1, Reach::Reachable);
        assert_eq!(rows[2].1, Reach::Unreachable("down".into()));
        assert_eq!(
            rows[3].1,
            Reach::Unreachable("conflicting status (reachable, but reachable=false): stale".into())
        );
        // Only a JSON boolean is evidence; a string is ignored as before.
        assert_eq!(rows[4].1, Reach::Reachable);
    }

    #[test]
    fn check_empty_and_null_hosts_are_fine() {
        assert!(parse_hosts_check("{\"hosts\":[]}").unwrap().is_empty());
        assert!(parse_hosts_check("{\"hosts\":null}").unwrap().is_empty());
    }

    #[test]
    fn check_garbage_fails_closed() {
        for bad in [
            "",
            "nope",
            "42",
            "{}",
            "{\"hosts\":5}",
            "[{\"status\":\"reachable\"}]",
        ] {
            assert!(parse_hosts_check(bad).is_err(), "{bad:?}");
        }
    }

    fn pairs(json: &str) -> Vec<(String, Reach)> {
        parse_hosts_check(json).unwrap()
    }

    fn expected_mixed_rows() -> Vec<(String, Reach)> {
        vec![
            ("alpha".into(), Reach::Reachable),
            (
                "bravo".into(),
                Reach::Unreachable("not reachable from here: no route to host".into()),
            ),
            (
                "Charlie".into(),
                Reach::Unreachable("down: connection answered, not a Rex server".into()),
            ),
            ("delta".into(), Reach::Unreachable("sleeping".into())),
            ("echo".into(), Reach::Unreachable("unknown status".into())),
        ]
    }

    #[test]
    fn alias_host_variant_pins_identity_under_host() {
        let json = include_str!("../tests/fixtures/hosts_check_alias_host.json");
        assert_eq!(pairs(json), expected_mixed_rows());
    }

    #[test]
    fn alias_name_variant_pins_identity_under_name() {
        let json = include_str!("../tests/fixtures/hosts_check_alias_name.json");
        assert_eq!(pairs(json), expected_mixed_rows());
    }

    #[test]
    fn alias_mixed_variant_pins_per_row_keys_and_never_cross_attributes() {
        let json = include_str!("../tests/fixtures/hosts_check_alias_mixed.json");
        let mut expected = expected_mixed_rows();
        // The alias-shaped value row parses with its own identity and reach.
        expected.push(("charlie.example.ts.net".into(), Reach::Reachable));
        assert_eq!(pairs(json), expected);
        // The run path attributes a row only when its identity case-insensitively
        // equals a configured label. The alias value differs from every configured
        // label even ignoring case, so it can never be attributed to one: the
        // only "charlie" (any case) in the output is the configured `Charlie` row.
        let identities: Vec<_> = pairs(json).into_iter().map(|(id, _)| id).collect();
        assert_eq!(
            identities
                .iter()
                .filter(|id| id.eq_ignore_ascii_case("charlie"))
                .count(),
            1,
            "exactly the configured Charlie row"
        );
    }

    #[test]
    fn missing_host_variant_omits_delta_so_the_run_path_reports_it_not_checked() {
        let json = include_str!("../tests/fixtures/hosts_check_missing_host.json");
        // This variant omits `delta` entirely and spells the identity `charlie`
        // (lowercase, unlike the alias variants' `Charlie`); the parser keeps
        // the fixture's spelling verbatim either way.
        let mut expected = expected_mixed_rows();
        expected.retain(|(id, _)| id != "delta");
        let expected: Vec<(String, Reach)> = expected
            .into_iter()
            .map(|(id, reach)| {
                if id == "Charlie" {
                    ("charlie".into(), reach)
                } else {
                    (id, reach)
                }
            })
            .collect();
        assert_eq!(pairs(json), expected);
    }

    #[test]
    fn a_row_with_both_label_and_host_uses_label() {
        let rows = pairs(
            r#"[
                {"label":"L","host":"H","name":"N","status":"reachable"},
                {"host":"H","name":"N","status":"reachable"},
                {"name":"N","status":"reachable"}
            ]"#,
        );
        assert_eq!(
            rows.into_iter().map(|(id, _)| id).collect::<Vec<_>>(),
            ["L", "H", "N"]
        );
    }

    #[test]
    fn reachable_matches_case_insensitively_and_only_reachable() {
        let rows = pairs(
            r#"[
                {"label":"a","status":"REACHABLE"},
                {"label":"b","status":"Reachable"},
                {"label":"c","status":"  reachable  "},
                {"label":"d","status":"REACHABLE,"}
            ]"#,
        );
        assert_eq!(rows[0].1, Reach::Reachable);
        assert_eq!(rows[1].1, Reach::Reachable);
        assert_eq!(rows[2].1, Reach::Reachable);
        assert_eq!(
            rows[3].1,
            Reach::Unreachable("REACHABLE,".into()),
            "a different word is kept verbatim as unreachable"
        );
    }

    #[test]
    fn whitespace_around_brace_alternates_is_not_part_of_a_label() {
        let split = |s: &str| split_selectors(s).unwrap();
        assert_eq!(split("{alpha, bravo}"), ["{alpha,bravo}"]);
        assert_eq!(split(" web-{ 1 ,2\t}, db-1 "), ["web-{1,2}", "db-1"]);
        // Outside braces whitespace is left alone: it can only make the selector match nothing.
        assert_eq!(split("a b"), ["a b"]);
        let all = entries(&["alpha", "bravo", "charlie"]);
        let picked = select(&all, &split("{alpha, bravo}")).unwrap();
        assert_eq!(picked, entries(&["alpha", "bravo"]));
    }

    #[test]
    fn check_rows_are_identified_like_list_rows() {
        let rows = pairs(
            r#"[
                {"host":{"label":"wrapped"},"status":"reachable"},
                {"label":"","host":"named-by-host","status":"reachable"},
                {"label":"","status":"reachable"}
            ]"#,
        );
        assert_eq!(
            rows,
            [
                ("wrapped".to_string(), Reach::Reachable),
                ("named-by-host".to_string(), Reach::Reachable)
            ]
        );
    }

    #[test]
    fn a_status_that_is_not_text_is_never_reachable() {
        let rows = pairs(
            r#"[
                {"label":"a","status":{"code":"down"},"reachable":true},
                {"label":"b","state":7,"reachable":true,"detail":"odd"},
                {"label":"c","status":null,"reachable":true}
            ]"#,
        );
        assert_eq!(rows[0].1, Reach::Unreachable("unreadable status".into()));
        assert_eq!(
            rows[1].1,
            Reach::Unreachable("unreadable status: odd".into())
        );
        assert_eq!(rows[2].1, Reach::Reachable, "null is an absent status");
    }

    #[test]
    fn indexed_literal_selection_preserves_order_duplicates_and_case() {
        let mut all: Vec<HostEntry> = (0..64)
            .map(|i| HostEntry {
                label: format!("Host-{i:03}"),
            })
            .collect();
        // Include a duplicate label (case-insensitive) to verify multi-slot indexing.
        all.push(HostEntry {
            label: "host-005".into(),
        });
        let sels = vec![
            "HOST-042".into(),
            "host-005".into(),
            "host-001".into(),
            "host-005".into(),
            "host-06*".into(),
        ];
        let picked: Vec<String> = select(&all, &sels)
            .unwrap()
            .into_iter()
            .map(|h| h.label)
            .collect();
        assert_eq!(
            picked,
            [
                "Host-001", "Host-005", "Host-042", "Host-060", "Host-061", "Host-062", "Host-063",
                "host-005",
            ]
        );
        let err = select(&all, &["host-001".into(), "missing-1".into()])
            .unwrap_err()
            .to_string();
        assert!(err.contains("missing-1"), "{err}");
    }
}
