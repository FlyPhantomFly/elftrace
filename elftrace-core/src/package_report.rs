//! What a package declares and names, as JSON: the `apk_components` and
//! `apk_resources` tools and the app's package screen read the same rows.

use crate::manifest::Manifest;
use crate::resources::{Name, Table, Value as Resource};
use serde_json::{json, Value};

/// Which components to list; an empty choice lists them all.
#[derive(Default)]
pub struct ComponentQuery {
    pub kind: Option<String>,
    pub filter: Option<String>,
    pub exported_only: bool,
}

/// Declared components with the attributes that decide who can reach them.
/// `concerns` only lists review leads, never a proven vulnerability.
pub fn components(facts: &Manifest, query: &ComponentQuery, limit: usize) -> Value {
    let kind = query.kind.as_ref().map(|k| k.trim().to_ascii_lowercase());
    let search = query.filter.as_ref().map(|f| f.to_ascii_lowercase());
    let matched: Vec<_> = facts
        .components
        .iter()
        .filter(|c| kind.as_ref().is_none_or(|kind| c.kind == *kind))
        .filter(|c| {
            search.as_ref().is_none_or(|text| {
                std::iter::once(&c.name)
                    .chain(&c.deep_links)
                    .chain(&c.authorities)
                    .any(|item| item.to_ascii_lowercase().contains(text))
            })
        })
        .filter(|c| !query.exported_only || c.effective_exported)
        .collect();
    json!({
        "package": facts.package,
        "total": matched.len(),
        "returned": matched.len().min(limit),
        "truncated": matched.len() > limit,
        "surface": facts.surface,
        "components": &matched[..matched.len().min(limit)],
    })
}

/// Which resources to list: one id, or a page of those that match.
#[derive(Default)]
pub struct ResourceQuery {
    pub id: Option<String>,
    pub filter: Option<String>,
    pub type_name: Option<String>,
    pub offset: usize,
    /// Values as text to read, in `text`, instead of `value`.
    pub as_text: bool,
}

/// Named resources of a table with their values, bags spelled out.
pub fn resources(table: &Table, query: &ResourceQuery, limit: usize) -> Result<Value, String> {
    let counts = table.type_counts();
    let mut error = None;
    let mut truncated = false;
    let row = |id: u32, name: Option<&Name>, value: Option<&Resource>| {
        let mut row = json!({
            "id": format!("0x{id:08x}"),
            "package": name.map(|name| &name.package),
            "type": name.map(|name| &name.type_name),
            "name": name.map(|name| &name.name),
        });
        if query.as_text {
            row["text"] = json!(value.map(|value| text(table, value)));
        } else {
            row["value"] = json!(value.map(|value| spelled(table, value)));
        }
        row
    };
    let rows: Vec<Value> = match &query.id {
        Some(text) => {
            let id = parse_id(text)?;
            match (table.name_of(id), table.get(id)) {
                (None, None) => {
                    error = Some(format!("no resource with id 0x{id:08x} in this table"));
                    Vec::new()
                }
                // A table with its names stripped still resolves values.
                (name, value) => vec![row(id, name, value.as_ref())],
            }
        }
        None => {
            let end = query.offset.saturating_add(limit);
            let mut found = table.list(
                query.filter.as_deref(),
                query.type_name.as_deref(),
                end.saturating_add(1),
            );
            truncated = found.len() > end;
            found.truncate(end);
            found
                .into_iter()
                .skip(query.offset)
                .map(|found| row(found.id, table.name_of(found.id), found.value.as_ref()))
                .collect()
        }
    };
    Ok(json!({
        "total": table.entry_count(),
        "named": counts.values().sum::<usize>(),
        "types": counts,
        "returned": rows.len(),
        "truncated": truncated,
        "resources": rows,
        "error": error,
    }))
}

fn spelled(table: &Table, value: &Resource) -> Value {
    let Resource::Bag(bag) = value else {
        return json!(value);
    };
    let items: Vec<Value> = bag
        .items
        .iter()
        .map(|item| json!({"name": table.item_name(item.key), "value": item.value}))
        .collect();
    json!({"kind": "bag", "value": {
        "parent": bag.parent.map(|id| table.item_name(id)),
        "items": items,
    }})
}

/// Items of an array or a style shown as text before the rest is only counted.
const TEXT_ITEMS: usize = 100;

fn text(table: &Table, value: &Resource) -> String {
    let named = |mark: char, id: u32| match table.name_of(id) {
        Some(name) => format!("{mark}{}/{}", name.type_name, name.name),
        None => format!("{mark}0x{id:08x}"),
    };
    match value {
        Resource::Ref(id) => named('@', *id),
        Resource::Attribute(id) => named('?', *id),
        Resource::Bag(bag) => {
            let mut lines: Vec<String> = bag
                .items
                .iter()
                .take(TEXT_ITEMS)
                .map(|item| {
                    let value = match &item.value {
                        Resource::Bag(inner) => {
                            crate::plural(inner.items.len() as u64, "item", "items")
                        }
                        value => text(table, value),
                    };
                    format!("{} = {value}", table.item_name(item.key))
                })
                .collect();
            if bag.items.len() > TEXT_ITEMS {
                lines.push(format!("and {} more", bag.items.len() - TEXT_ITEMS));
            }
            lines.join("\n")
        }
        other => other.display(),
    }
}

/// A resource id as `0x7f010000` (hex) or `2130903040` (decimal).
fn parse_id(text: &str) -> Result<u32, String> {
    let trimmed = text.trim();
    let parsed = match trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        Some(hex) => u32::from_str_radix(hex, 16),
        None => trimmed.parse::<u32>(),
    };
    parsed.map_err(|_| format!("'{text}' is not a resource id: use 0x7f010000 or a decimal id"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> (crate::apk::Package, Vec<u8>) {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/sample.apk");
        let bytes = std::fs::read(path).unwrap();
        (crate::apk::open(path, &bytes).unwrap(), bytes)
    }

    #[test]
    fn components_are_filtered_and_cut() {
        let (package, bytes) = sample();
        let facts = crate::apk::manifest(&package, &bytes).unwrap();
        let all = components(&facts, &ComponentQuery::default(), 1000);
        let count = facts.components.len();
        assert!(count > 0);
        assert_eq!(all["total"], count);
        assert_eq!(all["truncated"], false);
        let none = components(&facts, &ComponentQuery::default(), 0);
        assert_eq!(none["returned"], 0);
        assert_eq!(none["truncated"], true);
        let name = facts.components[0].name.to_uppercase();
        let one = ComponentQuery {
            filter: Some(name),
            kind: Some(format!(" {} ", facts.components[0].kind.to_uppercase())),
            exported_only: false,
        };
        assert_eq!(components(&facts, &one, 10)["total"], 1);
    }

    #[test]
    fn resource_pages_join_up_and_an_id_finds_one() {
        let (package, bytes) = sample();
        let table = crate::apk::resource_table(&package, &bytes).unwrap();
        let all = resources(&table, &ResourceQuery::default(), 2000).unwrap();
        let rows = all["resources"].as_array().unwrap();
        assert!(!rows.is_empty());
        let mut joined = Vec::new();
        loop {
            let query = ResourceQuery {
                offset: joined.len(),
                ..Default::default()
            };
            let page = resources(&table, &query, 1).unwrap();
            joined.extend(page["resources"].as_array().unwrap().iter().cloned());
            if page["truncated"] == false {
                break;
            }
        }
        assert_eq!(&joined, rows);
        let by_id = |id: &str| {
            let query = ResourceQuery {
                id: Some(id.into()),
                ..Default::default()
            };
            resources(&table, &query, 1)
        };
        assert_eq!(
            by_id(rows[0]["id"].as_str().unwrap()).unwrap()["resources"][0],
            rows[0]
        );
        assert!(by_id("0x7fffffff").unwrap()["error"].is_string());
        assert!(by_id("lots").is_err());
    }

    #[test]
    fn values_read_as_text() {
        use crate::resources::{Bag, BagItem};
        let (package, bytes) = sample();
        let table = crate::apk::resource_table(&package, &bytes).unwrap();
        let id = table.id_of("string", "app_name").unwrap();
        assert_eq!(text(&table, &Resource::Ref(id)), "@string/app_name");
        assert_eq!(text(&table, &Resource::Attribute(1)), "?0x00000001");
        let items = vec![
            BagItem {
                key: id,
                value: Resource::Dimension("16dp".into())
            };
            TEXT_ITEMS + 2
        ];
        let bag = text(
            &table,
            &Resource::Bag(Bag {
                parent: None,
                items,
            }),
        );
        let line = format!("{} = 16dp", table.item_name(id));
        assert!(bag.starts_with(&line), "{bag}");
        assert!(bag.ends_with("\nand 2 more"), "{bag}");
        let query = ResourceQuery {
            filter: Some("app_name".into()),
            as_text: true,
            ..Default::default()
        };
        let row = &resources(&table, &query, 5).unwrap()["resources"][0];
        assert_eq!(row["text"], "ELFTrace fixture");
        assert!(row.get("value").is_none());
    }
}
