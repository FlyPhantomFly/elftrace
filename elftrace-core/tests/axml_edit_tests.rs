//! Editable binary XML: round-trip, Android attribute order and resource map
//! placement, typed values, CDATA and namespaces, and strict refusal of damage.

mod common;

use elftrace::axml::edit::{BinaryXml, XmlAttr, XmlChild, XmlNode, ANDROID_NS};
use elftrace::{apk, axml, manifest};

const BOOL: u8 = 0x12;

fn fixture_manifest() -> Vec<u8> {
    let path = common::fixture("sample.apk");
    let bytes = std::fs::read(path).unwrap();
    let package = apk::open("sample.apk", &bytes).unwrap();
    let entry = package
        .entries
        .iter()
        .find(|e| e.name == "AndroidManifest.xml")
        .unwrap();
    apk::extract(&bytes, entry).unwrap()
}

fn attr_at(bytes: &[u8], offset: usize, index: usize) -> (u32, u32, u32, u8, u32) {
    let u32_at = |o: usize| u32::from_le_bytes(bytes[o..o + 4].try_into().unwrap());
    let u16_at = |o: usize| u16::from_le_bytes(bytes[o..o + 2].try_into().unwrap());
    let ast = u16_at(offset + 24) as usize;
    let asz = u16_at(offset + 26) as usize;
    let p = offset + 16 + ast + index * asz;
    (
        u32_at(p),
        u32_at(p + 4),
        u32_at(p + 8),
        bytes[p + 15],
        u32_at(p + 16),
    )
}

#[test]
fn fixture_manifest_round_trips_without_losing_elements_or_facts() {
    let original = fixture_manifest();
    let doc = BinaryXml::parse(&original).unwrap();
    assert_eq!(doc.root.name, "manifest");
    let written = doc.to_bytes().unwrap();
    let before = manifest::parse(&original).unwrap();
    let after = manifest::parse(&written).unwrap();
    assert_eq!(
        serde_json::to_value(&before).unwrap(),
        serde_json::to_value(&after).unwrap()
    );
    assert_eq!(after.components.len(), before.components.len());

    // Parse the written bytes again: the output is a fixed point of write.
    let doc2 = BinaryXml::parse(&written).unwrap();
    assert_eq!(doc2.to_bytes().unwrap(), written);
}

#[test]
fn added_framework_attributes_land_in_the_resource_map_and_before_unmapped_names() {
    let original = fixture_manifest();
    let mut doc = BinaryXml::parse(&original).unwrap();
    assert!(doc.root.attribute_split_none_for_test());
    let app = doc.root.child_mut("application").unwrap();
    app.set_attr(XmlAttr::bool("debuggable", 0x0101_000f, true));
    app.set_attr(XmlAttr::bool("usesCleartextTraffic", 0x0101_04ec, true));
    app.set_attr(XmlAttr::reference(
        "networkSecurityConfig",
        0x0101_0527,
        0x7f01_00aa,
    ));
    doc.ensure_android_namespace();
    let bytes = doc.to_bytes().unwrap();
    let facts = manifest::parse(&bytes).unwrap();
    assert_eq!(facts.debuggable, Some(true));
    assert_eq!(facts.uses_cleartext_traffic, Some(true));

    // Walk the written chunks to find <application> and check attribute order
    // and resource-map slots the way ResXMLParser does.
    let mut offset = u16::from_le_bytes(bytes[2..4].try_into().unwrap()) as usize;
    let mut ids: Vec<u32> = Vec::new();
    let mut pool_count = 0usize;
    while offset + 8 <= bytes.len() {
        let kind = u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap());
        let size = u32::from_le_bytes(bytes[offset + 4..offset + 8].try_into().unwrap()) as usize;
        if kind == 0x0001 {
            pool_count =
                u32::from_le_bytes(bytes[offset + 8..offset + 12].try_into().unwrap()) as usize;
        } else if kind == 0x0180 {
            let hs = u16::from_le_bytes(bytes[offset + 2..offset + 4].try_into().unwrap()) as usize;
            for c in bytes[offset + hs..offset + size].chunks_exact(4) {
                ids.push(u32::from_le_bytes(c.try_into().unwrap()));
            }
        } else if kind == 0x0102 {
            let name_idx =
                u32::from_le_bytes(bytes[offset + 20..offset + 24].try_into().unwrap()) as usize;
            // element name is in the tail; identify <application> by its debuggable attr
            let count =
                u16::from_le_bytes(bytes[offset + 28..offset + 30].try_into().unwrap()) as usize;
            let has_debug = (0..count).any(|i| {
                attr_at(&bytes, offset, i).4 == 0x7f01_00aa
                    || attr_at(&bytes, offset, i).1 < ids.len() as u32
                        && ids[attr_at(&bytes, offset, i).1 as usize] == 0x0101_000f
            });
            if has_debug {
                assert!(
                    name_idx >= ids.len(),
                    "element names live outside resource map"
                );
                let mut last_id = 0u32;
                let mut seen_unmapped = false;
                for i in 0..count {
                    let (ns, name, raw, ty, data) = attr_at(&bytes, offset, i);
                    let rid = if (name as usize) < ids.len() {
                        ids[name as usize]
                    } else {
                        0
                    };
                    if rid == 0 {
                        seen_unmapped = true;
                    } else {
                        assert!(!seen_unmapped, "mapped attribute after unmapped one");
                        assert!(rid >= last_id, "resource ids not ascending");
                        last_id = rid;
                    }
                    assert!(ns == u32::MAX || (ns as usize) < pool_count);
                    assert!(name < pool_count as u32);
                    if ty == 0x03 {
                        assert_eq!(raw, data);
                        assert_ne!(raw, u32::MAX);
                    }
                    if rid == 0x0101_0527 {
                        assert_eq!(ty, 0x01);
                        assert_eq!(data, 0x7f01_00aa);
                    }
                }
                let debug = app_attr_bool(&bytes, offset, &ids, 0x0101_000f);
                assert_eq!(debug, Some(true));
            }
        }
        offset += size;
    }
}

fn app_attr_bool(bytes: &[u8], offset: usize, ids: &[u32], target: u32) -> Option<bool> {
    let count = u16::from_le_bytes(bytes[offset + 28..offset + 30].try_into().unwrap()) as usize;
    for i in 0..count {
        let (_, name, _, ty, data) = attr_at(bytes, offset, i);
        let rid = if (name as usize) < ids.len() {
            ids[name as usize]
        } else {
            0
        };
        if rid == target && ty == BOOL {
            return Some(data != 0);
        }
    }
    None
}

trait TestHelper {
    fn attribute_split_none_for_test(&self) -> bool;
}
impl TestHelper for XmlNode {
    fn attribute_split_none_for_test(&self) -> bool {
        self.text("split").is_none()
    }
}

#[test]
fn strings_utf8_and_utf16_lengths_and_cdata_and_id_index_survive() {
    for utf8 in [true, false] {
        let mut root = XmlNode::new("root");
        root.set_attr(XmlAttr::plain_string("short", "abc"));
        let long: String = "é".repeat(200);
        root.set_attr(XmlAttr::plain_string("long", &long));
        let emoji = "🙂".repeat(70);
        root.set_attr(XmlAttr::plain_string("emoji", &emoji));
        root.id_index = 2; // 1-based index of "long" attribute

        let mut child = XmlNode::new("domain");
        child.ns = Some("urn:example".to_string());
        child.children.push(XmlChild::Text {
            text: "example.com".to_string(),
            ty: 0x03,
            data: 0,
            line: 4,
            comment: u32::MAX,
        });
        root.push_child(child);

        let mut doc = BinaryXml::new(root);
        doc.utf8 = utf8;
        let bytes = doc.to_bytes().unwrap();
        let parsed = BinaryXml::parse(&bytes).unwrap();
        assert_eq!(parsed.root.attrs.len(), 3);
        assert_eq!(parsed.root.attr(0, "short").unwrap().string, "abc");
        assert_eq!(parsed.root.attr(0, "long").unwrap().string, long);
        assert_eq!(parsed.root.attr(0, "emoji").unwrap().string, emoji);
        let domain = parsed.root.child("domain").unwrap();
        assert_eq!(domain.ns.as_deref(), Some("urn:example"));
        match &domain.children[0] {
            XmlChild::Text { text, .. } => assert_eq!(text, "example.com"),
            other => panic!("expected text, got {other:?}"),
        }
        // Find "long" in written order: attributes are unmapped so original order kept.
        let p = parsed
            .root
            .attrs
            .iter()
            .position(|a| a.name == "long")
            .unwrap();
        assert_eq!(parsed.root.id_index as usize, p + 1);
        // Re-serialize is byte-identical.
        assert_eq!(parsed.to_bytes().unwrap(), bytes);
        // General parser also sees all three attributes.
        let generic = axml::parse(&bytes).unwrap();
        assert_eq!(generic.text("emoji").as_deref(), Some(emoji.as_str()));
    }
}

#[test]
fn mapped_attribute_names_are_unmapped_lookalikes_replaced_and_sorted() {
    let original = fixture_manifest();
    let mut doc = BinaryXml::parse(&original).unwrap();
    let app = doc.root.child_mut("application").unwrap();
    // An obfuscated unmapped attribute named debuggable must be replaced, not duplicated.
    app.attrs.push(XmlAttr {
        ns: Some(ANDROID_NS.to_string()),
        name: "debuggable".to_string(),
        resource_id: 0,
        ty: 0x12,
        data: 0,
        string: String::new(),
        raw: None,
    });
    app.set_attr(XmlAttr::bool("debuggable", 0x0101_000f, true));
    assert_eq!(
        app.attrs.iter().filter(|a| a.name == "debuggable").count(),
        1
    );
    let bytes = doc.to_bytes().unwrap();
    let facts = manifest::parse(&bytes).unwrap();
    assert_eq!(facts.debuggable, Some(true));
}

#[test]
fn strict_parser_refuses_damage_instead_of_dropping_pieces() {
    let original = fixture_manifest();
    for cut in [16, 40, 200, original.len() / 2, original.len() - 7] {
        assert!(
            BinaryXml::parse(&original[..cut]).is_err(),
            "cut at {cut} accepted"
        );
    }
    // Corrupt an element's name index to point past the pool.
    let mut bad = original.clone();
    let mut offset = u16::from_le_bytes(bad[2..4].try_into().unwrap()) as usize;
    while offset + 8 <= bad.len() {
        let kind = u16::from_le_bytes(bad[offset..offset + 2].try_into().unwrap());
        let size = u32::from_le_bytes(bad[offset + 4..offset + 8].try_into().unwrap()) as usize;
        if kind == 0x0102 {
            bad[offset + 20..offset + 24].copy_from_slice(&999_999u32.to_le_bytes());
            assert!(BinaryXml::parse(&bad).is_err());
            break;
        }
        offset += size.max(8);
    }
    // An attribute table extending past its element chunk is refused.
    let mut bad2 = original.clone();
    let mut off = u16::from_le_bytes(bad2[2..4].try_into().unwrap()) as usize;
    while off + 36 <= bad2.len() {
        let kind = u16::from_le_bytes(bad2[off..off + 2].try_into().unwrap());
        let size = u32::from_le_bytes(bad2[off + 4..off + 8].try_into().unwrap()) as usize;
        if kind == 0x0102 {
            bad2[off + 28..off + 30].copy_from_slice(&100u16.to_le_bytes());
            assert!(BinaryXml::parse(&bad2).is_err());
            break;
        }
        off += size.max(8);
    }
}

#[test]
fn deep_nesting_and_duplicate_attributes_are_bounded_and_clean() {
    let mut node = XmlNode::new("a");
    node.attrs.push(XmlAttr::plain_string("x", "1"));
    node.attrs.push(XmlAttr::plain_string("x", "2"));
    assert_eq!(node.attrs.len(), 2);
    node.set_attr(XmlAttr::plain_string("x", "3"));
    assert_eq!(node.attrs.len(), 1);
    assert_eq!(node.attr(0, "x").unwrap().string, "3");

    let mut deep = XmlNode::new("0");
    let mut cur = &mut deep;
    for i in 1..300 {
        cur.push_child(XmlNode::new(&i.to_string()));
        cur = match cur.children.last_mut().unwrap() {
            XmlChild::Node(n) => n,
            _ => unreachable!(),
        };
    }
    let doc = BinaryXml::new(deep);
    assert!(doc.to_bytes().is_err());
}

#[test]
fn set_attr_keeps_id_class_and_style_indices_on_final_positions() {
    let app_id = || XmlAttr {
        ns: Some(ANDROID_NS.to_string()),
        name: "appId".to_string(),
        resource_id: 0x7f01_0001,
        ty: 0x12,
        data: u32::MAX,
        string: String::new(),
        raw: None,
    };
    let mut node = XmlNode::new("view");
    node.set_attr(XmlAttr::bool("exported", 0x0101_0010, false));
    node.set_attr(XmlAttr::plain_string("plain", "x"));
    node.set_attr(app_id());
    assert_eq!(node.attrs[2].resource_id, 0x7f01_0001);
    node.id_index = 3; // 1-based index of appId
    node.class_index = 2; // plain
    node.style_index = 3;

    // Replace the FIRST attribute (before all three indexed attributes).
    node.set_attr(XmlAttr::bool("exported", 0x0101_0010, true));
    assert_eq!(
        (node.id_index, node.class_index, node.style_index),
        (3, 2, 3)
    );

    // Replace the indexed attribute itself (same value change, attribute replaced).
    node.set_attr(app_id());
    assert_eq!(
        node.id_index, 3,
        "replacing indexed attr keeps idIndex on its slot"
    );

    let doc = BinaryXml::new(node);
    let bytes = doc.to_bytes().unwrap();
    let parsed = BinaryXml::parse(&bytes).unwrap();
    assert_eq!(
        parsed.root.attrs[parsed.root.id_index as usize - 1].resource_id,
        0x7f01_0001
    );
    assert_eq!(
        parsed.root.attrs[parsed.root.class_index as usize - 1].name,
        "plain"
    );

    // Insert a brand-new attribute at position via set_attr on absent key: appends at end;
    // index still points at appId. Also test replacing attr at index 0 when id_index=1.
    let mut other = XmlNode::new("v");
    other.set_attr(app_id());
    other.id_index = 1;
    other.set_attr(XmlAttr::plain_string("z", "1"));
    assert_eq!(other.id_index, 1);
    let other_doc = BinaryXml::new(other);
    let b2 = other_doc.to_bytes().unwrap();
    let p2 = BinaryXml::parse(&b2).unwrap();
    assert_eq!(p2.root.id_index, 1);
    assert_eq!(p2.root.attrs[0].resource_id, 0x7f01_0001);
}

#[test]
fn strict_rejects_unclosed_elements_at_eof_and_stray_end_tag() {
    let original = fixture_manifest();
    // Cut right before the last END_ELEMENT chunk (</manifest>), updating root size.
    let mut last_end = None;
    let mut pos = u16::from_le_bytes(original[2..4].try_into().unwrap()) as usize;
    while pos + 8 <= original.len() {
        let kind = u16::from_le_bytes(original[pos..pos + 2].try_into().unwrap());
        let size = u32::from_le_bytes(original[pos + 4..pos + 8].try_into().unwrap()) as usize;
        if kind == 0x0103 {
            last_end = Some(pos);
        }
        pos += size;
    }
    let cut = last_end.unwrap();
    let mut truncated = original[..cut].to_vec();
    let tlen = truncated.len() as u32;
    truncated[4..8].copy_from_slice(&tlen.to_le_bytes());
    assert!(
        BinaryXml::parse(&truncated).is_err(),
        "unclosed manifest at EOF accepted"
    );

    // Build a document with string pool, resource map, then one END_ELEMENT with no open element.
    let mut prefix_end = u16::from_le_bytes(original[2..4].try_into().unwrap()) as usize;
    loop {
        let kind = u16::from_le_bytes(original[prefix_end..prefix_end + 2].try_into().unwrap());
        let size = u32::from_le_bytes(original[prefix_end + 4..prefix_end + 8].try_into().unwrap())
            as usize;
        if kind == 0x0100 || kind == 0x0102 {
            break;
        }
        prefix_end += size;
    }
    let mut stray = original[..prefix_end].to_vec();
    let start = stray.len();
    stray.extend_from_slice(&0x0103u16.to_le_bytes());
    stray.extend_from_slice(&16u16.to_le_bytes());
    stray.extend_from_slice(&24u32.to_le_bytes());
    stray.extend_from_slice(&1u32.to_le_bytes());
    stray.extend_from_slice(&u32::MAX.to_le_bytes());
    stray.extend_from_slice(&u32::MAX.to_le_bytes());
    stray.extend_from_slice(&u32::MAX.to_le_bytes()); // name idx NO_INDEX -> error too, use valid index below
                                                      // use a valid pool string index (0)
    stray[start + 20..start + 24].copy_from_slice(&0u32.to_le_bytes());
    let total = (stray.len() as u32).to_le_bytes();
    stray[4..8].copy_from_slice(&total);
    assert!(
        BinaryXml::parse(&stray).is_err(),
        "stray END_ELEMENT accepted"
    );
}

#[test]
fn oversize_strings_over_15_bit_lengths_are_refused() {
    for utf8 in [true, false] {
        let mut root = XmlNode::new("r");
        root.set_attr(XmlAttr::plain_string("big", &"a".repeat(40_000)));
        let mut doc = BinaryXml::new(root);
        doc.utf8 = utf8;
        assert!(
            doc.to_bytes().is_err(),
            "40k string accepted in utf8={utf8}"
        );
    }
}
