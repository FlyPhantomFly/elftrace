//! Manifest switches before a rebuild: debuggable, cleartext traffic, exported
//! components and user CA trust, for apps with and without networkSecurityConfig,
//! across base and split manifests, plus idempotence and hostile inputs.

mod common;

use elftrace::apk;
use elftrace::axml::edit::{BinaryXml, XmlAttr, XmlChild, XmlNode};
use elftrace::manifest::edit::{plan, ManifestEdits};
use elftrace::resources;
use std::collections::BTreeMap;
use std::panic::{catch_unwind, AssertUnwindSafe};

fn fixture_apk(name: &str) -> Vec<u8> {
    std::fs::read(common::fixture(name)).unwrap()
}

fn member_bytes(apk_bytes: &[u8], name: &str) -> Vec<u8> {
    let package = apk::open("m.apk", apk_bytes).unwrap();
    let entry = package
        .entries
        .iter()
        .find(|e| e.name == name)
        .unwrap_or_else(|| panic!("no member {name}"));
    apk::extract(apk_bytes, entry).unwrap()
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// Build a small stored zip in memory, keeping insertion order.
fn build_zip(entries: &BTreeMap<String, Vec<u8>>) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        let crc = crc32(data);
        let offset = out.len() as u32;
        push_u32(&mut out, 0x0403_4b50);
        push_u16(&mut out, 20);
        push_u16(&mut out, 0);
        push_u16(&mut out, 0); // stored
        push_u16(&mut out, 0);
        push_u16(&mut out, 0x21);
        push_u32(&mut out, crc);
        push_u32(&mut out, data.len() as u32);
        push_u32(&mut out, data.len() as u32);
        push_u16(&mut out, name_bytes.len() as u16);
        push_u16(&mut out, 0);
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        push_u32(&mut central, 0x0201_4b50);
        push_u16(&mut central, 20);
        push_u16(&mut central, 20);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0x21);
        push_u32(&mut central, crc);
        push_u32(&mut central, data.len() as u32);
        push_u32(&mut central, data.len() as u32);
        push_u16(&mut central, name_bytes.len() as u16);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u32(&mut central, 0);
        push_u32(&mut central, offset);
        central.extend_from_slice(name_bytes);
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    push_u32(&mut out, 0x0605_4b50);
    push_u16(&mut out, 0);
    push_u16(&mut out, 0);
    push_u16(&mut out, entries.len() as u16);
    push_u16(&mut out, entries.len() as u16);
    push_u32(&mut out, cd_size);
    push_u32(&mut out, cd_offset);
    push_u16(&mut out, 0);
    out
}

/// Rebuild an in-memory copy of an APK with a plan's member edits applied.
fn apply_plan_to_zip(
    original_apk: &[u8],
    part_changes: &elftrace::manifest::edit::PartMemberChanges,
) -> Vec<u8> {
    let package = apk::open("orig.apk", original_apk).unwrap();
    let mut entries = BTreeMap::new();
    for e in &package.entries {
        // Skip signature files as ApkRewriter does.
        if e.name.starts_with("META-INF/")
            && (e.name.ends_with(".RSA")
                || e.name.ends_with(".SF")
                || e.name.ends_with("MANIFEST.MF"))
        {
            continue;
        }
        entries.insert(e.name.clone(), apk::extract(original_apk, e).unwrap());
    }
    for (k, v) in &part_changes.replacements {
        assert!(
            entries.contains_key(k),
            "replacement {k} must already exist"
        );
        entries.insert(k.clone(), v.clone());
    }
    for (k, v) in &part_changes.additions {
        assert!(!entries.contains_key(k), "addition {k} must be new");
        entries.insert(k.clone(), v.clone());
    }
    build_zip(&entries)
}

fn nsc_path_of(manifest_bytes: &[u8], table: &resources::Table) -> Option<String> {
    let doc = BinaryXml::parse(manifest_bytes).unwrap();
    let id = doc
        .root
        .child("application")
        .and_then(|a| a.reference_id(0x0101_0527, "networkSecurityConfig"))?;
    table.text(id)
}

#[test]
fn all_four_switches_on_app_without_nsc_and_without_xml_type() {
    let original = fixture_apk("manifest_nsc_plain.apk");
    let edits = ManifestEdits {
        debuggable: Some(true),
        cleartext: Some(true),
        exported: Some(true),
        trust_user_certs: Some(true),
    };
    let p = plan(&[("base.apk".to_string(), &original)], &edits).unwrap();
    assert!(!p.is_empty());
    assert_eq!(p.parts.len(), 1);
    let changes = &p.parts[0].1;
    assert!(changes.replacements.contains_key("AndroidManifest.xml"));
    assert!(changes.replacements.contains_key("resources.arsc"));
    assert_eq!(changes.additions.len(), 1);

    let diff_text = p.diff.lines.join("\n");
    assert!(diff_text.contains("android:debuggable"), "{diff_text}");
    assert!(
        diff_text.contains("android:usesCleartextTraffic"),
        "{diff_text}"
    );
    assert!(diff_text.contains("android:exported"), "{diff_text}");
    assert!(
        diff_text.contains("android:networkSecurityConfig"),
        "{diff_text}"
    );
    assert!(diff_text.contains(".HiddenActivity"), "{diff_text}");

    // Run the planned bytes through a zip round trip and parse them fresh.
    let rebuilt = apply_plan_to_zip(&original, changes);
    let manifest = member_bytes(&rebuilt, "AndroidManifest.xml");
    let arsc = member_bytes(&rebuilt, "resources.arsc");
    let table = resources::parse(&arsc).unwrap();
    let facts = elftrace::manifest::parse_with(&manifest, Some(&table)).unwrap();
    assert_eq!(facts.debuggable, Some(true));
    assert_eq!(facts.uses_cleartext_traffic, Some(true));
    assert!(!facts.components.is_empty());
    assert!(facts
        .components
        .iter()
        .all(|c| c.exported == Some(true) && c.effective_exported));

    // Manifest points at the new NSC resource, which resolves to the new zip entry.
    let nsc_path = nsc_path_of(&manifest, &table).expect("networkSecurityConfig ref resolves");
    let nsc_xml = member_bytes(&rebuilt, &nsc_path);
    let nsc_doc = BinaryXml::parse(&nsc_xml).unwrap();
    let base_config = nsc_doc.root.child("base-config").unwrap();
    assert_eq!(
        base_config.boolean(0, "cleartextTrafficPermitted"),
        Some(true)
    );
    let ta = base_config.child("trust-anchors").unwrap();
    assert_eq!(ta.children_named("certificates").count(), 2);

    // Idempotence: applying the same switches again changes nothing.
    let second = plan(&[("base.apk".to_string(), &rebuilt)], &edits).unwrap();
    assert!(
        second.is_empty(),
        "second plan should be empty: {:?}",
        second.diff
    );
}

#[test]
fn trust_user_certs_alone_keeps_current_cleartext_behavior_in_new_nsc() {
    // Case 1: manifest usesCleartextTraffic="false" stays false in new NSC base-config.
    let plain = fixture_apk("manifest_nsc_plain.apk");
    let p = plan(
        &[("base.apk".to_string(), &plain)],
        &ManifestEdits {
            trust_user_certs: Some(true),
            ..Default::default()
        },
    )
    .unwrap();
    let rebuilt = apply_plan_to_zip(&plain, &p.parts[0].1);
    let manifest = member_bytes(&rebuilt, "AndroidManifest.xml");
    let arsc = member_bytes(&rebuilt, "resources.arsc");
    let table = resources::parse(&arsc).unwrap();
    let nsc_path = nsc_path_of(&manifest, &table).unwrap();
    let nsc_xml = member_bytes(&rebuilt, &nsc_path);
    let nsc_doc = BinaryXml::parse(&nsc_xml).unwrap();
    assert_eq!(
        nsc_doc
            .root
            .child("base-config")
            .unwrap()
            .boolean(0, "cleartextTrafficPermitted"),
        Some(false)
    );

    // Case 2: manifest usesCleartextTraffic="true" with targetSdk 34 (which NSC
    // would otherwise default to false) must stay allowed.
    let manifest_bytes = member_bytes(&plain, "AndroidManifest.xml");
    let mut doc = BinaryXml::parse(&manifest_bytes).unwrap();
    doc.root
        .child_mut("application")
        .unwrap()
        .set_attr(XmlAttr::bool("usesCleartextTraffic", 0x0101_04ec, true));
    let new_manifest = doc.to_bytes().unwrap();
    let mut entries = BTreeMap::new();
    entries.insert("AndroidManifest.xml".to_string(), new_manifest);
    entries.insert(
        "resources.arsc".to_string(),
        member_bytes(&plain, "resources.arsc"),
    );
    let custom = build_zip(&entries);

    let p2 = plan(
        &[("base.apk".to_string(), &custom)],
        &ManifestEdits {
            trust_user_certs: Some(true),
            ..Default::default()
        },
    )
    .unwrap();
    let rebuilt2 = apply_plan_to_zip(&custom, &p2.parts[0].1);
    let manifest2 = member_bytes(&rebuilt2, "AndroidManifest.xml");
    let arsc2 = member_bytes(&rebuilt2, "resources.arsc");
    let table2 = resources::parse(&arsc2).unwrap();
    let nsc_path2 = nsc_path_of(&manifest2, &table2).unwrap();
    let nsc_xml2 = member_bytes(&rebuilt2, &nsc_path2);
    let nsc_doc2 = BinaryXml::parse(&nsc_xml2).unwrap();
    assert_eq!(
        nsc_doc2
            .root
            .child("base-config")
            .unwrap()
            .boolean(0, "cleartextTrafficPermitted"),
        Some(true),
        "manifest cleartext=true must survive adding NSC"
    );
}

#[test]
fn existing_nsc_is_edited_in_place_preserving_domain_text_and_pins() {
    let original = fixture_apk("manifest_nsc_existing.apk");
    let p = plan(
        &[("base.apk".to_string(), &original)],
        &ManifestEdits {
            cleartext: Some(true),
            trust_user_certs: Some(true),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(p.parts.len(), 1);
    let changes = &p.parts[0].1;
    assert!(
        changes.additions.is_empty(),
        "no new resource added when NSC exists"
    );
    assert!(
        !changes.replacements.contains_key("resources.arsc"),
        "arsc unchanged"
    );
    assert!(changes
        .replacements
        .contains_key("res/xml/network_security_config.xml"));

    // Note the domain-config that sets cleartextTrafficPermitted itself.
    assert!(p
        .diff
        .notes
        .iter()
        .any(|n| n.contains("domain-config blocks")));

    let nsc_new = &changes.replacements["res/xml/network_security_config.xml"];
    let nsc_doc = BinaryXml::parse(nsc_new).unwrap();
    let base_config = nsc_doc.root.child("base-config").unwrap();
    assert_eq!(
        base_config.boolean(0, "cleartextTrafficPermitted"),
        Some(true)
    );
    let ta = base_config.child("trust-anchors").unwrap();
    assert_eq!(ta.children_named("certificates").count(), 2);
    let domain_config = nsc_doc.root.child("domain-config").unwrap();
    let domain = domain_config.child("domain").unwrap();
    // Text content <domain>example.com</domain> survived serialization.
    let has_text = domain
        .children
        .iter()
        .any(|c| matches!(c, XmlChild::Text { text, .. } if text == "example.com"));
    assert!(has_text, "domain text preserved");
    assert!(
        domain_config
            .child("trust-anchors")
            .unwrap()
            .children_named("certificates")
            .count()
            == 2
    );

    // Turning user trust back OFF on an app that NOW trusts user certs removes
    // user certs everywhere and keeps system.
    let trust_on_apk = apply_plan_to_zip(&original, changes);
    let off = plan(
        &[("base.apk".to_string(), &trust_on_apk)],
        &ManifestEdits {
            trust_user_certs: Some(false),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(
        !off.is_empty(),
        "turning off user trust on a user-trusting app must change bytes"
    );
    let nsc_off_bytes = &off.parts[0].1.replacements["res/xml/network_security_config.xml"];
    let off_doc = BinaryXml::parse(nsc_off_bytes).unwrap();
    fn assert_no_user(n: &XmlNode) {
        if n.name == "certificates" {
            assert_ne!(n.text("src").as_deref(), Some("user"));
        }
        if n.name == "trust-anchors" {
            assert!(n.children_named("certificates").count() >= 1);
        }
        for c in &n.children {
            if let XmlChild::Node(ch) = c {
                assert_no_user(ch);
            }
        }
    }
    assert_no_user(&off_doc.root);
}

#[test]
fn removing_user_certs_from_user_only_trust_anchors_never_leaves_empty_anchors() {
    // Hand-build an NSC that trusts ONLY user certs in base-config.
    let mut root = XmlNode::new("network-security-config");
    let mut base = XmlNode::new("base-config");
    let mut ta = XmlNode::new("trust-anchors");
    ta.push_child({
        let mut c = XmlNode::new("certificates");
        c.set_attr(XmlAttr::plain_string("src", "user"));
        c
    });
    base.push_child(ta);
    root.push_child(base);
    let nsc_bytes = BinaryXml::new(root).to_bytes().unwrap();

    // Put it into an existing fixture as its NSC xml file (replace member bytes).
    let original = fixture_apk("manifest_nsc_existing.apk");
    let manifest_doc = BinaryXml::parse(&member_bytes(&original, "AndroidManifest.xml")).unwrap();
    let orig_id = manifest_doc
        .root
        .child("application")
        .and_then(|a| a.reference_id(0x0101_0527, "networkSecurityConfig"))
        .unwrap();
    let table = resources::parse(&member_bytes(&original, "resources.arsc")).unwrap();
    let path = table.text(orig_id).unwrap();

    // Build a custom APK with this NSC XML by writing a tiny zip with original manifest,
    // modified to point to our custom file path via the existing xml resource path in arsc:
    // simpler: replace the existing NSC member inside a rebuilt zip through our zip helper.
    let mut entries = BTreeMap::new();
    let pkg = apk::open("o.apk", &original).unwrap();
    for e in &pkg.entries {
        let data = if e.name == path {
            nsc_bytes.clone()
        } else {
            apk::extract(&original, e).unwrap()
        };
        entries.insert(e.name.clone(), data);
    }
    let custom = build_zip(&entries);
    let _ = manifest_doc;

    let p = plan(
        &[("base.apk".to_string(), &custom)],
        &ManifestEdits {
            trust_user_certs: Some(false),
            ..Default::default()
        },
    )
    .unwrap();
    let out = &p.parts[0].1.replacements[&path];
    let out_doc = BinaryXml::parse(out).unwrap();
    let out_ta = out_doc
        .root
        .child("base-config")
        .unwrap()
        .child("trust-anchors")
        .unwrap();
    assert_eq!(
        out_ta.children_named("certificates").count(),
        1,
        "empty anchors must get system fallback"
    );
    assert_eq!(
        out_ta
            .children_named("certificates")
            .next()
            .unwrap()
            .text("src")
            .as_deref(),
        Some("system")
    );
}

#[test]
fn exported_off_unexports_intent_filter_components_and_warns_on_launcher() {
    let original = fixture_apk("manifest_nsc_plain.apk");
    let p = plan(
        &[("base.apk".to_string(), &original)],
        &ManifestEdits {
            exported: Some(false),
            ..Default::default()
        },
    )
    .unwrap();
    let rebuilt = apply_plan_to_zip(&original, &p.parts[0].1);
    let manifest = member_bytes(&rebuilt, "AndroidManifest.xml");
    let facts = elftrace::manifest::parse(&manifest).unwrap();
    assert!(facts
        .components
        .iter()
        .all(|c| c.exported == Some(false) && !c.effective_exported));
    assert!(p.diff.notes.iter().any(|n| n.contains("launcher activity")));
}

#[test]
fn splits_get_component_export_edits_but_not_base_application_flags() {
    let base_apk = fixture_apk("manifest_nsc_plain.apk");
    let base_manifest = member_bytes(&base_apk, "AndroidManifest.xml");
    let mut split_doc = BinaryXml::parse(&base_manifest).unwrap();
    split_doc
        .root
        .set_attr(XmlAttr::plain_string("split", "config.arm64_v8a"));
    // Rename package stays same; add one service unique to the split.
    let app = split_doc.root.child_mut("application").unwrap();
    let mut svc = XmlNode::new("service");
    svc.set_attr(XmlAttr::framework_string(
        "name",
        0x0101_0003,
        "io.elftrace.fixture.nscplain.SplitService",
    ));
    svc.set_attr(XmlAttr::bool("exported", 0x0101_0010, false));
    app.push_child(svc);
    let split_manifest = split_doc.to_bytes().unwrap();
    let mut split_entries = BTreeMap::new();
    split_entries.insert("AndroidManifest.xml".to_string(), split_manifest);
    let split_apk = build_zip(&split_entries);

    let p = plan(
        &[
            ("base.apk".to_string(), &base_apk[..]),
            ("split_config.arm64_v8a.apk".to_string(), &split_apk[..]),
        ],
        &ManifestEdits {
            debuggable: Some(true),
            exported: Some(true),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(p.parts.len(), 2, "both base and split manifests change");
    let base_changes = p.parts.iter().find(|(i, _)| *i == 0).unwrap();
    let split_changes = p.parts.iter().find(|(i, _)| *i == 1).unwrap();
    let base_facts =
        elftrace::manifest::parse(&base_changes.1.replacements["AndroidManifest.xml"]).unwrap();
    let split_facts =
        elftrace::manifest::parse(&split_changes.1.replacements["AndroidManifest.xml"]).unwrap();
    assert_eq!(base_facts.debuggable, Some(true));
    assert_eq!(
        split_facts.debuggable, None,
        "split <application> does not get debuggable added"
    );
    assert!(split_facts
        .components
        .iter()
        .all(|c| c.exported == Some(true)));
    assert!(split_facts
        .components
        .iter()
        .any(|c| c.name.ends_with("SplitService")));
}

#[test]
fn empty_switches_change_nothing_and_never_touch_arsc() {
    let original = fixture_apk("manifest_nsc_withxml.apk");
    let p = plan(
        &[("m.apk".to_string(), &original)],
        &ManifestEdits::default(),
    )
    .unwrap();
    assert!(p.is_empty());
    assert!(p.diff.lines.is_empty() && p.diff.notes.is_empty());
}

#[test]
fn mutated_manifests_apks_and_arsc_never_panic_in_planner() {
    let base = fixture_apk("manifest_nsc_withxml.apk");
    let base_manifest = member_bytes(&base, "AndroidManifest.xml");
    let base_arsc = member_bytes(&base, "resources.arsc");
    let edits = ManifestEdits {
        debuggable: Some(true),
        cleartext: Some(true),
        exported: Some(true),
        trust_user_certs: Some(true),
    };
    let mut state: u64 = 0x1234_5678_9abc_def1;
    let mut next = || {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state.wrapping_mul(0x2545_F491_4F6C_DD1D)
    };
    for round in 0..1500 {
        match round % 3 {
            0 => {
                // Mutate raw APK zip bytes.
                let mut m = base.clone();
                for _ in 0..(1 + next() % 8) {
                    let at = (next() as usize) % m.len();
                    m[at] = (next() & 0xff) as u8;
                }
                assert!(catch_unwind(AssertUnwindSafe(|| {
                    let _ = plan(&[("m.apk".to_string(), &m[..])], &edits);
                }))
                .is_ok());
            }
            1 => {
                // Mutate manifest bytes inside a fresh valid zip so AXML parser is reached.
                let mut m = base_manifest.clone();
                for _ in 0..(1 + next() % 6) {
                    let at = (next() as usize) % m.len();
                    m[at] = (next() & 0xff) as u8;
                }
                let mut entries = BTreeMap::new();
                entries.insert("AndroidManifest.xml".to_string(), m);
                entries.insert("resources.arsc".to_string(), base_arsc.clone());
                let zipped = build_zip(&entries);
                assert!(catch_unwind(AssertUnwindSafe(|| {
                    let _ = plan(&[("m.apk".to_string(), &zipped[..])], &edits);
                }))
                .is_ok());
            }
            _ => {
                // Mutate ARSC inside a valid zip with original manifest.
                let mut a = base_arsc.clone();
                for _ in 0..(1 + next() % 10) {
                    let at = (next() as usize) % a.len();
                    a[at] = (next() & 0xff) as u8;
                }
                let mut entries = BTreeMap::new();
                entries.insert("AndroidManifest.xml".to_string(), base_manifest.clone());
                entries.insert("resources.arsc".to_string(), a);
                let zipped = build_zip(&entries);
                assert!(catch_unwind(AssertUnwindSafe(|| {
                    let _ = plan(&[("m.apk".to_string(), &zipped[..])], &edits);
                }))
                .is_ok());
            }
        }
    }
}

#[test]
fn labels_passed_by_caller_appear_in_diff_instead_of_paths() {
    let base_apk = fixture_apk("manifest_nsc_plain.apk");
    let split_manifest = {
        let m = member_bytes(&base_apk, "AndroidManifest.xml");
        let mut d = BinaryXml::parse(&m).unwrap();
        d.root
            .set_attr(XmlAttr::plain_string("split", "config.arm64_v8a"));
        d.to_bytes().unwrap()
    };
    let mut entries = BTreeMap::new();
    entries.insert("AndroidManifest.xml".to_string(), split_manifest);
    let split_apk = build_zip(&entries);

    let p = plan(
        &[
            ("splits/base.apk".to_string(), &base_apk[..]),
            ("splits/config.arm64_v8a.apk".to_string(), &split_apk[..]),
        ],
        &ManifestEdits {
            exported: Some(true),
            ..Default::default()
        },
    )
    .unwrap();
    let joined = p.diff.lines.join("\n");
    assert!(joined.contains("base.apk:"), "{joined}");
    assert!(joined.contains("config.arm64_v8a.apk:"), "{joined}");
    assert!(!joined.contains(".tmp"), "{joined}");
}

#[test]
fn split_provider_reachability_uses_base_target_sdk_not_missing_split_sdk() {
    // Base with targetSdkVersion = 15 (provider default exported=true on target <= 16).
    let base_raw = fixture_apk("manifest_nsc_plain.apk");
    let mut base_doc = BinaryXml::parse(&member_bytes(&base_raw, "AndroidManifest.xml")).unwrap();
    // Replace uses-sdk targetSdkVersion with literal 15 (ty=0x10).
    let sdk = base_doc.root.child_mut("uses-sdk").unwrap();
    sdk.set_attr(XmlAttr {
        ns: Some(elftrace::axml::edit::ANDROID_NS.to_string()),
        name: "targetSdkVersion".to_string(),
        resource_id: 0x0101_0270,
        ty: 0x10,
        data: 15,
        string: String::new(),
        raw: None,
    });
    // Remove components from base so base contributes zero exported changes if none.
    base_doc
        .root
        .child_mut("application")
        .unwrap()
        .children
        .clear();
    let base_manifest = base_doc.to_bytes().unwrap();

    // Split without uses-sdk declaring a provider with no android:exported (effective true on target 15).
    let mut split_root = XmlNode::new("manifest");
    split_root.set_attr(XmlAttr::plain_string("split", "s1"));
    split_root.set_attr(XmlAttr::plain_string(
        "package",
        "io.elftrace.fixture.nscplain",
    ));
    let mut app = XmlNode::new("application");
    let mut prov = XmlNode::new("provider");
    prov.set_attr(XmlAttr::framework_string(
        "name",
        0x0101_0003,
        "io.elftrace.fixture.nscplain.P",
    ));
    prov.set_attr(XmlAttr::plain_string(
        "authorities",
        "io.elftrace.fixture.nscplain.p",
    ));
    app.push_child(prov);
    split_root.push_child(app);
    let split_manifest = BinaryXml::new(split_root).to_bytes().unwrap();

    let mut base_entries = BTreeMap::new();
    base_entries.insert("AndroidManifest.xml".to_string(), base_manifest);
    base_entries.insert(
        "resources.arsc".to_string(),
        member_bytes(&base_raw, "resources.arsc"),
    );
    let base_zip = build_zip(&base_entries);
    let mut split_entries = BTreeMap::new();
    split_entries.insert("AndroidManifest.xml".to_string(), split_manifest);
    let split_zip = build_zip(&split_entries);

    let p = plan(
        &[
            ("base.apk".to_string(), &base_zip[..]),
            ("s1.apk".to_string(), &split_zip[..]),
        ],
        &ManifestEdits {
            exported: Some(true),
            ..Default::default()
        },
    )
    .unwrap();
    // Split's provider had 0 change in reachability (already effectively exported on target 15).
    let rebuilt_split_manifest = &p
        .parts
        .iter()
        .find(|(i, _)| *i == 1)
        .unwrap()
        .1
        .replacements["AndroidManifest.xml"];
    let sf = elftrace::manifest::parse(rebuilt_split_manifest).unwrap();
    assert_eq!(sf.components[0].exported, Some(true));
    assert!(sf.components[0].effective_exported);
    let split_line = p
        .diff
        .lines
        .iter()
        .find(|l| l.contains("s1.apk:"))
        .expect("split line");
    assert!(
        split_line.contains("0 newly reachable"),
        "line: {split_line}"
    );
}
