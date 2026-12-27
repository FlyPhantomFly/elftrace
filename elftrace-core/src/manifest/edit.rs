//! Switches on a package's manifest before a rebuild: debuggable, cleartext
//! traffic, exported components and trusting user-installed CA certificates.
//!
//! One planner serves both the preview ("with the difference shown first") and
//! the rebuild, so the bytes built are the bytes the difference was computed
//! from. After editing, every changed XML file is serialized and parsed back,
//! and the resulting facts are checked against what the switches asked for.

use std::collections::BTreeMap;

use super::Manifest;
use crate::apk::{self, Package};
use crate::axml::edit::{BinaryXml, XmlAttr, XmlChild, XmlNode};
use crate::resources::{self, Table};

/// `android.R.attr` ids (matching `axml::FRAMEWORK_ATTRIBUTES`).
const ATTR_DEBUGGABLE: u32 = 0x0101_000f;
const ATTR_NAME: u32 = 0x0101_0003;
const ATTR_PERMISSION: u32 = 0x0101_0006;
const ATTR_EXPORTED: u32 = 0x0101_0010;
const ATTR_USES_CLEARTEXT: u32 = 0x0101_04ec;
const ATTR_NETWORK_SECURITY_CONFIG: u32 = 0x0101_0527;

const COMPONENT_TAGS: [&str; 5] = [
    "activity",
    "activity-alias",
    "service",
    "receiver",
    "provider",
];

/// Maximum component names listed per part in a difference line before an
/// ellipsis; the full counts are in the summary line.
const EXAMPLES_PER_LINE: usize = 6;

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(default)]
pub struct ManifestEdits {
    /// `android:debuggable` on `<application>` (`None` keeps it as declared).
    pub debuggable: Option<bool>,
    /// `android:usesCleartextTraffic` (and NSC `<base-config>` when NSC exists).
    pub cleartext: Option<bool>,
    /// `Some(true)` exports every component, `Some(false)` unexports every
    /// component, `None` leaves `android:exported` as declared.
    pub exported: Option<bool>,
    /// Whether Network Security Config trusts the user CA store as well as
    /// the system store. Adds a config when the app declares none.
    pub trust_user_certs: Option<bool>,
}

impl ManifestEdits {
    pub fn is_empty(&self) -> bool {
        self.debuggable.is_none()
            && self.cleartext.is_none()
            && self.exported.is_none()
            && self.trust_user_certs.is_none()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct ManifestDiff {
    pub lines: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct PartMemberChanges {
    /// Member name -> new bytes; every name already exists in this part.
    pub replacements: BTreeMap<String, Vec<u8>>,
    /// Member name -> new bytes; new zip entries added to this part.
    pub additions: BTreeMap<String, Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct ManifestPlan {
    /// One entry per input part that has any member change.
    pub parts: Vec<(usize, PartMemberChanges)>,
    pub diff: ManifestDiff,
}

impl ManifestPlan {
    pub fn is_empty(&self) -> bool {
        self.parts.is_empty()
    }
}

struct PartInfo {
    file_name: String,
    package: Package,
    raw: Vec<u8>,
    doc: BinaryXml,
}

pub fn plan(parts: &[(String, &[u8])], edits: &ManifestEdits) -> Result<ManifestPlan, String> {
    if parts.is_empty() {
        return Err("No APK files to edit".to_string());
    }
    if edits.is_empty() {
        return Ok(ManifestPlan {
            parts: Vec::new(),
            diff: ManifestDiff::default(),
        });
    }

    let mut infos: Vec<PartInfo> = Vec::with_capacity(parts.len());
    for (label, bytes) in parts {
        crate::request::check()?;
        let package = apk::open(label, bytes)?;
        let entry = package
            .entries
            .iter()
            .find(|e| e.name == "AndroidManifest.xml")
            .ok_or_else(|| format!("{label} has no AndroidManifest.xml"))?;
        let raw = apk::extract(bytes, entry)?;
        let doc = BinaryXml::parse(&raw)
            .map_err(|e| format!("Cannot edit {}'s AndroidManifest.xml: {e}", label))?;
        if doc.root.name != "manifest" {
            return Err(format!(
                "{label}'s AndroidManifest.xml has no <manifest> root"
            ));
        }
        let file_name = std::path::Path::new(label)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| label.clone());
        infos.push(PartInfo {
            file_name,
            package,
            raw,
            doc,
        });
    }

    // Base manifest: the part whose <manifest> has no `split` attribute.
    let base_idx = infos
        .iter()
        .position(|p| p.doc.root.text("split").is_none())
        .or(if infos.len() == 1 { Some(0) } else { None })
        .ok_or("The package has no base manifest (every manifest has a split attribute)")?;
    let multiple = infos.len() > 1;

    let mut manifest_dirty = vec![false; infos.len()];
    let mut member_edits: Vec<PartMemberChanges> = vec![PartMemberChanges::default(); infos.len()];
    let mut lines: Vec<String> = Vec::new();
    let mut notes: Vec<String> = Vec::new();

    // Resource tables of each part, for resolving @xml/... references.
    let mut tables: Vec<Option<Table>> = Vec::with_capacity(infos.len());
    for (i, info) in infos.iter().enumerate() {
        let table = info
            .package
            .entries
            .iter()
            .find(|e| e.name == "resources.arsc")
            .and_then(|entry| apk::extract(parts[i].1, entry).ok())
            .and_then(|bytes| resources::parse(&bytes).ok());
        tables.push(table);
    }

    // ---- Base application flags: debuggable and cleartext ----
    let needs_application =
        edits.debuggable.is_some() || edits.cleartext.is_some() || edits.trust_user_certs.is_some();
    if needs_application && infos[base_idx].doc.root.child("application").is_none() {
        return Err("The base AndroidManifest.xml has no <application> element".to_string());
    }

    let base_prefix = if multiple {
        format!("{}: ", infos[base_idx].file_name)
    } else {
        String::new()
    };

    if let Some(value) = edits.debuggable {
        let app = infos[base_idx]
            .doc
            .root
            .child_mut("application")
            .ok_or("The base manifest has no <application> element")?;
        let before = display_attr(app.attr(ATTR_DEBUGGABLE, "debuggable"), &tables[base_idx]);
        if set_bool_if_needed(app, ATTR_DEBUGGABLE, "debuggable", value) {
            manifest_dirty[base_idx] = true;
            lines.push(format!(
                "{base_prefix}android:debuggable: {before} -> {}",
                if value { "true" } else { "false" }
            ));
        }
    }

    if let Some(value) = edits.cleartext {
        let app = infos[base_idx]
            .doc
            .root
            .child_mut("application")
            .ok_or("The base manifest has no <application> element")?;
        let before = display_attr(
            app.attr(ATTR_USES_CLEARTEXT, "usesCleartextTraffic"),
            &tables[base_idx],
        );
        if set_bool_if_needed(app, ATTR_USES_CLEARTEXT, "usesCleartextTraffic", value) {
            manifest_dirty[base_idx] = true;
            lines.push(format!(
                "{base_prefix}android:usesCleartextTraffic: {before} -> {}",
                if value { "true" } else { "false" }
            ));
        }
    }

    // ---- Network security config: trust user CAs, and cleartext when NSC is used ----
    let existing_nsc_id = infos[base_idx]
        .doc
        .root
        .child("application")
        .and_then(|a| a.reference_id(ATTR_NETWORK_SECURITY_CONFIG, "networkSecurityConfig"));

    if let Some(nsc_id) = existing_nsc_id {
        if edits.trust_user_certs.is_some() || edits.cleartext.is_some() {
            let path = tables
                .iter()
                .flatten()
                .find_map(|t| t.text(nsc_id))
                .ok_or_else(|| {
                    format!(
                        "Cannot find the file for android:networkSecurityConfig (@0x{nsc_id:08x}); \
                         its network security config could not be edited"
                    )
                })?;
            let mut holder: Option<(usize, Vec<u8>)> = None;
            for (i, info) in infos.iter().enumerate() {
                if let Some(entry) = info.package.entries.iter().find(|e| e.name == path) {
                    let xml_bytes = apk::extract(parts[i].1, entry)?;
                    holder = Some((i, xml_bytes));
                    break;
                }
            }
            let (holder_idx, xml_bytes) = holder.ok_or_else(|| {
                format!("The network security config file {path} is not in the APK files")
            })?;
            let mut nsc_doc =
                BinaryXml::parse(&xml_bytes).map_err(|e| format!("Cannot edit {path}: {e}"))?;
            if nsc_doc.root.name != "network-security-config" {
                return Err(format!(
                    "The networkSecurityConfig resource {path} is not a <network-security-config> file"
                ));
            }
            let short_label = std::path::Path::new(&path)
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.clone());
            let nsc_changes = apply_nsc_edits(
                &mut nsc_doc.root,
                edits.trust_user_certs,
                edits.cleartext,
                &short_label,
                &mut lines,
                &mut notes,
            )?;
            verify_nsc(&nsc_doc.root, edits.trust_user_certs)?;
            let new_bytes = if nsc_changes > 0 {
                nsc_doc.to_bytes()?
            } else {
                xml_bytes.clone()
            };
            if nsc_changes > 0 && new_bytes != xml_bytes {
                member_edits[holder_idx]
                    .replacements
                    .insert(path.clone(), new_bytes);
                if holder_idx != base_idx || multiple {
                    notes.push(format!(
                        "Edited {path} (in {}).",
                        infos[holder_idx].file_name
                    ));
                }
            }
        }
    } else if let Some(trust) = edits.trust_user_certs {
        // No networkSecurityConfig in effect: add a new NSC resource and file
        // so user-certificate trust can be set without disturbing existing xml
        // resources. Cleartext keeps its current effective value unless the
        // cleartext switch also changes it.
        let arsc_entry = infos[base_idx]
            .package
            .entries
            .iter()
            .find(|e| e.name == "resources.arsc")
            .ok_or(
                "The base APK has no resources.arsc to add a network security config resource",
            )?;
        let base_arsc = apk::extract(parts[base_idx].1, arsc_entry)?;
        let base_facts =
            crate::manifest::parse_with(&infos[base_idx].raw, tables[base_idx].as_ref())?;
        let target_sdk = base_facts.target_sdk.unwrap_or(1);
        // ManifestConfigSource with no NSC uses FLAG_USES_CLEARTEXT_TRAFFIC
        // (PackageParser defaults usesCleartextTraffic to targetSdk < P).
        let current_cleartext = base_facts.uses_cleartext_traffic.unwrap_or(target_sdk < 28);
        let keep_cleartext = edits.cleartext.unwrap_or(current_cleartext);

        let pkg_name = base_facts.package.unwrap_or_else(|| "app".to_string());
        let mut chosen: Option<(Vec<u8>, u32, String, String)> = None;
        for attempt in 0..64 {
            crate::request::check()?;
            let candidate = if attempt == 0 {
                "elftrace_network_security_config".to_string()
            } else {
                format!("elftrace_network_security_config_{attempt}")
            };
            let zip_path = format!("res/xml/{candidate}.xml");
            if infos
                .iter()
                .any(|info| info.package.entries.iter().any(|e| e.name == zip_path))
            {
                continue;
            }
            match resources::add_xml_resource(&base_arsc, &candidate, &zip_path, &pkg_name) {
                Ok((new_arsc, new_id)) => {
                    chosen = Some((new_arsc, new_id, candidate, zip_path));
                    break;
                }
                Err(err) if err == format!("'{candidate}' is already in the key string pool") => {
                    continue;
                }
                Err(err) => return Err(err),
            }
        }
        let (new_arsc, new_id, entry_name, zip_path) =
            chosen.ok_or("Could not find a free resource name for a network security config")?;

        let mut nsc_root = XmlNode::new("network-security-config");
        let mut base_config = XmlNode::new("base-config");
        base_config.set_attr(XmlAttr::bool(
            "cleartextTrafficPermitted",
            0,
            keep_cleartext,
        ));
        let mut trust_anchors = XmlNode::new("trust-anchors");
        trust_anchors.push_child(cert_element("system"));
        if trust {
            trust_anchors.push_child(cert_element("user"));
        }
        base_config.push_child(trust_anchors);
        nsc_root.push_child(base_config);
        let nsc_doc = BinaryXml::new(nsc_root);
        verify_nsc(&nsc_doc.root, Some(trust))?;
        let nsc_bytes = nsc_doc.to_bytes()?;

        member_edits[base_idx]
            .replacements
            .insert("resources.arsc".to_string(), new_arsc);
        member_edits[base_idx]
            .additions
            .insert(zip_path.clone(), nsc_bytes);

        let app = infos[base_idx]
            .doc
            .root
            .child_mut("application")
            .ok_or("The base manifest has no <application> element")?;
        let before_ref = display_attr(
            app.attr(ATTR_NETWORK_SECURITY_CONFIG, "networkSecurityConfig"),
            &tables[base_idx],
        );
        app.set_attr(XmlAttr::reference(
            "networkSecurityConfig",
            ATTR_NETWORK_SECURITY_CONFIG,
            new_id,
        ));
        manifest_dirty[base_idx] = true;
        lines.push(format!(
            "{base_prefix}android:networkSecurityConfig: {before_ref} -> @xml/{entry_name}"
        ));
        lines.push(format!(
            "{base_prefix}Added {zip_path} with trust-anchors: {}",
            if trust {
                "system certificates + user certificates"
            } else {
                "system certificates only"
            }
        ));
        if edits.cleartext.is_some() {
            lines.push(format!(
                "{base_prefix}<base-config cleartextTrafficPermitted>: (added) -> {keep_cleartext}"
            ));
        } else {
            notes.push(format!(
                "The new network security config keeps cleartext traffic {}",
                if keep_cleartext {
                    "allowed"
                } else {
                    "disallowed"
                }
            ));
        }
    }

    // ---- Exported components across every part (splits declare components too) ----
    if let Some(export_val) = edits.exported {
        // Split components are parsed against the base application's targetSdk
        // (PackageParser passes base `owner` to parseActivity/parseService).
        let base_facts =
            crate::manifest::parse_with(&infos[base_idx].raw, tables[base_idx].as_ref())
                .unwrap_or_default();
        let base_target_sdk = base_facts.target_sdk.or(base_facts.min_sdk);
        for i in 0..infos.len() {
            crate::request::check()?;
            let target_sdk = base_target_sdk;
            let app_permission = infos[i]
                .doc
                .root
                .child("application")
                .and_then(|a| a.attr(ATTR_PERMISSION, "permission"))
                .and_then(XmlAttr::text_value);
            let mut summary = ExportSummary::default();
            if let Some(app) = infos[i].doc.root.child_mut("application") {
                apply_exported(app, export_val, target_sdk, &app_permission, &mut summary);
            }
            if summary.modified > 0 {
                manifest_dirty[i] = true;
                let label_prefix = if multiple {
                    format!("{}: ", infos[i].file_name)
                } else {
                    String::new()
                };
                let reach_word = if export_val {
                    "newly reachable from outside the app"
                } else {
                    "no longer reachable from outside the app"
                };
                lines.push(format!(
                    "{label_prefix}android:exported = {export_val} on {} components ({} attribute(s) changed; {} {reach_word})",
                    summary.modified, summary.declared_changed, summary.reach_changed
                ));
                if !summary.examples.is_empty() {
                    let more = summary.reach_changed.saturating_sub(summary.examples.len());
                    let suffix = if more > 0 {
                        format!(", and {more} more")
                    } else {
                        String::new()
                    };
                    lines.push(format!(
                        "{label_prefix}  {}{suffix}",
                        summary.examples.join(", ")
                    ));
                }
                if export_val && summary.permission_guarded > 0 {
                    notes.push(format!(
                        "{label_prefix}{} exported components still declare android:permission (or inherit the app's permission), which callers must hold.",
                        summary.permission_guarded
                    ));
                }
                if summary.launcher_unexported {
                    notes.push(
                        "Warning: the launcher activity is no longer exported; Android's home screen cannot start it."
                            .to_string(),
                    );
                }
            }
        }
    }

    // Serialize changed manifests and prove the bytes give the requested facts.
    for i in 0..infos.len() {
        if !manifest_dirty[i] {
            continue;
        }
        infos[i].doc.ensure_android_namespace();
        let bytes = infos[i]
            .doc
            .to_bytes()
            .map_err(|e| format!("Could not write {}'s manifest: {e}", infos[i].file_name))?;
        if bytes == infos[i].raw {
            continue;
        }
        // Parse back with the resource table (and new table when added) to
        // verify what Android will read.
        let check_table =
            if i == base_idx && member_edits[i].replacements.contains_key("resources.arsc") {
                member_edits[i]
                    .replacements
                    .get("resources.arsc")
                    .and_then(|b| resources::parse(b).ok())
                    .or_else(|| tables[i].clone())
            } else {
                tables[i].clone()
            };
        let facts: Manifest =
            crate::manifest::parse_with(&bytes, check_table.as_ref()).map_err(|e| {
                format!(
                    "Edited manifest of {} does not parse: {e}",
                    infos[i].file_name
                )
            })?;
        if i == base_idx {
            if let Some(want) = edits.debuggable {
                if facts.debuggable != Some(want) {
                    return Err(
                        "Internal check failed: edited android:debuggable did not read back".into(),
                    );
                }
            }
            if let Some(want) = edits.cleartext {
                if facts.uses_cleartext_traffic != Some(want) {
                    return Err("Internal check failed: edited android:usesCleartextTraffic did not read back".into());
                }
            }
        }
        if let Some(want) = edits.exported {
            if !facts.components.iter().all(|c| c.exported == Some(want)) {
                return Err(
                    "Internal check failed: exported switch did not apply to every component"
                        .into(),
                );
            }
        }
        member_edits[i]
            .replacements
            .insert("AndroidManifest.xml".to_string(), bytes);
    }

    let out_parts: Vec<(usize, PartMemberChanges)> = member_edits
        .into_iter()
        .enumerate()
        .filter(|(_, m)| !m.replacements.is_empty() || !m.additions.is_empty())
        .collect();
    Ok(ManifestPlan {
        parts: out_parts,
        diff: ManifestDiff { lines, notes },
    })
}

#[derive(Default)]
struct ExportSummary {
    modified: usize,
    declared_changed: usize,
    reach_changed: usize,
    examples: Vec<String>,
    permission_guarded: usize,
    launcher_unexported: bool,
}

fn apply_exported(
    app: &mut XmlNode,
    export_val: bool,
    target_sdk: Option<i64>,
    app_permission: &Option<String>,
    summary: &mut ExportSummary,
) {
    for child in &mut app.children {
        let XmlChild::Node(node) = child else {
            continue;
        };
        if !COMPONENT_TAGS.contains(&node.name.as_str()) {
            continue;
        }
        let declared_before = node
            .attr(ATTR_EXPORTED, "exported")
            .and_then(XmlAttr::is_bool);
        let filters = node.children_named("intent-filter").count() > 0;
        let effective_before = declared_before.unwrap_or(if node.name == "provider" {
            target_sdk.is_some_and(|sdk| sdk <= 16)
        } else {
            filters
        });
        if declared_before == Some(export_val)
            && node
                .attr(ATTR_EXPORTED, "exported")
                .is_some_and(|a| a.ty == 0x12)
        {
            continue;
        }
        node.set_attr(XmlAttr::bool("exported", ATTR_EXPORTED, export_val));
        summary.modified += 1;
        if declared_before != Some(export_val) {
            summary.declared_changed += 1;
        }
        if effective_before != export_val {
            summary.reach_changed += 1;
            if summary.examples.len() < EXAMPLES_PER_LINE {
                let name = node
                    .attr(ATTR_NAME, "name")
                    .or_else(|| {
                        node.attrs.iter().find(|a| {
                            a.name == "name"
                                && a.ns.as_deref() == Some(crate::axml::edit::ANDROID_NS)
                        })
                    })
                    .and_then(XmlAttr::text_value)
                    .unwrap_or_else(|| node.name.clone());
                summary.examples.push(format!("{name} ({})", node.name));
            }
        }
        if export_val {
            let own_perm = node.attr(ATTR_PERMISSION, "permission").is_some();
            if own_perm || app_permission.is_some() {
                summary.permission_guarded += 1;
            }
        } else if !export_val && effective_before && node.name == "activity" && is_launcher(node) {
            summary.launcher_unexported = true;
        }
    }
}

fn is_launcher(activity: &XmlNode) -> bool {
    activity.children_named("intent-filter").any(|f| {
        f.children_named("action")
            .any(|a| action_name(a).as_deref() == Some("android.intent.action.MAIN"))
            && f.children_named("category")
                .any(|c| action_name(c).as_deref() == Some("android.intent.category.LAUNCHER"))
    })
}

fn action_name(node: &XmlNode) -> Option<String> {
    node.attr(ATTR_NAME, "name")
        .or_else(|| {
            node.attrs.iter().find(|a| {
                a.name == "name" && a.ns.as_deref() == Some(crate::axml::edit::ANDROID_NS)
            })
        })
        .and_then(XmlAttr::text_value)
}

fn set_bool_if_needed(node: &mut XmlNode, id: u32, name: &str, value: bool) -> bool {
    let already = node
        .attr(id, name)
        .is_some_and(|a| a.ty == 0x12 && (a.data != 0) == value);
    if !already {
        node.set_attr(XmlAttr::bool(name, id, value));
        true
    } else {
        false
    }
}

fn display_attr(attr: Option<&XmlAttr>, table: &Option<Table>) -> String {
    let Some(attr) = attr else {
        return "(not set)".to_string();
    };
    match attr.ty {
        0x01 | 0x07 if attr.data != 0 => {
            let id = attr.data;
            if let Some(t) = table.as_ref() {
                if let Some(name) = t.name_of(id) {
                    return format!("@{} ({})", name.type_name, name.name);
                }
                if let Some(text) = t.text(id) {
                    return format!("\"{text}\"");
                }
            }
            format!("@0x{id:08x}")
        }
        _ => attr.display(),
    }
}

fn cert_element(src: &str) -> XmlNode {
    let mut el = XmlNode::new("certificates");
    el.set_attr(XmlAttr::plain_string("src", src));
    el
}

fn is_user_cert(node: &XmlNode) -> bool {
    if node.name != "certificates" {
        return false;
    }
    let Some(a) = node.attr(0, "src") else {
        return false;
    };
    if matches!(a.ty, 0x01 | 0x07 | 0x02 | 0x08) {
        return false; // a @raw resource reference, not literal "user"
    }
    a.text_value().as_deref() == Some("user")
}

fn has_user_cert(trust_anchors: &XmlNode) -> bool {
    trust_anchors
        .children_named("certificates")
        .any(is_user_cert)
}

fn ensure_child<'a>(node: &'a mut XmlNode, tag: &str) -> Result<&'a mut XmlNode, String> {
    if node.child(tag).is_none() {
        node.push_child(XmlNode::new(tag));
    }
    let parent_name = node.name.clone();
    node.child_mut(tag)
        .ok_or_else(|| format!("could not add <{tag}> to <{parent_name}>"))
}

fn apply_nsc_edits(
    root: &mut XmlNode,
    trust_user: Option<bool>,
    cleartext: Option<bool>,
    label: &str,
    lines: &mut Vec<String>,
    notes: &mut Vec<String>,
) -> Result<usize, String> {
    let mut changes = 0usize;
    if let Some(clear) = cleartext {
        let base_config = ensure_child(root, "base-config")?;
        let attr = base_config.attr(0, "cleartextTrafficPermitted");
        let before = attr
            .map(XmlAttr::display)
            .unwrap_or_else(|| "(inherited)".to_string());
        if attr.is_none_or(|a| a.ty != 0x12 || (a.data != 0) != clear) {
            base_config.set_attr(XmlAttr::bool("cleartextTrafficPermitted", 0, clear));
            changes += 1;
            lines.push(format!(
                "{label} <base-config> cleartextTrafficPermitted: {before} -> {clear}"
            ));
        }
        // Count domain-configs that explicitly set cleartextTrafficPermitted.
        let overrides = count_domain_cleartext_overrides(root);
        if overrides > 0 {
            notes.push(format!(
                "{overrides} domain-config blocks set cleartextTrafficPermitted themselves and keep their own value for those domains."
            ));
        }
    }

    match trust_user {
        Some(true) => {
            let mut trust_changed = false;
            let base_config = ensure_child(root, "base-config")?;
            if let Some(ta) = base_config.child_mut("trust-anchors") {
                if !has_user_cert(ta) {
                    ta.push_child(cert_element("user"));
                    trust_changed = true;
                    lines.push(format!(
                        "{label} <base-config> trust-anchors: adds <certificates src=\"user\"/> alongside existing anchors"
                    ));
                }
            } else {
                let mut ta = XmlNode::new("trust-anchors");
                ta.push_child(cert_element("system"));
                ta.push_child(cert_element("user"));
                base_config.push_child(ta);
                trust_changed = true;
                lines.push(format!(
                    "{label} <base-config>: adds trust-anchors with system and user certificates"
                ));
            }
            let (domain_added, debug_added) = add_user_to_existing_anchors(root);
            if domain_added > 0 {
                trust_changed = true;
                lines.push(format!(
                    "{label}: adds user certificates to {domain_added} domain-config trust-anchors list(s)"
                ));
            }
            if debug_added > 0 {
                trust_changed = true;
                lines.push(format!(
                    "{label}: adds user certificates to {debug_added} debug-overrides trust-anchors list(s)"
                ));
            }
            if trust_changed {
                changes += 1;
                notes.push(
                    "User CA certificates are trusted alongside existing anchors; system CAs and pin-sets are kept."
                        .to_string(),
                );
            }
        }
        Some(false) => {
            let mut removed = 0usize;
            let mut filled = 0usize;
            remove_user_anchors(root, &mut removed, &mut filled);
            // Make sure <base-config> explicitly limits trust anchors to non-user
            // stores: without <trust-anchors>, Android 6 and older platform
            // defaults would still trust user CAs.
            let base_config = ensure_child(root, "base-config")?;
            if base_config.child("trust-anchors").is_none() {
                let mut ta = XmlNode::new("trust-anchors");
                ta.push_child(cert_element("system"));
                base_config.push_child(ta);
                filled += 1;
            }
            if removed > 0 || filled > 0 {
                changes += 1;
                lines.push(format!(
                    "{label}: removes user certificate trust ({removed} user anchor(s) removed, {filled} system-only anchor list(s) ensured)"
                ));
            }
        }
        None => {}
    }
    Ok(changes)
}

fn count_domain_cleartext_overrides(root: &XmlNode) -> usize {
    root.children_named("domain-config")
        .map(count_in_domain_config)
        .sum()
}

fn count_in_domain_config(node: &XmlNode) -> usize {
    let own = usize::from(node.attr(0, "cleartextTrafficPermitted").is_some());
    own + node
        .children_named("domain-config")
        .map(count_in_domain_config)
        .sum::<usize>()
}

/// Add user certificates to `<trust-anchors>` that already exist inside
/// `<domain-config>` or `<debug-overrides>` at the top level of `root` (and
/// nested `<domain-config>`s). Ones without `<trust-anchors>` of their own
/// inherit `<base-config>`, which was already updated. Returns `(domain, debug)`.
fn add_user_to_existing_anchors(root: &mut XmlNode) -> (usize, usize) {
    let mut domain_count = 0usize;
    let mut debug_count = 0usize;
    for child in &mut root.children {
        let XmlChild::Node(n) = child else { continue };
        if n.name == "domain-config" {
            domain_count += add_user_in_domain_config(n);
        } else if n.name == "debug-overrides" {
            if let Some(ta) = n.child_mut("trust-anchors") {
                if !has_user_cert(ta) {
                    ta.push_child(cert_element("user"));
                    debug_count += 1;
                }
            }
        }
    }
    (domain_count, debug_count)
}

fn add_user_in_domain_config(node: &mut XmlNode) -> usize {
    let mut added = 0usize;
    if let Some(ta) = node.child_mut("trust-anchors") {
        if !has_user_cert(ta) {
            ta.push_child(cert_element("user"));
            added += 1;
        }
    }
    for child in &mut node.children {
        if let XmlChild::Node(n) = child {
            if n.name == "domain-config" {
                added += add_user_in_domain_config(n);
            }
        }
    }
    added
}

fn remove_user_anchors(node: &mut XmlNode, removed: &mut usize, filled: &mut usize) {
    for child in &mut node.children {
        let XmlChild::Node(n) = child else { continue };
        if n.name == "trust-anchors" {
            let before = n.children_named("certificates").count();
            n.children.retain(|c| {
                !matches!(c, XmlChild::Node(el) if el.name == "certificates" && is_user_cert(el))
            });
            let after = n.children_named("certificates").count();
            *removed += before.saturating_sub(after);
            // An empty <trust-anchors/> in Android's parser yields an empty,
            // non-null anchor list, which trusts NOTHING. Never leave one.
            if after == 0 {
                n.push_child(cert_element("system"));
                *filled += 1;
            }
        }
        remove_user_anchors(n, removed, filled);
    }
}

fn verify_nsc(root: &XmlNode, trust: Option<bool>) -> Result<(), String> {
    if root.name != "network-security-config" {
        return Err("Edited network security config lost its root element".to_string());
    }
    fn check(node: &XmlNode, trust: Option<bool>) -> Result<(), String> {
        if node.name == "trust-anchors" && node.children_named("certificates").count() == 0 {
            return Err("Internal check failed: empty trust-anchors left in network config".into());
        }
        if trust == Some(false) && is_user_cert(node) {
            return Err("Internal check failed: a user certificate anchor is still present".into());
        }
        for child in &node.children {
            if let XmlChild::Node(n) = child {
                check(n, trust)?;
            }
        }
        Ok(())
    }
    check(root, trust)?;
    if let Some(want) = trust {
        let base = root
            .child("base-config")
            .ok_or("Internal check failed: no base-config in network config")?;
        let ta = base
            .child("trust-anchors")
            .ok_or("Internal check failed: no trust-anchors in base-config")?;
        if has_user_cert(ta) != want {
            return Err(
                "Internal check failed: base-config user trust did not match the switch".into(),
            );
        }
    }
    Ok(())
}
