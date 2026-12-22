//! Binary AndroidManifest.xml: string pools, typed attributes, the manifest
//! facts built from them, and hostile counts that must not be trusted.

use elftrace::{axml, manifest};

const STR: u8 = 0x03;
const INT: u8 = 0x10;
const BOOL: u8 = 0x12;

struct Builder {
    values: Vec<String>,
    utf16: bool,
    /// Resource ids by string index; empty writes no resource map.
    ids: Vec<(u32, u32)>,
}

impl Builder {
    fn new() -> Self {
        Builder {
            values: Vec::new(),
            utf16: false,
            ids: Vec::new(),
        }
    }

    fn index(&mut self, value: &str) -> u32 {
        if let Some(position) = self.values.iter().position(|v| v == value) {
            return position as u32;
        }
        self.values.push(value.to_string());
        (self.values.len() - 1) as u32
    }

    fn text(&mut self, value: &str) -> u32 {
        self.index(value)
    }

    fn attr(&mut self, name: &str, ty: u8, data: u32) -> Vec<u8> {
        let name = self.index(name);
        let mut out = Vec::new();
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&name.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.push(0);
        out.push(ty);
        out.extend_from_slice(&data.to_le_bytes());
        out
    }

    /// An attribute Android finds by `id`, whatever text the pool gives it.
    fn attr_id(&mut self, text: &str, id: u32, ty: u8, data: u32) -> Vec<u8> {
        self.values.push(text.to_string());
        let index = self.values.len() as u32 - 1;
        self.ids.push((index, id));
        let mut out = self.attr(text, ty, data);
        out[4..8].copy_from_slice(&index.to_le_bytes());
        out
    }

    fn start(&mut self, name: &str, attributes: Vec<Vec<u8>>) -> Vec<u8> {
        let name = self.index(name);
        let mut out = Vec::new();
        out.extend_from_slice(&0x0102u16.to_le_bytes());
        out.extend_from_slice(&16u16.to_le_bytes());
        let size = 36 + attributes.len() * 20;
        out.extend_from_slice(&(size as u32).to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&name.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&(attributes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        for attribute in attributes {
            out.extend_from_slice(&attribute);
        }
        out
    }

    fn end(&mut self, name: &str) -> Vec<u8> {
        let name = self.index(name);
        let mut out = Vec::new();
        out.extend_from_slice(&0x0103u16.to_le_bytes());
        out.extend_from_slice(&16u16.to_le_bytes());
        out.extend_from_slice(&24u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&name.to_le_bytes());
        out
    }

    fn pool(&self) -> Vec<u8> {
        let mut data = Vec::new();
        let mut offsets = Vec::new();
        for value in &self.values {
            offsets.push(data.len() as u32);
            if self.utf16 {
                let units: Vec<u16> = value.encode_utf16().collect();
                data.extend_from_slice(&(units.len() as u16).to_le_bytes());
                for unit in units {
                    data.extend_from_slice(&unit.to_le_bytes());
                }
                data.extend_from_slice(&0u16.to_le_bytes());
            } else {
                let bytes = value.as_bytes();
                data.push(bytes.len() as u8);
                data.push(bytes.len() as u8);
                data.extend_from_slice(bytes);
                data.push(0);
            }
        }
        let header = 28usize;
        let strings_start = header + offsets.len() * 4;
        let mut out = Vec::new();
        out.extend_from_slice(&0x0001u16.to_le_bytes());
        out.extend_from_slice(&(header as u16).to_le_bytes());
        out.extend_from_slice(&((strings_start + data.len()) as u32).to_le_bytes());
        out.extend_from_slice(&(offsets.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(if self.utf16 { 0u32 } else { 0x100u32 }).to_le_bytes());
        out.extend_from_slice(&(strings_start as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        for offset in offsets {
            out.extend_from_slice(&offset.to_le_bytes());
        }
        out.extend_from_slice(&data);
        out
    }

    fn finish(self, body: Vec<u8>) -> Vec<u8> {
        let mut pool = self.pool();
        if !self.ids.is_empty() {
            let mut map = vec![0u32; self.values.len()];
            for (index, id) in &self.ids {
                map[*index as usize] = *id;
            }
            pool.extend_from_slice(&0x0180u16.to_le_bytes());
            pool.extend_from_slice(&8u16.to_le_bytes());
            pool.extend_from_slice(&(8 + map.len() as u32 * 4).to_le_bytes());
            for id in map {
                pool.extend_from_slice(&id.to_le_bytes());
            }
        }
        let size = (8 + pool.len() + body.len()) as u32;
        let mut out = Vec::new();
        out.extend_from_slice(&0x0003u16.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&pool);
        out.extend_from_slice(&body);
        out
    }
}

fn sample_manifest() -> Vec<u8> {
    let mut builder = Builder::new();
    let mut body = Vec::new();

    let package = builder.text("com.example.app");
    let version_name = builder.text("1.2.3");
    let label = builder.text("Example");
    let manifest_attrs = vec![
        builder.attr("package", STR, package),
        builder.attr("versionCode", INT, 7),
        builder.attr("versionName", STR, version_name),
    ];
    body.extend(builder.start("manifest", manifest_attrs));

    let sdk_attrs = vec![
        builder.attr("minSdkVersion", INT, 21),
        builder.attr("targetSdkVersion", INT, 33),
    ];
    body.extend(builder.start("uses-sdk", sdk_attrs));
    body.extend(builder.end("uses-sdk"));

    for permission in ["android.permission.INTERNET", "android.permission.CAMERA"] {
        let name = builder.text(permission);
        let attrs = vec![builder.attr("name", STR, name)];
        body.extend(builder.start("uses-permission", attrs));
        body.extend(builder.end("uses-permission"));
    }

    let application_attrs = vec![
        builder.attr("label", STR, label),
        builder.attr("extractNativeLibs", BOOL, 1),
        builder.attr("debuggable", BOOL, 0),
    ];
    body.extend(builder.start("application", application_attrs));

    let activity = builder.text(".MainActivity");
    let activity_attrs = vec![
        builder.attr("name", STR, activity),
        builder.attr("exported", BOOL, 1),
    ];
    body.extend(builder.start("activity", activity_attrs));
    body.extend(builder.start("intent-filter", Vec::new()));
    let action = builder.text("android.intent.action.MAIN");
    let action_attrs = vec![builder.attr("name", STR, action)];
    body.extend(builder.start("action", action_attrs));
    body.extend(builder.end("action"));
    let category = builder.text("android.intent.category.LAUNCHER");
    let category_attrs = vec![builder.attr("name", STR, category)];
    body.extend(builder.start("category", category_attrs));
    body.extend(builder.end("category"));
    body.extend(builder.end("intent-filter"));
    body.extend(builder.end("activity"));

    let library = builder.text("libfoo.so");
    let library_attrs = vec![builder.attr("name", STR, library)];
    body.extend(builder.start("uses-native-library", library_attrs));
    body.extend(builder.end("uses-native-library"));

    body.extend(builder.end("application"));
    body.extend(builder.end("manifest"));
    builder.finish(body)
}

#[test]
fn reads_the_manifest_facts() {
    let bytes = sample_manifest();
    let facts = manifest::parse(&bytes).expect("manifest parses");
    assert_eq!(facts.package.as_deref(), Some("com.example.app"));
    assert_eq!(facts.version_name.as_deref(), Some("1.2.3"));
    assert_eq!(facts.version_code, Some(7));
    assert_eq!(facts.min_sdk, Some(21));
    assert_eq!(facts.target_sdk, Some(33));
    assert_eq!(facts.label.as_deref(), Some("Example"));
    assert_eq!(facts.debuggable, Some(false));
    assert_eq!(facts.extract_native_libs, Some(true));
    assert_eq!(
        facts.permissions,
        vec!["android.permission.CAMERA", "android.permission.INTERNET"]
    );
    assert_eq!(facts.activities, vec!["com.example.app.MainActivity"]);
    assert_eq!(
        facts.launcher.as_deref(),
        Some("com.example.app.MainActivity")
    );
    assert_eq!(facts.shared_libraries, vec!["libfoo.so"]);
    assert!(facts.services.is_empty());
}

#[test]
fn components_report_who_can_reach_them() {
    let mut builder = Builder::new();
    let package = builder.text("com.example.app");
    let root_attrs = vec![builder.attr("package", STR, package)];
    let mut body = builder.start("manifest", root_attrs);

    let app_attrs = vec![builder.attr("debuggable", BOOL, 1)];
    body.extend(builder.start("application", app_attrs));

    // A launcher activity nothing outside the app can start.
    let main = builder.text(".MainActivity");
    let main_attrs = vec![
        builder.attr("name", STR, main),
        builder.attr("exported", BOOL, 0),
    ];
    body.extend(builder.start("activity", main_attrs));
    body.extend(builder.start("intent-filter", Vec::new()));
    let action = builder.text("android.intent.action.MAIN");
    let action_attrs = vec![builder.attr("name", STR, action)];
    body.extend(builder.start("action", action_attrs));
    body.extend(builder.end("action"));
    let launcher = builder.text("android.intent.category.LAUNCHER");
    let launcher_attrs = vec![builder.attr("name", STR, launcher)];
    body.extend(builder.start("category", launcher_attrs));
    body.extend(builder.end("category"));
    body.extend(builder.end("intent-filter"));
    body.extend(builder.end("activity"));

    // A deep-linked activity with no android:exported at all: Android treats
    // a component with an intent filter as exported.
    let open = builder.text(".OpenActivity");
    let open_attrs = vec![builder.attr("name", STR, open)];
    body.extend(builder.start("activity", open_attrs));
    body.extend(builder.start("intent-filter", Vec::new()));
    let view = builder.text("android.intent.action.VIEW");
    let view_attrs = vec![builder.attr("name", STR, view)];
    body.extend(builder.start("action", view_attrs));
    body.extend(builder.end("action"));
    let browsable = builder.text("android.intent.category.BROWSABLE");
    let browsable_attrs = vec![builder.attr("name", STR, browsable)];
    body.extend(builder.start("category", browsable_attrs));
    body.extend(builder.end("category"));
    let scheme = builder.text("https");
    let scheme_attrs = vec![builder.attr("scheme", STR, scheme)];
    body.extend(builder.start("data", scheme_attrs));
    body.extend(builder.end("data"));
    let host = builder.text("example.com");
    let host_attrs = vec![builder.attr("host", STR, host)];
    body.extend(builder.start("data", host_attrs));
    body.extend(builder.end("data"));
    body.extend(builder.end("intent-filter"));
    body.extend(builder.end("activity"));

    // An exported service behind a permission: exported, but guarded.
    let service = builder.text(".SyncService");
    let permission = builder.text("com.example.permission.SYNC");
    let service_attrs = vec![
        builder.attr("name", STR, service),
        builder.attr("exported", BOOL, 1),
        builder.attr("permission", STR, permission),
    ];
    body.extend(builder.start("service", service_attrs));
    body.extend(builder.end("service"));

    // An exported provider with no permission: the classic leak.
    let provider = builder.text(".DataProvider");
    let authorities = builder.text("com.example.app.data");
    let provider_attrs = vec![
        builder.attr("name", STR, provider),
        builder.attr("exported", BOOL, 1),
        builder.attr("authorities", STR, authorities),
    ];
    body.extend(builder.start("provider", provider_attrs));
    body.extend(builder.end("provider"));

    body.extend(builder.end("application"));
    body.extend(builder.end("manifest"));
    let facts = manifest::parse(&builder.finish(body)).expect("manifest parses");

    assert_eq!(facts.components.len(), 4);
    assert_eq!(facts.component_count, 4);
    assert_eq!(
        facts.surface,
        vec!["debuggable: any process with adb access can attach, read memory and patch code"]
    );

    let main_activity = &facts.components[0];
    assert_eq!(main_activity.name, "com.example.app.MainActivity");
    assert!(main_activity.launcher);
    assert!(!main_activity.effective_exported);
    assert!(main_activity.concerns.is_empty());

    let open_activity = &facts.components[1];
    assert_eq!(open_activity.exported, None);
    assert!(
        open_activity.effective_exported,
        "an intent filter makes an undeclared component exported"
    );
    assert_eq!(open_activity.deep_links, vec!["https://example.com"]);
    assert_eq!(
        open_activity.intent_filters[0].actions,
        vec!["android.intent.action.VIEW"]
    );
    assert_eq!(
        open_activity.intent_filters[0].data,
        vec!["https://example.com"]
    );
    assert!(open_activity
        .concerns
        .iter()
        .any(|concern| concern.starts_with("reachable from a link: https://example.com")));
    assert!(open_activity
        .concerns
        .iter()
        .any(|concern| concern.contains("android:exported is not declared")));

    let guarded = &facts.components[2];
    assert_eq!(guarded.kind, "service");
    assert!(guarded.effective_exported);
    assert!(
        guarded.concerns.is_empty(),
        "a permission guards the service"
    );

    let provider = &facts.components[3];
    assert_eq!(provider.kind, "provider");
    assert_eq!(provider.authorities, vec!["com.example.app.data"]);
    assert!(provider
        .concerns
        .iter()
        .any(|concern| concern.starts_with("exported provider with no permission")));
}

#[test]
fn an_application_permission_guards_its_components() {
    let mut builder = Builder::new();
    let package = builder.text("com.example.guarded");
    let root_attrs = vec![builder.attr("package", STR, package)];
    let mut body = builder.start("manifest", root_attrs);
    let app_permission = builder.text("com.example.permission.INTERNAL");
    let app_attrs = vec![builder.attr("permission", STR, app_permission)];
    body.extend(builder.start("application", app_attrs));
    let service = builder.text("com.example.guarded.Service");
    let service_attrs = vec![
        builder.attr("name", STR, service),
        builder.attr("exported", BOOL, 1),
    ];
    body.extend(builder.start("service", service_attrs));
    body.extend(builder.end("service"));
    body.extend(builder.end("application"));
    body.extend(builder.end("manifest"));
    let facts = manifest::parse(&builder.finish(body)).expect("manifest parses");
    assert!(facts.components[0].effective_exported);
    assert!(
        facts.components[0].concerns.is_empty(),
        "the application-level permission applies to its components"
    );
}

#[test]
fn reads_a_utf16_string_pool() {
    let mut builder = Builder::new();
    builder.utf16 = true;
    let package = builder.text("com.example.utf16");
    let attrs = vec![builder.attr("package", STR, package)];
    let mut body = builder.start("manifest", attrs);
    body.extend(builder.end("manifest"));
    let bytes = builder.finish(body);
    let root = axml::parse(&bytes).expect("binary XML parses");
    assert_eq!(root.name, "manifest");
    assert_eq!(root.text("package").as_deref(), Some("com.example.utf16"));
}

#[test]
fn utf16_surrogate_pairs_decode_to_one_character() {
    let mut builder = Builder::new();
    builder.utf16 = true;
    let package = builder.text("com.example.\u{1F600}");
    let attrs = vec![builder.attr("package", STR, package)];
    let mut body = builder.start("manifest", attrs);
    body.extend(builder.end("manifest"));
    let root = axml::parse(&builder.finish(body)).expect("binary XML parses");
    assert_eq!(
        root.text("package").as_deref(),
        Some("com.example.\u{1F600}")
    );
}

#[test]
fn hostile_counts_stay_inside_the_buffer() {
    assert!(axml::parse(&[]).is_err());
    assert!(axml::parse(b"\x03\x00\x08\x00").is_err());
    assert!(axml::parse(b"not binary xml at all").is_err());

    let mut bytes = sample_manifest();
    // String pool count (doc header 8 + pool header 8) claims 4 billion strings.
    bytes[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(manifest::parse(&bytes).is_ok());

    // A truncated document must error or stop, never panic.
    let mut bytes = sample_manifest();
    bytes.truncate(bytes.len() / 2);
    let _ = manifest::parse(&bytes);
}

#[test]
fn typed_values_decode_to_text() {
    let mut builder = Builder::new();
    let attrs = vec![
        builder.attr("versionCode", INT, 42),
        builder.attr("debuggable", BOOL, 1),
    ];
    let mut body = builder.start("manifest", attrs);
    body.extend(builder.end("manifest"));
    let root = axml::parse(&builder.finish(body)).unwrap();
    assert_eq!(root.text("versionCode").as_deref(), Some("42"));
    assert_eq!(root.boolean("debuggable"), Some(true));
}

const REF: u8 = 0x01;

/// A manifest with one provider carrying `attributes` on top of its name.
fn provider_manifest(make: impl FnOnce(&mut Builder) -> Vec<Vec<u8>>) -> Vec<u8> {
    let mut builder = Builder::new();
    let package = builder.text("com.example.app");
    let name = builder.text(".Data");
    let root = vec![builder.attr("package", STR, package)];
    let mut body = builder.start("manifest", root);
    let sdk = vec![builder.attr_id("targetSdkVersion", 0x0101_0270, INT, 33)];
    body.extend(builder.start("uses-sdk", sdk));
    body.extend(builder.end("uses-sdk"));
    body.extend(builder.start("application", Vec::new()));
    let mut attributes = vec![builder.attr_id("name", 0x0101_0003, STR, name)];
    attributes.extend(make(&mut builder));
    body.extend(builder.start("provider", attributes));
    body.extend(builder.end("provider"));
    body.extend(builder.end("application"));
    body.extend(builder.end("manifest"));
    builder.finish(body)
}

#[test]
fn attributes_are_found_by_resource_id_not_by_name() {
    let bytes = provider_manifest(|b| {
        vec![
            // A decoy Android ignores: the right text, but no id.
            b.attr("exported", BOOL, 0),
            // The real ones: blank and misleading names.
            b.attr_id("", 0x0101_0010, BOOL, 1),
            b.attr_id("theme", 0x0101_001b, BOOL, 1),
        ]
    });
    let facts = manifest::parse(&bytes).expect("manifest parses");
    let provider = &facts.components[0];
    assert_eq!(provider.name, "com.example.app.Data");
    assert_eq!(provider.exported, Some(true));
    assert!(provider
        .concerns
        .iter()
        .any(|text| text.contains("grants URI permissions")));

    let only_decoy = provider_manifest(|b| vec![b.attr("exported", BOOL, 1)]);
    let facts = manifest::parse(&only_decoy).unwrap();
    assert_eq!(facts.components[0].exported, None);
    assert!(!facts.components[0].effective_exported);
}

#[test]
fn a_provider_guarded_per_direction_is_reported_per_direction() {
    let concerns = |read: bool, write: bool| {
        let bytes = provider_manifest(|b| {
            let permission = b.text("com.example.P");
            let mut out = vec![b.attr_id("exported", 0x0101_0010, BOOL, 1)];
            if read {
                out.push(b.attr_id("readPermission", 0x0101_0007, STR, permission));
            }
            if write {
                out.push(b.attr_id("writePermission", 0x0101_0008, STR, permission));
            }
            out
        });
        let facts = manifest::parse(&bytes).unwrap();
        facts.components[0].concerns.join("\n")
    };
    assert!(concerns(false, false).contains("with no permission"));
    assert!(concerns(true, false).contains("no write permission"));
    assert!(concerns(false, true).contains("no read permission"));
    assert!(!concerns(true, true).contains("permission:"));
}

#[test]
fn a_wrong_document_type_is_read_like_android_does() {
    let mut bytes = sample_manifest();
    bytes[0] = 0x00;
    let facts = manifest::parse(&bytes).expect("Android does not check the type");
    assert_eq!(facts.package.as_deref(), Some("com.example.app"));
    // Not a licence to read anything: a resource table is still refused.
    bytes[0] = 0x02;
    assert!(manifest::parse(&bytes).is_err());
}

#[test]
fn a_document_cut_short_keeps_its_root() {
    let bytes = sample_manifest();
    let facts = manifest::parse(&bytes[..bytes.len() - 60]).expect("still readable");
    assert_eq!(facts.package.as_deref(), Some("com.example.app"));
    assert_eq!(facts.min_sdk, Some(21));
}

#[test]
fn null_and_dynamic_references_decode() {
    let mut builder = Builder::new();
    let attributes = vec![
        builder.attr("nothing", REF, 0),
        builder.attr("shared", 0x07, 0x0201_0000),
    ];
    let mut body = builder.start("manifest", attributes);
    body.extend(builder.end("manifest"));
    let root = axml::parse(&builder.finish(body)).unwrap();
    assert_eq!(root.attribute("nothing"), Some(&axml::Value::None));
    assert_eq!(
        root.attribute("shared"),
        Some(&axml::Value::Reference(0x0201_0000))
    );
}
