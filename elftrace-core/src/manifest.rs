//! The facts an APK's AndroidManifest.xml states: identity, SDK range,
//! permissions, exported components and the application flags that change how
//! the package behaves at install or launch time.
//!
//! Components are kept twice: the plain name lists other callers already use,
//! and [`Component`] records that also carry who can reach them. The second is
//! what an entry-point review needs, and the two never disagree because both
//! come from the same element walk.

use crate::axml::{self, Element, Value};

/// What the manifest declares. Every field is optional because hostile or
/// hand-built packages routinely omit required ones.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Manifest {
    pub package: Option<String>,
    pub version_name: Option<String>,
    pub version_code: Option<i64>,
    pub min_sdk: Option<i64>,
    pub target_sdk: Option<i64>,
    pub compile_sdk: Option<i64>,
    pub label: Option<String>,
    pub icon: Option<String>,
    /// The resource id `android:label` / `android:icon` name, when the
    /// manifest uses a reference instead of a literal. `apk::manifest` uses
    /// them to resolve the text through `resources.arsc`.
    pub label_ref: Option<u32>,
    pub icon_ref: Option<u32>,
    pub debuggable: Option<bool>,
    pub allow_backup: Option<bool>,
    pub extract_native_libs: Option<bool>,
    pub uses_cleartext_traffic: Option<bool>,
    /// Declared permissions (`uses-permission` and `uses-permission-sdk-23`).
    pub permissions: Vec<String>,
    /// Hardware/software features the package asks for (`uses-feature`).
    pub features: Vec<String>,
    pub activities: Vec<String>,
    pub services: Vec<String>,
    pub receivers: Vec<String>,
    pub providers: Vec<String>,
    /// The activity that owns the MAIN/LAUNCHER intent filter.
    pub launcher: Option<String>,
    /// Shared native libraries the package loads (`uses-native-library`).
    pub shared_libraries: Vec<String>,
    /// Every declared component with the attributes that decide who can reach
    /// it. Not serialized with the rest: `apk_info` stays a summary and the
    /// `apk_components` tool returns these on demand.
    #[serde(skip)]
    pub components: Vec<Component>,
    /// App-level reasons the package deserves a second look, in plain language.
    pub surface: Vec<String>,
    /// How many components the manifest declares, for callers that only show
    /// the summary.
    pub component_count: usize,
}

/// One `<intent-filter>` a component declares.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct IntentFilter {
    pub actions: Vec<String>,
    pub categories: Vec<String>,
    /// One text form per scheme/host combination: `scheme://host:port/path`,
    /// `scheme:` when a scheme has no host, `mime/<type>` for MIME filters.
    pub data: Vec<String>,
    pub priority: Option<i64>,
}

/// One declared component together with who can reach it.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Component {
    /// `activity`, `activity-alias`, `service`, `receiver` or `provider`.
    pub kind: String,
    pub name: String,
    /// `android:exported` as declared; `None` when the manifest is silent.
    pub exported: Option<bool>,
    /// What Android will actually treat it as: the declared value, else
    /// exported when the component carries an intent filter and not exported
    /// otherwise.
    pub effective_exported: bool,
    pub permission: Option<String>,
    pub process: Option<String>,
    /// `android:authorities`, split on `;`, for providers.
    pub authorities: Vec<String>,
    pub intent_filters: Vec<IntentFilter>,
    /// The `scheme://host` links the filters accept.
    pub deep_links: Vec<String>,
    /// True for the activity that owns MAIN/LAUNCHER.
    pub launcher: bool,
    /// Plain-language reasons this component deserves a second look. Empty for
    /// a component nothing outside the app can reach.
    pub concerns: Vec<String>,
}

fn reference(value: Option<&Value>) -> Option<u32> {
    match value {
        Some(Value::Reference(id)) => Some(*id),
        _ => None,
    }
}

fn component_name(raw: &str, package: Option<&str>) -> String {
    match (raw.strip_prefix('.'), package) {
        (Some(rest), Some(pkg)) => format!("{pkg}.{rest}"),
        _ => raw.to_string(),
    }
}

fn collects_launcher(element: &Element) -> bool {
    let names = |wanted_action: &str, wanted_category: &str| {
        element.children_named("intent-filter").any(|filter| {
            let action = filter
                .children_named("action")
                .any(|a| a.text("name").as_deref() == Some(wanted_action));
            let category = filter
                .children_named("category")
                .any(|c| c.text("name").as_deref() == Some(wanted_category));
            action && category
        })
    };
    names(
        "android.intent.action.MAIN",
        "android.intent.category.LAUNCHER",
    )
}

fn components(application: &Element, tag: &str, package: Option<&str>) -> Vec<String> {
    application
        .children_named(tag)
        .filter_map(|component| component.text("name"))
        .map(|name| component_name(&name, package))
        .collect()
}

/// Render one `<intent-filter>`'s `<data>` elements. Android combines the
/// attributes of separate `<data>` tags, so scheme and host usually sit in
/// different ones; they are joined here instead of read per tag.
fn filters_of(component: &Element) -> Vec<IntentFilter> {
    component
        .children_named("intent-filter")
        .map(|filter| {
            let mut schemes = Vec::new();
            let mut hosts = Vec::new();
            let mut ports = Vec::new();
            let mut paths = Vec::new();
            let mut mimes = Vec::new();
            for data in filter.children_named("data") {
                push_unique(&mut schemes, data.text("scheme"));
                push_unique(&mut hosts, data.text("host"));
                push_unique(&mut ports, data.text("port"));
                for key in ["path", "pathPrefix", "pathPattern", "pathSuffix"] {
                    push_unique(&mut paths, data.text(key));
                }
                push_unique(&mut mimes, data.text("mimeType"));
            }

            let mut rendered = Vec::new();
            for scheme in &schemes {
                if hosts.is_empty() {
                    rendered.push(format!("{scheme}:"));
                    continue;
                }
                for host in &hosts {
                    let port = ports
                        .first()
                        .map(|port| format!(":{port}"))
                        .unwrap_or_default();
                    let path = match paths.first() {
                        Some(path) if paths.len() == 1 => {
                            if path.starts_with('/') {
                                path.clone()
                            } else {
                                format!("/{path}")
                            }
                        }
                        _ => String::new(),
                    };
                    rendered.push(format!("{scheme}://{host}{port}{path}"));
                }
            }
            if schemes.is_empty() {
                rendered.extend(hosts.iter().cloned());
            }
            rendered.extend(mimes.iter().map(|mime| format!("mime/{mime}")));
            // A hostile manifest can list thousands of combinations; the list
            // is a summary, so it is capped rather than trusted.
            rendered.truncate(16);

            IntentFilter {
                actions: filter
                    .children_named("action")
                    .filter_map(|action| action.text("name"))
                    .collect(),
                categories: filter
                    .children_named("category")
                    .filter_map(|category| category.text("name"))
                    .collect(),
                data: rendered,
                priority: filter.integer("priority"),
            }
        })
        .collect()
}

fn push_unique(list: &mut Vec<String>, value: Option<String>) {
    if let Some(value) = value {
        if !list.contains(&value) {
            list.push(value);
        }
    }
}

/// What an outside app would hit, said plainly. `guard` is the permission that
/// protects the component: its own `android:permission`, else the
/// `<application>` one, because Android applies the latter too.
fn concerns_of(component: &Component, guard: Option<&str>) -> Vec<String> {
    let mut concerns = Vec::new();
    if !component.effective_exported {
        return concerns;
    }
    if guard.is_none() {
        if component.kind == "provider" {
            concerns.push(
                "exported provider with no permission: any app that knows its authority can query it"
                    .to_string(),
            );
        } else {
            concerns.push(
                "exported with no permission: any app on the device can start it".to_string(),
            );
        }
    }
    if !component.deep_links.is_empty() {
        concerns.push(format!(
            "reachable from a link: {}",
            component.deep_links.join(", ")
        ));
    }
    if component.exported.is_none() && !component.intent_filters.is_empty() {
        concerns.push(
            "android:exported is not declared; with an intent filter Android treats it as exported"
                .to_string(),
        );
    }
    if component.kind == "provider" && component.authorities.is_empty() {
        concerns.push("provider declares no android:authorities".to_string());
    }
    concerns
}

fn component_record(
    kind: &str,
    element: &Element,
    package: Option<&str>,
    app_permission: Option<&str>,
) -> Component {
    let intent_filters = filters_of(element);
    let deep_links: Vec<String> = intent_filters
        .iter()
        .flat_map(|filter| filter.data.iter())
        .filter(|data| data.contains("://"))
        .cloned()
        .collect();
    let exported = element.boolean("exported");
    let mut component = Component {
        kind: kind.to_string(),
        name: element
            .text("name")
            .map(|name| component_name(&name, package))
            .unwrap_or_default(),
        exported,
        effective_exported: exported.unwrap_or(!intent_filters.is_empty()),
        permission: element.text("permission"),
        process: element.text("process"),
        authorities: element
            .text("authorities")
            .map(|list| {
                list.split(';')
                    .map(str::trim)
                    .filter(|part| !part.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default(),
        intent_filters,
        deep_links,
        launcher: collects_launcher(element),
        concerns: Vec::new(),
    };
    let guard = component.permission.as_deref().or(app_permission);
    component.concerns = concerns_of(&component, guard);
    if element.boolean("grantUriPermissions") == Some(true) && component.kind == "provider" {
        component
            .concerns
            .push("grants URI permissions to its callers".to_string());
    }
    component
}

/// App-level observations: the flags that widen what the package exposes.
fn surface_of(manifest: &Manifest) -> Vec<String> {
    let mut surface = Vec::new();
    if manifest.debuggable == Some(true) {
        surface.push(
            "debuggable: any process with adb access can attach, read memory and patch code"
                .to_string(),
        );
    }
    if manifest.allow_backup == Some(true) {
        surface.push(
            "allowBackup: app data is readable with `adb backup` on Android versions that still allow it"
                .to_string(),
        );
    }
    if manifest.uses_cleartext_traffic == Some(true) {
        surface.push("usesCleartextTraffic: HTTP is allowed alongside HTTPS".to_string());
    }
    surface
}

/// Build the manifest facts from a parsed binary-XML tree.
pub fn from_element(root: &Element) -> Manifest {
    let mut manifest = Manifest::default();
    if root.name != "manifest" {
        return manifest;
    }
    manifest.package = root.text("package");
    manifest.version_name = root.text("versionName");
    manifest.version_code = root.integer("versionCode");
    manifest.compile_sdk = root.integer("compileSdkVersion");

    for sdk in root.children_named("uses-sdk") {
        manifest.min_sdk = sdk.integer("minSdkVersion");
        manifest.target_sdk = sdk.integer("targetSdkVersion");
    }
    for permission in root
        .children_named("uses-permission")
        .chain(root.children_named("uses-permission-sdk-23"))
    {
        if let Some(name) = permission.text("name") {
            manifest.permissions.push(name);
        }
    }
    for feature in root.children_named("uses-feature") {
        if let Some(name) = feature.text("name") {
            manifest.features.push(name);
        }
    }
    manifest.permissions.sort();
    manifest.permissions.dedup();
    manifest.features.sort();
    manifest.features.dedup();

    let Some(application) = root.children_named("application").next() else {
        return manifest;
    };
    manifest.label = application.text("label");
    manifest.icon = application.text("icon");
    manifest.label_ref = reference(application.attribute("label"));
    manifest.icon_ref = reference(application.attribute("icon"));
    manifest.debuggable = application.boolean("debuggable");
    manifest.allow_backup = application.boolean("allowBackup");
    manifest.extract_native_libs = application.boolean("extractNativeLibs");
    manifest.uses_cleartext_traffic = application.boolean("usesCleartextTraffic");

    let package = manifest.package.as_deref();
    manifest.activities = components(application, "activity", package);
    manifest.services = components(application, "service", package);
    manifest.receivers = components(application, "receiver", package);
    manifest.providers = components(application, "provider", package);
    manifest.launcher = application
        .children_named("activity")
        .find(|activity| collects_launcher(activity))
        .and_then(|activity| activity.text("name"))
        .map(|name| component_name(&name, package));
    manifest.shared_libraries = application
        .children_named("uses-native-library")
        .filter_map(|library| library.text("name"))
        .collect();

    let app_permission = application.text("permission");
    for kind in [
        "activity",
        "activity-alias",
        "service",
        "receiver",
        "provider",
    ] {
        manifest.components.extend(
            application
                .children_named(kind)
                .map(|element| component_record(kind, element, package, app_permission.as_deref()))
                .filter(|component| !component.name.is_empty()),
        );
    }
    manifest.component_count = manifest.components.len();
    manifest.surface = surface_of(&manifest);
    manifest
}

/// Parse AndroidManifest.xml bytes (binary XML, as every built APK stores it).
pub fn parse(bytes: &[u8]) -> Result<Manifest, String> {
    if !axml::looks_binary(bytes) {
        return Err(
            "AndroidManifest.xml is not binary XML (a plain-text manifest is not supported)"
                .to_string(),
        );
    }
    let root = axml::parse(bytes)?;
    Ok(from_element(&root))
}
