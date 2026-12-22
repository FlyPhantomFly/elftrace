//! What an APK was built or protected with, from the files it ships.
//!
//! Only names are matched, so a hit is a lead: a protector can rename its
//! libraries, and an app can ship a file with a famous name. Each hit carries
//! the member it was read from so the caller can check it.

/// One recognised product.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Fingerprint {
    pub name: String,
    /// `packer`, `protection`, `framework` or `hooking`.
    pub kind: String,
    /// The first package member that says so.
    pub evidence: String,
}

/// `(file name, product, kind)`; a trailing `*` matches a prefix.
const FILES: &[(&str, &str, &str)] = &[
    ("libjiagu*", "Qihoo 360 Jiagu", "packer"),
    ("libprotectclass.so", "Qihoo 360 Jiagu", "packer"),
    ("libsecexe.so", "Bangcle", "packer"),
    ("libsecmain.so", "Bangcle", "packer"),
    ("libsecshell*", "SecNeo", "packer"),
    ("libdexhelper*", "SecNeo", "packer"),
    ("libshella*", "Tencent Legu", "packer"),
    ("libshellx*", "Tencent Legu", "packer"),
    ("liblegudb.so", "Tencent Legu", "packer"),
    ("libexecmain.so", "ijiami", "packer"),
    ("ijiami.dat", "ijiami", "packer"),
    ("ijiami.ajm", "ijiami", "packer"),
    ("libbaiduprotect*", "Baidu Protect", "packer"),
    ("libnesec.so", "NetEase Yidun", "packer"),
    ("libchaosvmp.so", "Nagain", "packer"),
    ("libddog.so", "Nagain", "packer"),
    ("libmobisec.so", "Alibaba Jaq", "packer"),
    ("libdpt.so", "dpt-shell", "packer"),
    ("libdexprotector*", "DexProtector", "packer"),
    ("libcovault-appsec.so", "AppSealing", "packer"),
    ("libpairipcore.so", "Google Play pairip", "protection"),
    ("libsgmain*", "Alibaba SecurityGuard", "protection"),
    ("libtprt.so", "Tencent MTP", "protection"),
    ("libtersafe*", "Tencent MTP", "protection"),
    ("libflutter.so", "Flutter", "framework"),
    ("libil2cpp.so", "Unity IL2CPP", "framework"),
    ("libunity.so", "Unity", "framework"),
    ("libmonodroid.so", ".NET for Android / Xamarin", "framework"),
    ("libreactnativejni.so", "React Native", "framework"),
    ("libreactnative.so", "React Native", "framework"),
    ("libhermes.so", "Hermes", "framework"),
    ("libhermesvm.so", "Hermes", "framework"),
    ("libhermes_executor.so", "Hermes", "framework"),
    ("libue4.so", "Unreal Engine", "framework"),
    ("libunreal.so", "Unreal Engine", "framework"),
    ("libcocos*", "Cocos", "framework"),
    ("libgodot_android.so", "Godot", "framework"),
    ("libgdx.so", "libGDX", "framework"),
    ("libfrida-gadget*", "Frida gadget", "hooking"),
    ("libshadowhook.so", "ShadowHook", "hooking"),
    ("libbytehook.so", "ByteHook", "hooking"),
    ("libdobby.so", "Dobby", "hooking"),
    ("libsandhook.so", "SandHook", "hooking"),
];

/// `(member path, product, kind)` for products known by a path, not a file name.
const PATHS: &[(&str, &str, &str)] = &[
    ("assets/www/cordova.js", "Apache Cordova", "framework"),
    ("assets/public/cordova.js", "Capacitor", "framework"),
    (
        "assets/bin/Data/Managed/Metadata/global-metadata.dat",
        "Unity IL2CPP",
        "framework",
    ),
    ("assets/index.android.bundle", "React Native", "framework"),
];

/// Every product the member names point to, each once, in table order.
pub fn detect<'a>(members: impl Iterator<Item = &'a str>) -> Vec<Fingerprint> {
    let mut hits: Vec<(usize, Fingerprint)> = Vec::new();
    for member in members {
        let path = crate::apk::member_name(member);
        let file = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
        let by_file = FILES
            .iter()
            .position(|(pattern, _, _)| match pattern.strip_suffix('*') {
                Some(prefix) => file.starts_with(prefix),
                None => file == *pattern,
            })
            .map(|index| (index, FILES[index].1, FILES[index].2));
        let by_path = PATHS
            .iter()
            .position(|(known, _, _)| path == *known)
            .map(|index| (FILES.len() + index, PATHS[index].1, PATHS[index].2));
        for (order, name, kind) in by_file.into_iter().chain(by_path) {
            if !hits.iter().any(|(_, hit)| hit.name == name) {
                hits.push((
                    order,
                    Fingerprint {
                        name: name.to_string(),
                        kind: kind.to_string(),
                        evidence: member.to_string(),
                    },
                ));
            }
        }
    }
    hits.sort_by_key(|(order, _)| *order);
    hits.into_iter().map(|(_, hit)| hit).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_matched_whole_or_by_prefix_and_reported_once() {
        let hits = detect(
            [
                "base.apk!/lib/arm64-v8a/libflutter.so",
                "lib/x86/libflutter.so",
                "assets/libjiagu_a64.so",
                "lib/arm64-v8a/libmyflutter.so",
            ]
            .into_iter(),
        );
        let names: Vec<&str> = hits.iter().map(|hit| hit.name.as_str()).collect();
        assert_eq!(names, vec!["Qihoo 360 Jiagu", "Flutter"]);
        assert_eq!(hits[1].evidence, "base.apk!/lib/arm64-v8a/libflutter.so");
    }

    #[test]
    fn every_pattern_is_lower_case() {
        for (pattern, _, _) in FILES {
            assert_eq!(*pattern, pattern.to_ascii_lowercase());
        }
    }
}
