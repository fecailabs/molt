//! `*.runtimeconfig.json` and `*.deps.json`.

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};

use crate::{Error, Result};

/// Framework that only exists on Windows.
pub const WINDOWS_DESKTOP: &str = "Microsoft.WindowsDesktop.App";
/// Base .NET framework.
pub const NETCORE: &str = "Microsoft.NETCore.App";

/// Facts from a runtime configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeConfig {
    /// Target framework moniker, e.g. `net8.0`.
    pub tfm: Option<String>,
    /// `(name, version)` of every framework, shared or included.
    pub frameworks: Vec<(String, String)>,
    /// Whether the runtime ships inside the application.
    pub self_contained: bool,
}

impl RuntimeConfig {
    /// Parses runtime configuration JSON.
    ///
    /// # Errors
    ///
    /// Returns an error if the JSON is invalid or has no `runtimeOptions`.
    pub fn parse(text: &str) -> Result<Self> {
        let v: Value = serde_json::from_str(strip_bom(text))
            .map_err(|e| Error::Malformed(format!("runtimeconfig.json: {e}")))?;
        let opts = v
            .get("runtimeOptions")
            .ok_or_else(|| Error::Malformed("runtimeconfig.json has no runtimeOptions".into()))?;
        let mut frameworks = Vec::new();
        let mut self_contained = false;
        let mut push = |f: &Value| {
            if let (Some(n), Some(ver)) = (
                f.get("name").and_then(Value::as_str),
                f.get("version").and_then(Value::as_str),
            ) {
                frameworks.push((n.to_owned(), ver.to_owned()));
            }
        };
        if let Some(f) = opts.get("framework") {
            push(f);
        }
        for key in ["frameworks", "includedFrameworks"] {
            if let Some(list) = opts.get(key).and_then(Value::as_array) {
                if key == "includedFrameworks" {
                    self_contained = true;
                }
                list.iter().for_each(&mut push);
            }
        }
        Ok(Self {
            tfm: opts.get("tfm").and_then(Value::as_str).map(str::to_owned),
            frameworks,
            self_contained,
        })
    }

    /// Whether the app needs the Windows-only desktop framework.
    #[must_use]
    pub fn needs_windows_desktop(&self) -> bool {
        self.frameworks.iter().any(|(n, _)| n == WINDOWS_DESKTOP)
    }

    /// Major version of the base runtime, e.g. `8`.
    #[must_use]
    pub fn runtime_major(&self) -> Option<String> {
        self.frameworks
            .iter()
            .find(|(n, _)| n == NETCORE)
            .or_else(|| self.frameworks.first())
            .and_then(|(_, v)| v.split('.').next())
            .map(str::to_owned)
    }
}

fn strip_bom(s: &str) -> &str {
    s.strip_prefix('\u{feff}').unwrap_or(s)
}

/// Result of turning a self-contained app into a framework-dependent one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rewritten {
    /// New runtimeconfig.json.
    pub config: String,
    /// New deps.json.
    pub deps: String,
    /// Runtime files the app no longer needs, relative to the app directory.
    pub removed: BTreeSet<String>,
}

/// Rewrites a self-contained app to run on a shared .NET runtime.
///
/// The `includedFrameworks` list becomes `frameworks` (pinned to
/// `<major>.0.0` so any patch release satisfies it), and every
/// `runtimepack` library is dropped from deps.json. Their asset paths are
/// returned so the Windows runtime files can be deleted.
///
/// # Errors
///
/// Returns an error if either document is malformed.
pub fn make_framework_dependent(config: &str, deps: &str) -> Result<Rewritten> {
    let mut cfg: Value = serde_json::from_str(strip_bom(config))
        .map_err(|e| Error::Malformed(format!("runtimeconfig.json: {e}")))?;
    let opts = cfg
        .get_mut("runtimeOptions")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| Error::Malformed("runtimeconfig.json has no runtimeOptions".into()))?;
    let included = opts
        .remove("includedFrameworks")
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default();
    let frameworks: Vec<Value> = included
        .iter()
        .filter_map(|f| {
            let name = f.get("name")?.as_str()?;
            let major = f.get("version")?.as_str()?.split('.').next()?;
            Some(json!({ "name": name, "version": format!("{major}.0.0") }))
        })
        .collect();
    if frameworks.is_empty() {
        return Err(Error::Malformed(
            "runtimeconfig.json lists no included frameworks".into(),
        ));
    }
    opts.insert("frameworks".into(), Value::Array(frameworks));
    opts.remove("framework");

    let mut deps: Value = serde_json::from_str(strip_bom(deps))
        .map_err(|e| Error::Malformed(format!("deps.json: {e}")))?;
    let packs: BTreeSet<String> = deps
        .get("libraries")
        .and_then(Value::as_object)
        .map(|libs| {
            libs.iter()
                .filter(|(_, v)| v.get("type").and_then(Value::as_str) == Some("runtimepack"))
                .map(|(k, _)| k.clone())
                .collect()
        })
        .unwrap_or_default();
    let mut removed = BTreeSet::new();
    if let Some(targets) = deps.get_mut("targets").and_then(Value::as_object_mut) {
        for target in targets.values_mut().filter_map(Value::as_object_mut) {
            for pack in &packs {
                if let Some(lib) = target.remove(pack) {
                    collect_assets(&lib, &mut removed);
                }
            }
        }
    }
    if let Some(libs) = deps.get_mut("libraries").and_then(Value::as_object_mut) {
        for pack in &packs {
            libs.remove(pack);
        }
    }
    Ok(Rewritten {
        config: pretty(&cfg)?,
        deps: pretty(&deps)?,
        removed,
    })
}

fn collect_assets(lib: &Value, out: &mut BTreeSet<String>) {
    for kind in ["runtime", "native", "resources"] {
        if let Some(map) = lib.get(kind).and_then(Value::as_object) {
            out.extend(map.keys().cloned());
        }
    }
}

/// Native libraries that are not part of a runtime pack, per deps.json.
#[must_use]
pub fn native_dependencies(deps: &str) -> Vec<String> {
    let Ok(v) = serde_json::from_str::<Value>(strip_bom(deps)) else {
        return Vec::new();
    };
    let packs: BTreeSet<&str> = v
        .get("libraries")
        .and_then(Value::as_object)
        .map(|libs| {
            libs.iter()
                .filter(|(_, l)| l.get("type").and_then(Value::as_str) == Some("runtimepack"))
                .map(|(k, _)| k.as_str())
                .collect()
        })
        .unwrap_or_default();
    let empty = Map::new();
    let mut out = BTreeSet::new();
    for target in v
        .get("targets")
        .and_then(Value::as_object)
        .unwrap_or(&empty)
        .values()
        .filter_map(Value::as_object)
    {
        for (name, lib) in target {
            if packs.contains(name.as_str()) {
                continue;
            }
            if let Some(native) = lib.get("native").and_then(Value::as_object) {
                out.extend(native.keys().cloned());
            }
        }
    }
    out.into_iter().collect()
}

fn pretty(v: &Value) -> Result<String> {
    serde_json::to_string_pretty(v).map_err(|e| Error::Malformed(e.to_string()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::{RuntimeConfig, make_framework_dependent, native_dependencies};

    const SELF_CONTAINED: &str = r#"{
      "runtimeOptions": {
        "tfm": "net8.0",
        "includedFrameworks": [ { "name": "Microsoft.NETCore.App", "version": "8.0.4" } ],
        "configProperties": { "System.GC.Server": false }
      }
    }"#;

    const DEPS: &str = r#"{
      "runtimeTarget": { "name": ".NETCoreApp,Version=v8.0/win-x64" },
      "targets": {
        ".NETCoreApp,Version=v8.0": {},
        ".NETCoreApp,Version=v8.0/win-x64": {
          "App/1.0.0": { "runtime": { "App.dll": {} } },
          "runtimepack.Microsoft.NETCore.App.Runtime.win-x64/8.0.4": {
            "runtime": { "System.Private.CoreLib.dll": {}, "System.Runtime.dll": {} },
            "native": { "coreclr.dll": {}, "hostfxr.dll": {} }
          },
          "SQLitePCLRaw.lib.e_sqlite3/2.1.6": { "native": { "e_sqlite3.dll": {} } }
        }
      },
      "libraries": {
        "App/1.0.0": { "type": "project" },
        "runtimepack.Microsoft.NETCore.App.Runtime.win-x64/8.0.4": { "type": "runtimepack" },
        "SQLitePCLRaw.lib.e_sqlite3/2.1.6": { "type": "package" }
      }
    }"#;

    #[test]
    fn reads_framework_dependent_config() {
        let c = RuntimeConfig::parse(
            "\u{feff}{\"runtimeOptions\":{\"tfm\":\"net6.0\",\"frameworks\":[{\"name\":\"Microsoft.NETCore.App\",\"version\":\"6.0.0\"},{\"name\":\"Microsoft.WindowsDesktop.App\",\"version\":\"6.0.0\"}]}}",
        )
        .unwrap();
        assert_eq!(c.tfm.as_deref(), Some("net6.0"));
        assert!(!c.self_contained);
        assert!(c.needs_windows_desktop());
        assert_eq!(c.runtime_major().as_deref(), Some("6"));
    }

    #[test]
    fn reads_self_contained_config() {
        let c = RuntimeConfig::parse(SELF_CONTAINED).unwrap();
        assert!(c.self_contained);
        assert_eq!(c.runtime_major().as_deref(), Some("8"));
        assert!(!c.needs_windows_desktop());
    }

    #[test]
    fn rewrites_self_contained_app() {
        let r = make_framework_dependent(SELF_CONTAINED, DEPS).unwrap();
        let cfg: serde_json::Value = serde_json::from_str(&r.config).unwrap();
        let opts = &cfg["runtimeOptions"];
        assert!(opts.get("includedFrameworks").is_none());
        assert_eq!(opts["frameworks"][0]["name"], "Microsoft.NETCore.App");
        assert_eq!(opts["frameworks"][0]["version"], "8.0.0");
        assert_eq!(opts["configProperties"]["System.GC.Server"], false);

        let deps: serde_json::Value = serde_json::from_str(&r.deps).unwrap();
        let target = &deps["targets"][".NETCoreApp,Version=v8.0/win-x64"];
        assert!(
            target
                .get("runtimepack.Microsoft.NETCore.App.Runtime.win-x64/8.0.4")
                .is_none()
        );
        assert!(target.get("App/1.0.0").is_some());
        assert_eq!(deps["libraries"].as_object().unwrap().len(), 2);
        assert!(r.removed.contains("System.Private.CoreLib.dll"));
        assert!(r.removed.contains("coreclr.dll"));
        assert!(!r.removed.contains("App.dll"));
    }

    #[test]
    fn finds_native_dependencies_outside_runtime_packs() {
        assert_eq!(native_dependencies(DEPS), vec!["e_sqlite3.dll"]);
        assert_eq!(native_dependencies("not json"), Vec::<String>::new());
    }

    #[test]
    fn rejects_bad_documents() {
        assert!(RuntimeConfig::parse("{}").is_err());
        assert!(make_framework_dependent("{\"runtimeOptions\":{}}", DEPS).is_err());
        assert!(make_framework_dependent(SELF_CONTAINED, "[").is_err());
    }
}
