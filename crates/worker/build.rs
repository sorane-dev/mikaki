use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

fn emit_ui_rerun_entries(manifest: &Path, dir: &Path) {
    let mut entries = fs::read_dir(dir)
        .expect("Worker UI directory")
        .map(|entry| entry.expect("Worker UI entry"))
        .collect::<Vec<_>>();
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.starts_with('.') || name_str == "paraglide" {
            continue;
        }
        let path = entry.path();
        let file_type = entry.file_type().expect("Worker UI entry type");
        if file_type.is_dir() {
            if let Ok(rel) = path.strip_prefix(manifest) {
                println!("cargo:rerun-if-changed={}", rel.display());
            }
            emit_ui_rerun_entries(manifest, &path);
        } else if file_type.is_file()
            && let Ok(rel) = path.strip_prefix(manifest)
        {
            println!("cargo:rerun-if-changed={}", rel.display());
        }
    }
}

fn main() {
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("manifest directory"));
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");
    println!("cargo:rerun-if-changed=migrations");
    println!("cargo:rerun-if-changed=../../branding");
    println!("cargo:rerun-if-changed=ui");
    emit_ui_rerun_entries(&manifest, &manifest.join("ui"));
    println!("cargo:rerun-if-changed=../../package-lock.json");
    println!("cargo:rerun-if-changed=../../tools/svelte-check/package.json");
    println!("cargo:rerun-if-changed=../../tools/svelte-check/package-lock.json");
    println!("cargo:rerun-if-changed=../../tools/svelte-check/check.cjs");
    println!("cargo:rerun-if-changed=../../project.inlang/settings.json");
    println!("cargo:rerun-if-changed=../../messages/ja.json");
    println!("cargo:rerun-if-changed=../../messages/en.json");
    if env::var("CARGO_CFG_TARGET_ARCH").as_deref() != Ok("wasm32") {
        return;
    }
    let mut migrations = fs::read_dir(manifest.join("migrations"))
        .expect("Worker migrations directory")
        .map(|entry| {
            entry
                .expect("Worker migration entry")
                .file_name()
                .into_string()
                .expect("UTF-8 migration name")
        })
        .filter(|name| name.ends_with(".sql"))
        .collect::<Vec<_>>();
    migrations.sort();
    println!(
        "cargo:rustc-env=MIKAKI_LATEST_MIGRATION={}",
        migrations.last().expect("at least one Worker migration")
    );
    let repository = manifest.join("../..");
    let git_output = |args: &[&str]| {
        Command::new("git")
            .args(args)
            .current_dir(&repository)
            .output()
            .ok()
            .filter(|output| output.status.success())
    };
    let commit = git_output(&["rev-parse", "HEAD"])
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|value| value.trim().to_owned())
        .filter(|value| value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit()));
    let clean = git_output(&[
        "status",
        "--porcelain",
        "--untracked-files=all",
        "--ignore-submodules=none",
    ])
    .is_some_and(|output| output.stdout.is_empty());
    if let (Some(expected), Some(actual)) = (env::var_os("GITHUB_SHA"), commit.as_deref()) {
        assert_eq!(
            expected.to_string_lossy(),
            actual,
            "GITHUB_SHA differs from checked-out source"
        );
    }
    println!(
        "cargo:rustc-env=MIKAKI_SOURCE_COMMIT={}",
        commit.unwrap_or_default()
    );
    println!("cargo:rustc-env=MIKAKI_SOURCE_CLEAN={clean}");
    let output = PathBuf::from(env::var_os("OUT_DIR").expect("build output directory"));
    println!("cargo:rerun-if-env-changed=MIKAKI_SKIP_UI_BUILD");
    if env::var("MIKAKI_SKIP_UI_BUILD").as_deref() == Ok("1") {
        assert!(
            env::var("PROFILE").as_deref() != Ok("release"),
            "MIKAKI_SKIP_UI_BUILD=1 is forbidden for release builds"
        );
        for asset in [
            "login.js",
            "login.css",
            "vault.js",
            "admin.js",
            "complete.js",
            "logout.js",
            "waitlist.js",
        ] {
            fs::write(output.join(asset), "").expect("write stub UI asset");
        }
        return;
    }
    let compiler = manifest.join("../../node_modules/typescript/bin/tsc");
    let paraglide = manifest.join("../../node_modules/.bin/paraglide-js");
    let status = Command::new(paraglide)
        .arg("compile")
        .arg("--project")
        .arg(manifest.join("../../project.inlang"))
        .arg("--outdir")
        .arg(manifest.join("ui/paraglide"))
        .arg("--emit-ts-declarations")
        .status()
        .expect("Paraglide JS is required; run npm ci");
    assert!(status.success(), "Worker UI messages compilation failed");
    let status = Command::new(compiler)
        .arg("--project")
        .arg(manifest.join("ui/tsconfig.json"))
        .arg("--noEmit")
        .arg("--runExternalCode")
        .status()
        .expect("TypeScript 7 compiler is required; run npm ci");
    assert!(status.success(), "Worker UI TypeScript compilation failed");
    let svelte_check = manifest.join("../../tools/svelte-check/check.cjs");
    let status = Command::new("node")
        .arg(svelte_check)
        .arg("--tsconfig")
        .arg(manifest.join("ui/tsconfig.json"))
        .arg("--tsgo")
        .arg("--fail-on-warnings")
        .status()
        .expect("svelte-check is required; run npm ci");
    assert!(status.success(), "Worker UI Svelte check failed");
    let vite = manifest.join("../../node_modules/.bin/vite");
    println!("cargo:rerun-if-env-changed=MIKAKI_UI_COVERAGE");
    for entry in ["login", "vault", "admin", "complete", "logout", "waitlist"] {
        let status = Command::new(&vite)
            .arg("build")
            .arg("--config")
            .arg(manifest.join("ui/vite.config.ts"))
            .env("MIKAKI_UI_ENTRY", entry)
            .env("MIKAKI_UI_OUTDIR", &output)
            .status()
            .expect("Vite is required; run npm ci");
        assert!(status.success(), "Worker UI Vite build failed: {entry}");
    }
}
