//! Build script for lockzippy.
//!
//! Idempotently installs git hooks from scripts/ into .git/hooks/ on every
//! `cargo build`. The hooks enforce formatting and prevent direct pushes to main.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=scripts/pre-commit");
    println!("cargo:rerun-if-changed=scripts/pre-push");
    install_git_hooks();
    #[cfg(feature = "ffi-anchor")]
    build_ffi_anchor();
}

/// Compile the vendored competitor C under `--features ffi-anchor`:
///  * tiny-AES-c  (software C baseline)          — cc
///  * mbedTLS 3.6.4 (subset: AES / AES-CE / SHA-256 / platform)
///  * OpenSSL (EVP C oracle; libcrypto via its own Configure + make)
/// plus `ffi/anchor.c`, the glue that exposes one matched-settings entry
/// per competitor. See study/confidence-audit-lockzippy.md.
#[cfg(feature = "ffi-anchor")]
fn build_ffi_anchor() {
    let openssl_dir = std::path::Path::new("external/openssl");
    let mbedtls_dir = std::path::Path::new("external/mbedtls");
    let tiny_dir = std::path::Path::new("external/tiny-AES-c");
    assert!(
        openssl_dir.join("Configure").exists()
            && mbedtls_dir.join("library/aes.c").exists()
            && tiny_dir.join("aes.c").exists(),
        "ffi-anchor: external/ submodules are empty; run `git submodule update --init`"
    );

    build_openssl(openssl_dir);
    build_mbedtls(mbedtls_dir);
    build_tiny_aes(tiny_dir);
    build_anchor_glue(openssl_dir, mbedtls_dir, tiny_dir);
}

/// Build OpenSSL's libcrypto.a with its own build system. Expensive (a few
/// minutes) but once per target dir; everything is cached afterwards.
#[cfg(feature = "ffi-anchor")]
fn build_openssl(dir: &std::path::Path) {
    let lib = dir.join("libcrypto.a");
    if lib.exists() {
        println!("cargo:rerun-if-changed=ffi/anchor.c");
        link_openssl(dir);
        return;
    }
    let status = std::process::Command::new("perl")
        .arg("Configure")
        .arg("no-shared")
        .arg("no-tests")
        .arg("-O2")
        .current_dir(dir)
        .status()
        .expect("run openssl Configure (perl)");
    assert!(status.success(), "openssl Configure failed");
    // Generate the mandatory derived headers (opensslv.h, opensslconf.h, …)
    // before compiling: without them gcc falls back to the system libssl
    // headers, whose older version (3.0.x) fails the API-compat sanity check
    // in include/openssl/macros.h against this tree's CONFIGURED_API.
    let status = std::process::Command::new("make")
        .arg("-j2")
        .arg("build_generated")
        .current_dir(dir)
        .status()
        .expect("run make build_generated");
    assert!(status.success(), "openssl make build_generated failed");
    let status = std::process::Command::new("make")
        .arg("-j2")
        .arg("libcrypto.a")
        .current_dir(dir)
        .status()
        .expect("run make libcrypto.a");
    assert!(status.success(), "openssl make libcrypto.a failed");
    assert!(lib.exists(), "libcrypto.a missing after make");
    link_openssl(dir);
}

#[cfg(feature = "ffi-anchor")]
fn link_openssl(dir: &std::path::Path) {
    println!("cargo:rustc-link-search=native={}", dir.display());
    println!("cargo:rustc-link-lib=static=crypto");
}

/// Compile the mbedTLS subset the anchors need (AES core + ARMv8 AES-CE
/// driver + SHA-256 + platform_util) with the crate's default config.
#[cfg(feature = "ffi-anchor")]
fn build_mbedtls(dir: &std::path::Path) {
    let mut b = cc::Build::new();
    for f in ["aes.c", "aesce.c", "sha256.c", "platform_util.c"] {
        b.file(dir.join("library").join(f));
        println!("cargo:rerun-if-changed=external/mbedtls/library/{f}");
    }
    b.include(dir.join("include"))
        .opt_level(2)
        .warnings(false)
        .compile("mbedcrypto_anchor");
}

fn install_git_hooks() {
    let git = std::path::Path::new(".git");
    if !git.is_dir() {
        return; // missing or a file (git worktree)
    }
    install_hook("scripts/pre-commit", ".git/hooks/pre-commit");
    install_hook("scripts/pre-push", ".git/hooks/pre-push");
}

fn install_hook(src: &str, dst: &str) {
    let src = std::path::Path::new(src);
    let dst = std::path::Path::new(dst);

    if !src.exists() {
        return;
    }

    let needs_update = !dst.exists() || {
        let src_mtime = src.metadata().and_then(|m| m.modified()).ok();
        let dst_mtime = dst.metadata().and_then(|m| m.modified()).ok();
        src_mtime > dst_mtime
    };

    if needs_update {
        let content = std::fs::read(src).unwrap_or_else(|_| panic!("read {}", src.display()));
        std::fs::write(dst, &content).unwrap_or_else(|_| panic!("write {}", dst.display()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dst, std::fs::Permissions::from_mode(0o755))
                .unwrap_or_else(|_| panic!("chmod +x {}", dst.display()));
        }
    }
}

/// Compile tiny-AES-c (software C baseline) with CBC + AES256 enabled.
#[cfg(feature = "ffi-anchor")]
fn build_tiny_aes(dir: &std::path::Path) {
    let mut b = cc::Build::new();
    b.file(dir.join("aes.c"))
        .include(dir)
        .define("CBC", Some("1"))
        .define("AES256", Some("1"))
        .opt_level(2)
        .warnings(false)
        .compile("tiny_aes_anchor");
    println!("cargo:rerun-if-changed=external/tiny-AES-c/aes.c");
}

/// The anchor glue: one matched-settings entry per competitor
/// (`ffi/anchor.c`), linked against the three vendored builds.
#[cfg(feature = "ffi-anchor")]
fn build_anchor_glue(
    openssl_dir: &std::path::Path,
    mbedtls_dir: &std::path::Path,
    tiny_dir: &std::path::Path,
) {
    let mut b = cc::Build::new();
    b.file("ffi/anchor.c")
        .include(openssl_dir.join("include"))
        .include(mbedtls_dir.join("include"))
        .include(tiny_dir)
        .define("OPENSSL_SUPPRESS_DEPRECATED", Some("1"))
        .opt_level(2)
        .warnings(false)
        .compile("anchor");
    println!("cargo:rerun-if-changed=ffi/anchor.c");
}
