/*
 * Tauri build script.
 *
 * On Windows, embed `app.manifest` into the executable instead of the
 * tauri-build default manifest. It declares Windows 10/11 support,
 * PerMonitorV2 DPI awareness, long-path awareness, the UTF-8 active code
 * page and Common Controls v6 visual styles. The requested execution
 * level stays `asInvoker`: TUN mode elevates only the separate core
 * helper via ShellExecuteW "runas" (see src/worker.rs), so the main
 * application itself never requires administrator rights.
 */
fn main() {
    let windows = tauri_build::WindowsAttributes::new().app_manifest(include_str!("app.manifest"));
    let attributes = tauri_build::Attributes::new().windows_attributes(windows);
    tauri_build::try_build(attributes).expect("failed to run tauri build script");
}
