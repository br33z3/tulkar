fn main() {
    let mut attributes = tauri_build::Attributes::new();
    // Only the release build requires administrator; the debug build can run without elevation.
    if std::env::var("PROFILE").as_deref() == Ok("release") {
        attributes = attributes.windows_attributes(
            tauri_build::WindowsAttributes::new().app_manifest(include_str!("admin.manifest")),
        );
    }
    tauri_build::try_build(attributes).expect("tauri build failed");
}
