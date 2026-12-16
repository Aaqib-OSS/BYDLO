fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Slint uses CARGO_PKG_NAME as the gettext domain. Share the desktop catalog.
    let translations = std::path::PathBuf::from(std::env::var("OUT_DIR")?).join("translations");
    let messages = translations.join("ru/LC_MESSAGES");
    std::fs::create_dir_all(&messages)?;
    let source = "../../ui/translations/ru/LC_MESSAGES/bydlo.po";
    println!("cargo:rerun-if-changed={source}");
    std::fs::copy(source, messages.join("bydlo-android.po"))?;
    let config = slint_build::CompilerConfiguration::new().with_bundled_translations(translations);
    slint_build::compile_with_config("../bydlo/desktop.slint", config)?;
    Ok(())
}
