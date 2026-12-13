fn main() {
    // The .po files carry no msgctxt, so strings are looked up without the component-name context.
    let config = slint_build::CompilerConfiguration::new()
        .with_bundled_translations("translations")
        .with_default_translation_context(slint_build::DefaultTranslationContext::None);
    slint_build::compile_with_config("ui/app.slint", config).expect("compile the Slint UI");
}
