fn main() -> Result<(), slint_build::CompileError> {
    let config = slint_build::CompilerConfiguration::new()
        .with_bundled_translations("../../ui/translations");
    slint_build::compile_with_config("desktop.slint", config)
}
