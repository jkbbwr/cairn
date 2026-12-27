fn main() {
    cairn_build::configure_userspace_linker();
    let config = slint_build::CompilerConfiguration::new()
        .embed_resources(slint_build::EmbedResourcesKind::EmbedForSoftwareRenderer);
    slint_build::compile_with_config("ui/explorer.slint", config)
        .expect("failed to compile ui/explorer.slint");
}
