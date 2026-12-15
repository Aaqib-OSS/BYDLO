use bydlo_core::{
    engine::Engine,
    config_import::{clash, custom_json},
    import::parse_qr_image,
    tunnel_import::wireguard_link,
};
use std::io::Read;
fn main() {
    let mut data = Vec::new();
    if std::io::stdin()
        .lock()
        .take(bydlo_core::limits::IMPORT_BYTES as u64)
        .read_to_end(&mut data)
        .is_err()
    {
        return;
    }
    let _ = parse_qr_image(&data);
    if let Ok(text) = std::str::from_utf8(&data) {
        let _ = wireguard_link(text);
        let _ = clash(text);
        for engine in [Engine::SingBox, Engine::Xray] {
            if let Ok(doc) = custom_json(engine, text) {
                assert!(doc.expose() == text)
            }
        }
    }
}
