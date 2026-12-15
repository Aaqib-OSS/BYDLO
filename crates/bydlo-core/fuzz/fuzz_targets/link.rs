//! One UTF-8 test case per process for stdin-based fuzzers.
use bydlo_core::{
    engine::Engine,
    config_import::{custom_json},
    generate::{Mode, Routing, generate},
    import::parse_link,
};

fn main() {
    let Ok(text) = std::io::read_to_string(std::io::stdin().lock()) else {
        return;
    };
    let Ok(profile) = parse_link(&text) else {
        return;
    };
    for engine in [Engine::SingBox, Engine::Xray] {
        if let Ok(doc) = generate(engine, &profile, Mode::Tun, Routing::EXCEPT_RUSSIAN)
            && doc.expose().len() <= 4 * 1024 * 1024
        {
            assert!(custom_json(engine, doc.expose()).is_ok());
        }
    }
}
