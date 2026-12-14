//! One UTF-8 test case per process for stdin-based fuzzers.
fn main() {
    if let Ok(text) = std::io::read_to_string(std::io::stdin().lock()) {
        if let Ok(config) = bydlo_core::openvpn::parse(&text) {
            // Canonical output must parse again and stay stable.
            let text = config.render();
            let again = bydlo_core::openvpn::parse(text.expose()).map(|c| c.render());
            assert!(again.is_ok_and(|a| a.expose() == text.expose()));
        }
    }
}
