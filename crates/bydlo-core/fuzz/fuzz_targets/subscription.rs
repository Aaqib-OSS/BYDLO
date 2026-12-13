//! One UTF-8 test case per process for stdin-based fuzzers.
fn main() {
    if let Ok(text) = std::io::read_to_string(std::io::stdin().lock()) {
        let _ = bydlo_core::import::parse_subscription(&text);
    }
}
