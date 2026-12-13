//! One UTF-8 test case per process for stdin-based fuzzers.
fn main() {
    let Ok(text) = std::io::read_to_string(std::io::stdin().lock()) else {
        return;
    };
    if let Ok(result) = bydlo_core::import::parse_subscription(&text) {
        assert!(!result.profiles.is_empty());
        let mut previous = 0;
        for line in result.skipped {
            assert!(line.number > previous);
            previous = line.number;
        }
    }
}
