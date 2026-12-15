/// An ASCII domain or routing suffix without a trailing dot. IP literals are excluded.
pub fn valid_domain(name: &str) -> bool {
    name.len() <= 253
        && name.parse::<std::net::IpAddr>().is_err()
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_suffixes_and_checks_label_and_total_lengths() {
        for name in ["ru", "Ex-Ample.org", "xn--p1ai"] {
            assert!(valid_domain(name));
        }
        for name in [
            "",
            ".org",
            "a..b",
            "a.",
            "-a",
            "a-",
            "a_b",
            "127.0.0.1",
            "::1",
            "рф",
        ] {
            assert!(!valid_domain(name), "{name}");
        }
        let label = "a".repeat(63);
        assert!(valid_domain(&label));
        assert!(!valid_domain(&format!("{label}b")));
        let longest = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert!(valid_domain(&longest));
        assert!(!valid_domain(&format!("{longest}b")));
    }
}
