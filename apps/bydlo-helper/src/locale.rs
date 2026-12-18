//! Message language follows the first non-empty locale variable preserved by sudo.

pub(crate) fn russian() -> bool {
    russian_from(|name| std::env::var(name).ok())
}

fn russian_from(lookup: impl FnMut(&str) -> Option<String>) -> bool {
    ["LC_ALL", "LC_MESSAGES", "LANG"]
        .into_iter()
        .filter_map(lookup)
        .find(|value| !value.is_empty())
        .is_some_and(|value| value.starts_with("ru"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_nonempty_locale_selects_the_message_language() {
        let russian = |all: Option<&str>, messages: Option<&str>, lang: Option<&str>| {
            russian_from(|name| {
                match name {
                    "LC_ALL" => all,
                    "LC_MESSAGES" => messages,
                    "LANG" => lang,
                    _ => panic!("unexpected locale variable: {name}"),
                }
                .map(String::from)
            })
        };
        assert!(!russian(Some("C.UTF-8"), Some("ru"), Some("ru")));
        assert!(russian(Some(""), Some("ru_RU.UTF-8"), Some("en_US")));
        assert!(!russian(None, Some("en_US.UTF-8"), Some("ru")));
        assert!(russian(None, Some(""), Some("ru")));
        assert!(!russian(None, None, None));
    }
}
