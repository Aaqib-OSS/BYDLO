//! The one user account allowed to talk to this helper. It is fixed when the service is
//! installed and passed on the service command line; every connection is compared with it.
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Owner(String);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InvalidOwner;

impl fmt::Display for InvalidOwner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid owner: expected a non-root UID or a user account SID")
    }
}

impl Owner {
    /// A decimal UID other than root.
    #[cfg(any(unix, test))]
    pub(crate) fn uid(text: &str) -> Result<Self, InvalidOwner> {
        match text.parse::<u32>() {
            Ok(uid) if uid != 0 && uid.to_string() == text => Ok(Self(text.to_owned())),
            _ => Err(InvalidOwner),
        }
    }

    #[cfg(any(windows, test))]
    /// The SID of a local, domain or Microsoft Entra user account. Service and well-known
    /// SIDs such as SYSTEM are refused.
    pub(crate) fn sid(text: &str) -> Result<Self, InvalidOwner> {
        let rest = ["S-1-5-21-", "S-1-12-1-"]
            .iter()
            .find_map(|prefix| text.strip_prefix(prefix))
            .ok_or(InvalidOwner)?;
        let valid = rest
            .split('-')
            .all(|part| !part.is_empty() && part.len() <= 10 && part.parse::<u32>().is_ok());
        if valid && rest.split('-').count() >= 2 {
            Ok(Self(text.to_owned()))
        } else {
            Err(InvalidOwner)
        }
    }

    #[cfg(unix)]
    pub(crate) fn parse(text: &str) -> Result<Self, InvalidOwner> {
        Self::uid(text)
    }

    #[cfg(windows)]
    pub(crate) fn parse(text: &str) -> Result<Self, InvalidOwner> {
        Self::sid(text)
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    /// The caller identity reported by the OS must equal the owner exactly.
    pub(crate) fn admits(&self, caller: &str) -> bool {
        self.0 == caller
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uids_must_be_canonical_and_not_root() {
        assert!(Owner::uid("1000").is_ok());
        for bad in [
            "0",
            "",
            "-1",
            "01000",
            "+1000",
            "1000 ",
            "4294967296",
            "abc",
        ] {
            assert_eq!(Owner::uid(bad), Err(InvalidOwner), "{bad:?}");
        }
    }

    #[test]
    fn only_user_account_sids_are_accepted() {
        assert!(Owner::sid("S-1-5-21-1004336348-1177238915-682003330-1001").is_ok());
        assert!(Owner::sid("S-1-12-1-1234-5678-9012-3456").is_ok());
        for bad in [
            "S-1-5-18",
            "S-1-5-32-544",
            "S-1-1-0",
            "S-1-5-21-",
            "S-1-5-21-1",
            "S-1-5-21-1--2",
            "S-1-5-21-1-2;",
            "S-1-5-21-1-99999999999",
        ] {
            assert_eq!(Owner::sid(bad), Err(InvalidOwner), "{bad:?}");
        }
    }

    #[test]
    fn callers_must_match_exactly() {
        let owner = Owner::uid("1000").unwrap();
        assert!(owner.admits("1000"));
        assert!(!owner.admits("1001"));
        assert!(!owner.admits("0"));
    }
}
