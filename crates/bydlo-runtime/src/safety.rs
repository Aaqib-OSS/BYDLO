//! Development safety policy: the last line of defence against starting real network engines or
//! changing system networking on a developer machine or in CI.
//!
//! * `BYDLO_SAFE_DEV=1` refuses every real engine start and every privileged operation.
//! * Mock Mode (`--mock` or `BYDLO_MOCK=1`, or the saved preference) replaces every engine with
//!   the mock engine; a real start attempted in Mock Mode is a bug and is refused as well.
//!
//! Every code path that starts an engine or asks the helper for a privileged operation calls
//! [`SafetyPolicy::ensure_allowed`] first. Nothing in the program can switch the lock off once it
//! comes from the environment.

use std::ffi::{OsStr, OsString};
use std::fmt;

/// Environment variable of the development safety lock.
pub const SAFE_DEV_VAR: &str = "BYDLO_SAFE_DEV";
/// Environment variable that forces Mock Mode for the session.
pub const MOCK_VAR: &str = "BYDLO_MOCK";
/// Set by GitHub Actions on its runners.
pub const GITHUB_ACTIONS_VAR: &str = "GITHUB_ACTIONS";
/// Set only by the e2e workflow (ADR-0008).
pub const E2E_VAR: &str = "BYDLO_E2E";
/// Command-line flag that forces Mock Mode for the session.
pub const MOCK_FLAG: &str = "--mock";

/// Which engine implementation the session uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineMode {
    /// Real engine adapters.
    Real,
    /// The mock engine: no processes, no network.
    Mock,
}

/// An action the policy guards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardedAction {
    /// Start a real network engine process or library.
    StartEngine,
    /// TUN, system proxy, DNS, routes, firewall or drivers (through the helper).
    PrivilegedOperation,
}

impl fmt::Display for GuardedAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::StartEngine => "start a real network engine",
            Self::PrivilegedOperation => "perform a privileged network operation",
        })
    }
}

/// Why an action was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalReason {
    /// `BYDLO_SAFE_DEV` is set.
    SafeDevLock,
    /// The session runs in Mock Mode.
    MockMode,
}

/// A guarded action was refused by the safety policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SafetyError {
    /// The refused action.
    pub action: GuardedAction,
    /// Why it was refused.
    pub reason: RefusalReason,
}

impl fmt::Display for SafetyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.reason {
            RefusalReason::SafeDevLock => write!(
                f,
                "refused to {}: {SAFE_DEV_VAR} is set (development safety lock); use Mock Mode for testing",
                self.action
            ),
            RefusalReason::MockMode => {
                write!(
                    f,
                    "refused to {}: the session runs in Mock Mode",
                    self.action
                )
            }
        }
    }
}

impl std::error::Error for SafetyError {}

/// Safety settings of the running session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SafetyPolicy {
    safe_dev: bool,
    mock: bool,
}

impl SafetyPolicy {
    /// Reads the policy from this process's environment and command line.
    #[must_use]
    pub fn from_process() -> Self {
        Self::from_sources(|name| std::env::var_os(name), std::env::args_os().skip(1))
    }

    /// Builds the policy from an environment lookup and command-line arguments (without the
    /// program name). Tests use this instead of changing the real process environment.
    pub fn from_sources<E, I>(env: E, args: I) -> Self
    where
        E: Fn(&str) -> Option<OsString>,
        I: IntoIterator,
        I::Item: AsRef<OsStr>,
    {
        let safe_dev = is_truthy(env(SAFE_DEV_VAR).as_deref());
        let mock = is_truthy(env(MOCK_VAR).as_deref())
            || args.into_iter().any(|arg| arg.as_ref() == MOCK_FLAG);
        Self { safe_dev, mock }
    }

    /// Applies the saved Mock Mode preference. It can turn Mock Mode on, never off: a session
    /// forced into Mock Mode by the flag or the environment stays there.
    #[must_use]
    pub fn with_saved_mock(self, saved_mock: bool) -> Self {
        Self {
            mock: self.mock || saved_mock,
            ..self
        }
    }

    /// True when the development safety lock is active.
    #[must_use]
    pub fn is_safe_dev(&self) -> bool {
        self.safe_dev
    }

    /// Engine implementation for this session.
    #[must_use]
    pub fn engine_mode(&self) -> EngineMode {
        if self.mock {
            EngineMode::Mock
        } else {
            EngineMode::Real
        }
    }

    /// The policy of the e2e workflow (ADR-0008): real engines only on a GitHub Actions runner
    /// with the e2e variable set and neither the safety lock nor Mock Mode active. Anywhere
    /// else, including every developer machine and agent session, this returns `None`.
    pub fn ci_e2e<E>(env: E) -> Option<Self>
    where
        E: Fn(&str) -> Option<OsString>,
    {
        let exact = |name: &str, value: &str| env(name).is_some_and(|v| v == value);
        let policy = Self::from_sources(&env, std::iter::empty::<&OsStr>());
        (exact(GITHUB_ACTIONS_VAR, "true")
            && exact(E2E_VAR, "1")
            && policy.ensure_allowed(GuardedAction::StartEngine).is_ok())
        .then_some(policy)
    }

    /// Returns an error if `action` must not run in this session.
    ///
    /// # Errors
    ///
    /// [`SafetyError`] when the safety lock is set or the session runs in Mock Mode.
    pub fn ensure_allowed(&self, action: GuardedAction) -> Result<(), SafetyError> {
        let reason = if self.safe_dev {
            RefusalReason::SafeDevLock
        } else if self.mock {
            RefusalReason::MockMode
        } else {
            return Ok(());
        };
        Err(SafetyError { action, reason })
    }

    /// This policy, tightened by the environment of the running process. A policy that callers
    /// pass around can never loosen the lock or Mock Mode imposed on this process.
    #[must_use]
    pub fn with_process(self) -> Self {
        self.tightened(Self::from_process())
    }

    fn tightened(self, other: Self) -> Self {
        Self {
            safe_dev: self.safe_dev || other.safe_dev,
            mock: self.mock || other.mock,
        }
    }
}

/// Checks `action` against the environment of the running process only. Every boundary that
/// starts a process or changes the system calls this, whatever policy its caller holds.
///
/// # Errors
///
/// [`SafetyError`] when the safety lock is set or the process runs in Mock Mode.
pub fn ensure_process_allows(action: GuardedAction) -> Result<(), SafetyError> {
    SafetyPolicy::from_process().ensure_allowed(action)
}

impl From<SafetyError> for std::io::Error {
    fn from(error: SafetyError) -> Self {
        Self::other(error)
    }
}

fn is_truthy(value: Option<&OsStr>) -> bool {
    value.and_then(OsStr::to_str).is_some_and(|v| {
        let v = v.trim();
        v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("yes")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACTIONS: [GuardedAction; 2] = [
        GuardedAction::StartEngine,
        GuardedAction::PrivilegedOperation,
    ];

    fn policy(env: &[(&str, &str)], args: &[&str]) -> SafetyPolicy {
        let env: Vec<(String, OsString)> = env
            .iter()
            .map(|(k, v)| ((*k).to_owned(), OsString::from(v)))
            .collect();
        SafetyPolicy::from_sources(
            |name| env.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone()),
            args,
        )
    }

    #[test]
    fn clean_environment_allows_real_engines() {
        let p = policy(&[], &[]);
        assert!(!p.is_safe_dev());
        assert_eq!(p.engine_mode(), EngineMode::Real);
        for action in ACTIONS {
            assert_eq!(p.ensure_allowed(action), Ok(()));
        }
    }

    #[test]
    fn safe_dev_refuses_every_guarded_action() {
        for value in ["1", "true", "TRUE", "yes", " 1 "] {
            let p = policy(&[(SAFE_DEV_VAR, value)], &[]);
            assert!(p.is_safe_dev(), "{value:?}");
            for action in ACTIONS {
                let err = p.ensure_allowed(action).unwrap_err();
                assert_eq!(err.reason, RefusalReason::SafeDevLock);
                assert!(err.to_string().contains(SAFE_DEV_VAR));
            }
        }
    }

    #[test]
    fn falsy_values_do_not_lock() {
        for value in ["", "0", "false", "no", "on"] {
            assert!(!policy(&[(SAFE_DEV_VAR, value), (MOCK_VAR, value)], &[]).is_safe_dev());
            assert_eq!(
                policy(&[(MOCK_VAR, value)], &[]).engine_mode(),
                EngineMode::Real,
                "{value:?}"
            );
        }
    }

    #[test]
    fn mock_flag_or_variable_selects_mock_engine() {
        for p in [policy(&[], &[MOCK_FLAG]), policy(&[(MOCK_VAR, "1")], &[])] {
            assert_eq!(p.engine_mode(), EngineMode::Mock);
            for action in ACTIONS {
                assert_eq!(
                    p.ensure_allowed(action).unwrap_err().reason,
                    RefusalReason::MockMode
                );
            }
        }
    }

    #[test]
    fn mock_flag_must_match_exactly() {
        assert_eq!(
            policy(&[], &["--mocked", "mock", "--MOCK"]).engine_mode(),
            EngineMode::Real
        );
    }

    #[test]
    fn saved_preference_cannot_disable_forced_mock() {
        let forced = policy(&[], &[MOCK_FLAG]);
        assert_eq!(
            forced.with_saved_mock(false).engine_mode(),
            EngineMode::Mock
        );
        assert_eq!(
            policy(&[], &[]).with_saved_mock(true).engine_mode(),
            EngineMode::Mock
        );
    }

    #[test]
    fn safe_dev_lock_wins_over_mock_reason() {
        let p = policy(&[(SAFE_DEV_VAR, "1")], &[MOCK_FLAG]).with_saved_mock(false);
        assert_eq!(
            p.ensure_allowed(GuardedAction::StartEngine)
                .unwrap_err()
                .reason,
            RefusalReason::SafeDevLock
        );
    }

    #[test]
    fn process_environment_only_tightens_a_policy() {
        let open = policy(&[], &[]);
        let locked = policy(&[(SAFE_DEV_VAR, "1")], &[]);
        let mock = policy(&[], &[MOCK_FLAG]);
        assert_eq!(open.tightened(open), open);
        assert!(open.tightened(locked).is_safe_dev());
        assert!(locked.tightened(open).is_safe_dev());
        assert_eq!(open.tightened(mock).engine_mode(), EngineMode::Mock);
        assert_eq!(mock.tightened(open).engine_mode(), EngineMode::Mock);
    }

    #[test]
    fn e2e_engines_run_only_on_ci_runners_without_the_lock() {
        let ci = [("GITHUB_ACTIONS", "true"), ("BYDLO_E2E", "1")];
        let run = |env: &[(&str, &str)]| {
            let env: Vec<(String, OsString)> = env
                .iter()
                .map(|(k, v)| ((*k).to_owned(), OsString::from(v)))
                .collect();
            SafetyPolicy::ci_e2e(|name| env.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone()))
        };
        assert!(run(&ci).is_some());
        assert!(run(&[]).is_none());
        assert!(run(&[("BYDLO_E2E", "1")]).is_none());
        assert!(run(&[("GITHUB_ACTIONS", "true")]).is_none());
        assert!(run(&[("GITHUB_ACTIONS", "1"), ("BYDLO_E2E", "1")]).is_none());
        assert!(run(&[ci[0], ci[1], ("BYDLO_SAFE_DEV", "1")]).is_none());
        assert!(run(&[ci[0], ci[1], ("BYDLO_MOCK", "1")]).is_none());
    }

    #[test]
    fn this_process_never_qualifies_for_e2e_outside_ci() {
        // Local checks and the required CI checks run with BYDLO_SAFE_DEV=1.
        if std::env::var_os(SAFE_DEV_VAR).is_some() {
            assert!(SafetyPolicy::ci_e2e(|n| std::env::var_os(n)).is_none());
        }
    }
}
