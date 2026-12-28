//! Platform-independent logic: parse rules, build the policy, hand it to a driver.
use wm_abi::{Policy, PolicyError};

pub trait Driver {
    fn set_policy(&mut self, policy: &Policy) -> std::io::Result<()>;
}

#[derive(Debug)]
pub enum ApplyError {
    Policy(PolicyError),
    Driver(std::io::Error),
}

/// One executable name per line; blank lines and `#` comments are ignored.
pub fn parse_rules(text: &str) -> Vec<&str> {
    text.trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

/// Returns the number of rules applied. An invalid file changes nothing.
pub fn apply(text: &str, driver: &mut impl Driver) -> Result<usize, ApplyError> {
    let rules = parse_rules(text);
    let policy = Policy::new(&rules).map_err(ApplyError::Policy)?;
    driver.set_policy(&policy).map_err(ApplyError::Driver)?;
    Ok(rules.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Fake {
        sent: Vec<u32>,
        fail: bool,
    }
    impl Driver for Fake {
        fn set_policy(&mut self, p: &Policy) -> std::io::Result<()> {
            if self.fail {
                return Err(std::io::ErrorKind::PermissionDenied.into());
            }
            self.sent.push(p.count);
            Ok(())
        }
    }

    #[test]
    fn parses_bom_comments_and_crlf() {
        assert_eq!(parse_rules("\u{feff}# x\r\n a.exe \r\n\r\nb.exe"), ["a.exe", "b.exe"]);
    }
    #[test]
    fn applies_valid_rules() {
        let mut d = Fake::default();
        assert_eq!(apply("a.exe\nb.exe", &mut d).unwrap(), 2);
        assert_eq!(d.sent, [2]);
    }
    #[test]
    fn invalid_rules_never_reach_driver() {
        let mut d = Fake::default();
        assert!(matches!(apply("a.exe\nlsass.exe", &mut d), Err(ApplyError::Policy(_))));
        assert!(d.sent.is_empty());
    }
    #[test]
    fn driver_errors_are_reported() {
        let mut d = Fake { fail: true, ..Fake::default() };
        assert!(matches!(apply("a.exe", &mut d), Err(ApplyError::Driver(_))));
    }
}
