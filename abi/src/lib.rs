//! ABI shared by the user-mode service and the driver. Mirrors driver/wm_policy.h.
#![no_std]

pub const VERSION: u32 = 1;
pub const MAX_RULES: usize = 32;
pub const NAME_LEN: usize = 64;
/// CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_WRITE_ACCESS)
pub const IOCTL_SET_POLICY: u32 = (0x22 << 16) | (2 << 14) | (0x801 << 2);

const CRITICAL: [&str; 11] = [
    "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
    "services.exe", "lsass.exe", "svchost.exe",
    "userinit.exe", "logonui.exe", "dwm.exe", "wm-agent.exe",
];

#[repr(C)]
pub struct Policy {
    pub version: u32,
    pub count: u32,
    pub names: [[u16; NAME_LEN]; MAX_RULES],
}

#[derive(Debug, PartialEq, Eq)]
pub enum PolicyError {
    TooManyRules,
    EmptyName,
    NameTooLong,
    InvalidCharacter,
    CriticalProcess,
}

impl Policy {
    pub fn new(rules: &[&str]) -> Result<Self, PolicyError> {
        if rules.len() > MAX_RULES {
            return Err(PolicyError::TooManyRules);
        }
        let mut p = Policy {
            version: VERSION,
            count: rules.len() as u32,
            names: [[0; NAME_LEN]; MAX_RULES],
        };
        for (slot, name) in p.names.iter_mut().zip(rules) {
            if name.is_empty() {
                return Err(PolicyError::EmptyName);
            }
            if name.contains(['\\', '/', '\0']) {
                return Err(PolicyError::InvalidCharacter);
            }
            if CRITICAL.iter().any(|c| c.eq_ignore_ascii_case(name)) {
                return Err(PolicyError::CriticalProcess);
            }
            for (len, unit) in name.encode_utf16().enumerate() {
                // the last unit stays zero as terminator
                if len == NAME_LEN - 1 {
                    return Err(PolicyError::NameTooLong);
                }
                slot[len] = unit;
            }
        }
        Ok(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_matches_driver() {
        assert_eq!(core::mem::size_of::<Policy>(), 4104);
        assert_eq!(IOCTL_SET_POLICY, 0x0022_A004);
    }
    #[test]
    fn critical_list_matches_driver() {
        let header = include_str!("../../driver/wm_policy.h");
        let list = header.split("wm_critical[] = {").nth(1).unwrap();
        let list = list.split('}').next().unwrap();
        assert!(list.split('"').skip(1).step_by(2).eq(CRITICAL.iter().copied()));
    }
    #[test]
    fn encodes_rules() {
        let p = Policy::new(&["a.exe"]).ok().unwrap();
        assert_eq!((p.version, p.count, p.names[0][0], p.names[0][5]), (1, 1, 97, 0));
    }
    #[test]
    fn rejects_bad_input() {
        let err = |r: &[&str]| Policy::new(r).err().unwrap();
        assert_eq!(err(&[""]), PolicyError::EmptyName);
        assert_eq!(err(&["c:\\a.exe"]), PolicyError::InvalidCharacter);
        assert_eq!(err(&["LSASS.EXE"]), PolicyError::CriticalProcess);
        assert_eq!(err(&["a"; 33]), PolicyError::TooManyRules);
    }
    #[test]
    fn name_length_boundary() {
        let s = [b'a'; 64];
        let s = core::str::from_utf8(&s).unwrap();
        assert!(Policy::new(&[&s[..63]]).is_ok());
        assert_eq!(Policy::new(&[s]).err(), Some(PolicyError::NameTooLong));
    }
}
