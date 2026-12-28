use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::io::AsRawHandle;
use wm_abi::{Policy, IOCTL_SET_POLICY};

#[link(name = "kernel32")]
extern "system" {
    fn DeviceIoControl(
        device: *mut c_void, code: u32,
        input: *const c_void, input_len: u32,
        output: *mut c_void, output_len: u32,
        returned: *mut u32, overlapped: *mut c_void,
    ) -> i32;
}

pub struct Device(File);

impl Device {
    pub fn open() -> io::Result<Self> {
        OpenOptions::new().write(true).open(r"\\.\WmAgent").map(Device)
    }
}

impl wm_agent::Driver for Device {
    fn set_policy(&mut self, policy: &Policy) -> io::Result<()> {
        let mut returned = 0;
        // SAFETY: the handle is open, `policy` is a live repr(C) value of the
        // stated size, there is no output buffer and the call is synchronous.
        let ok = unsafe {
            DeviceIoControl(
                self.0.as_raw_handle().cast(), IOCTL_SET_POLICY,
                (policy as *const Policy).cast(), std::mem::size_of::<Policy>() as u32,
                std::ptr::null_mut(), 0, &mut returned, std::ptr::null_mut(),
            )
        };
        if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }
}
