//! Windows DACL transfer for completed public-key staging files.

use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    GetSecurityInfo, SE_FILE_OBJECT, SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorControl,
    PROTECTED_DACL_SECURITY_INFORMATION, SE_DACL_PROTECTED, UNPROTECTED_DACL_SECURITY_INFORMATION,
};

struct Descriptor(*mut c_void);

impl Drop for Descriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: GetSecurityInfo allocated this descriptor with LocalAlloc.
            unsafe { LocalFree(self.0) };
        }
    }
}

struct SourceDacl {
    // Owns the allocation containing dacl until SetSecurityInfo returns.
    _descriptor: Descriptor,
    dacl: *mut ACL,
    protected: bool,
}

fn read_source_dacl(source: &File) -> io::Result<SourceDacl> {
    let mut dacl = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: The source handle is live and all out-pointers are writable.
    let status = unsafe {
        GetSecurityInfo(
            source.as_raw_handle().cast(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    let descriptor = Descriptor(descriptor);
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if descriptor.0.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "source public key has no security descriptor",
        ));
    }
    let mut control = 0u16;
    let mut revision = 0u32;
    // SAFETY: GetSecurityInfo returned a live security descriptor.
    if unsafe { GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(SourceDacl {
        _descriptor: descriptor,
        dacl,
        protected: control & SE_DACL_PROTECTED != 0,
    })
}

pub(super) fn copy_windows_dacl(source: &File, destination: &File) -> io::Result<()> {
    let source_acl = read_source_dacl(source)?;
    let inheritance = if source_acl.protected {
        PROTECTED_DACL_SECURITY_INFORMATION
    } else {
        UNPROTECTED_DACL_SECURITY_INFORMATION
    };
    // SAFETY: The source DACL points into the live descriptor. The destination
    // is an owned secure-temp handle with WRITE_DAC, live for this call.
    let status = unsafe {
        SetSecurityInfo(
            destination.as_raw_handle().cast(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | inheritance,
            null_mut(),
            null_mut(),
            source_acl.dacl,
            null_mut(),
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    destination.sync_all()
}
