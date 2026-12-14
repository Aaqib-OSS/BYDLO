//! `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` of the current user only.
use super::RunValues;
use std::{io, ptr};
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS, WIN32_ERROR},
    System::Registry::{
        HKEY_CURRENT_USER, REG_SZ, RRF_RT_REG_SZ, RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW,
    },
};

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

fn wide(text: &str) -> io::Result<Vec<u16>> {
    if text.contains('\0') {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(text.encode_utf16().chain([0]).collect())
}

fn check(code: WIN32_ERROR) -> io::Result<()> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

/// The real `Run` key. Never used by tests.
#[derive(Debug, Clone, Copy)]
pub struct CurrentUserRun;

impl RunValues for CurrentUserRun {
    #[allow(unsafe_code)]
    fn get(&self, name: &str) -> io::Result<Option<String>> {
        let (key, name) = (wide(RUN_KEY)?, wide(name)?);
        let mut buffer: Vec<u16> = Vec::new();
        loop {
            let mut size =
                u32::try_from(buffer.len() * 2).map_err(|_| io::ErrorKind::InvalidData)?;
            let data = if buffer.is_empty() {
                ptr::null_mut()
            } else {
                buffer.as_mut_ptr().cast()
            };
            // SAFETY: both names are NUL-terminated and live through the call; `data` is
            // either null (size query) or a buffer of exactly `size` bytes.
            let code = unsafe {
                RegGetValueW(
                    HKEY_CURRENT_USER,
                    key.as_ptr(),
                    name.as_ptr(),
                    RRF_RT_REG_SZ,
                    ptr::null_mut(),
                    data,
                    &mut size,
                )
            };
            match code {
                ERROR_FILE_NOT_FOUND => return Ok(None),
                ERROR_MORE_DATA => {}
                ERROR_SUCCESS if !buffer.is_empty() => {
                    buffer.truncate(size as usize / 2);
                    while buffer.last() == Some(&0) {
                        buffer.pop();
                    }
                    return String::from_utf16(&buffer)
                        .map(Some)
                        .map_err(|_| io::ErrorKind::InvalidData.into());
                }
                ERROR_SUCCESS => {}
                other => return Err(io::Error::from_raw_os_error(other as i32)),
            }
            buffer.resize((size as usize).div_ceil(2).max(1), 0);
        }
    }

    #[allow(unsafe_code)]
    fn set(&self, name: &str, value: &str) -> io::Result<()> {
        let (key, name, value) = (wide(RUN_KEY)?, wide(name)?, wide(value)?);
        let bytes = u32::try_from(value.len() * 2).map_err(|_| io::ErrorKind::InvalidInput)?;
        // SAFETY: every buffer is NUL-terminated, `bytes` covers the value with its
        // terminator, and all of them live through the synchronous call.
        check(unsafe {
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                name.as_ptr(),
                REG_SZ,
                value.as_ptr().cast(),
                bytes,
            )
        })
    }

    #[allow(unsafe_code)]
    fn delete(&self, name: &str) -> io::Result<()> {
        let (key, name) = (wide(RUN_KEY)?, wide(name)?);
        // SAFETY: both names are NUL-terminated and live through the call.
        match unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr()) } {
            ERROR_FILE_NOT_FOUND => Ok(()),
            code => check(code),
        }
    }
}
