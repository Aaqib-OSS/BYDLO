//! Current user's LAN proxy only. Never change WinHTTP, bypass lists, PAC
//! addresses, dial-up connections or machine policy.
use std::{io, ptr};
use windows_sys::Win32::{Foundation::GlobalFree, Networking::WinInet::*};

fn options() -> [INTERNET_PER_CONN_OPTIONW; 2] {
    [INTERNET_PER_CONN_FLAGS_UI, INTERNET_PER_CONN_PROXY_SERVER].map(|dw_option| {
        INTERNET_PER_CONN_OPTIONW {
            dwOption: dw_option,
            ..Default::default()
        }
    })
}
fn list(options: &mut [INTERNET_PER_CONN_OPTIONW; 2]) -> INTERNET_PER_CONN_OPTION_LISTW {
    INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        dwOptionCount: 2,
        pOptions: options.as_mut_ptr(),
        ..Default::default()
    }
}

#[allow(unsafe_code)]
pub fn read() -> io::Result<(u32, String)> {
    let mut options = options();
    let mut list = list(&mut options);
    let mut size = list.dwSize;
    // SAFETY: both arrays live through the synchronous query. On success
    // WinINet returns a DWORD and a GlobalAlloc-owned, NUL-terminated PWSTR.
    unsafe {
        if InternetQueryOptionW(
            ptr::null(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            (&raw mut list).cast(),
            &mut size,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let value = options[1].Value.pszValue;
        let server = if value.is_null() {
            String::new()
        } else {
            let mut len = 0;
            while *value.add(len) != 0 {
                len += 1;
            }
            let text = String::from_utf16(std::slice::from_raw_parts(value, len));
            GlobalFree(value.cast());
            text.map_err(|_| io::ErrorKind::InvalidData)?
        };
        Ok((options[0].Value.dwValue, server))
    }
}

pub fn validate(flags: u32, server: &str) -> io::Result<()> {
    if flags & !15 != 0
        || server.contains('@')
        || server.chars().any(char::is_control)
        || server.len() > 8192
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

#[allow(unsafe_code)]
pub fn write(flags: u32, server: &str) -> io::Result<()> {
    validate(flags, server)?;
    let mut server: Vec<_> = server.encode_utf16().chain([0]).collect();
    let mut options = options();
    options[0].dwOption = INTERNET_PER_CONN_FLAGS;
    options[0].Value.dwValue = flags;
    options[1].Value.pszValue = server.as_mut_ptr();
    let list = list(&mut options);
    // SAFETY: the list, both options and UTF-16 buffer remain live through
    // the call. The two notification options do not take a buffer.
    unsafe {
        if InternetSetOptionW(
            ptr::null(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            (&raw const list).cast(),
            list.dwSize,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut failure = None;
        for option in [INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_OPTION_REFRESH] {
            if InternetSetOptionW(ptr::null(), option, ptr::null(), 0) == 0 {
                failure.get_or_insert_with(io::Error::last_os_error);
            }
        }
        failure.map_or(Ok(()), Err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn proxy_snapshot_is_safe_to_restore() {
        assert!(validate(1, "").is_ok());
        assert!(validate(15, "http=localhost:80;https=localhost:443").is_ok());
        assert!(validate(16, "").is_err());
        for value in ["user@host", "bad\0host", "bad\nhost", &"x".repeat(8193)] {
            assert!(validate(3, value).is_err());
        }
    }
}
