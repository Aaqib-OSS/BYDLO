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
    write_with(flags, server, |option, data, size| {
        // SAFETY: write_with keeps the list, options and UTF-16 buffer alive
        // through this synchronous call. Notifications use a null buffer.
        if unsafe { InternetSetOptionW(ptr::null(), option, data, size) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })
}

fn write_with(
    flags: u32,
    server: &str,
    mut set: impl FnMut(u32, *const std::ffi::c_void, u32) -> io::Result<()>,
) -> io::Result<()> {
    validate(flags, server)?;
    let mut server: Vec<_> = server.encode_utf16().chain([0]).collect();
    let mut options = options();
    options[0].dwOption = INTERNET_PER_CONN_FLAGS;
    options[0].Value.dwValue = flags;
    options[1].Value.pszValue = server.as_mut_ptr();
    let list = list(&mut options);
    set(
        INTERNET_OPTION_PER_CONNECTION_OPTION,
        (&raw const list).cast(),
        list.dwSize,
    )?;
    // Always try both notifications, retaining the first error.
    let changed = set(INTERNET_OPTION_SETTINGS_CHANGED, ptr::null(), 0);
    changed.and(set(INTERNET_OPTION_REFRESH, ptr::null(), 0))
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

    #[test]
    #[allow(unsafe_code)]
    fn writes_only_lan_flags_and_server_then_notifies() {
        let server = "http=прокси:8080;https=localhost:443";
        let expected: Vec<_> = server.encode_utf16().chain([0]).collect();
        let mut calls = Vec::new();
        write_with(15, server, |option, data, size| {
            calls.push(option);
            if option == INTERNET_OPTION_PER_CONNECTION_OPTION {
                assert_eq!(size as usize, size_of::<INTERNET_PER_CONN_OPTION_LISTW>());
                assert!(!data.is_null());
                // SAFETY: write_with owns the list and both backing arrays
                // for this callback. Check option tags before reading unions.
                unsafe {
                    let list = &*data.cast::<INTERNET_PER_CONN_OPTION_LISTW>();
                    assert!(list.pszConnection.is_null());
                    assert_eq!(list.dwOptionCount, 2);
                    let [flags, proxy] = &*list.pOptions.cast::<[INTERNET_PER_CONN_OPTIONW; 2]>();
                    assert_eq!(flags.dwOption, INTERNET_PER_CONN_FLAGS);
                    assert_eq!(flags.Value.dwValue, 15);
                    assert_eq!(proxy.dwOption, INTERNET_PER_CONN_PROXY_SERVER);
                    assert_eq!(
                        std::slice::from_raw_parts(proxy.Value.pszValue, expected.len()),
                        expected
                    );
                }
            } else {
                assert!(data.is_null());
                assert_eq!(size, 0);
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(
            calls,
            [
                INTERNET_OPTION_PER_CONNECTION_OPTION,
                INTERNET_OPTION_SETTINGS_CHANGED,
                INTERNET_OPTION_REFRESH
            ]
        );
    }

    #[test]
    fn invalid_or_failed_write_skips_notifications() {
        assert!(write_with(3, "bad@host", |_, _, _| panic!()).is_err());
        let err = write_with(1, "", |option, _, _| {
            assert_eq!(option, INTERNET_OPTION_PER_CONNECTION_OPTION);
            Err(io::ErrorKind::PermissionDenied.into())
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn refresh_runs_even_if_settings_notification_fails() {
        let mut refreshed = false;
        let err = write_with(1, "", |option, _, _| match option {
            INTERNET_OPTION_PER_CONNECTION_OPTION => Ok(()),
            INTERNET_OPTION_SETTINGS_CHANGED => Err(io::ErrorKind::PermissionDenied.into()),
            INTERNET_OPTION_REFRESH => {
                refreshed = true;
                Err(io::ErrorKind::Other.into())
            }
            _ => panic!(),
        })
        .unwrap_err();
        assert!(refreshed);
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }
}
