//! `CryptUnprotectData` for the current user, as 0.4 `WindowsDataProtection`.
#![allow(unsafe_code)]
use super::LegacySecretError;
use std::ptr;
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::Cryptography::{CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptUnprotectData},
};
use zeroize::Zeroizing;

pub(super) fn unprotect(
    data: &[u8],
    entropy: &[u8],
) -> Result<Zeroizing<Vec<u8>>, LegacySecretError> {
    let len = |b: &[u8]| u32::try_from(b.len()).map_err(|_| LegacySecretError::Damaged);
    let input = CRYPT_INTEGER_BLOB {
        cbData: len(data)?,
        pbData: data.as_ptr().cast_mut(),
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: len(entropy)?,
        pbData: entropy.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    // SAFETY: input blobs point to live slices that DPAPI only reads; on success the OS
    // allocates `output`, which is copied and released with LocalFree below.
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            ptr::null_mut(),
            &entropy,
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 || output.pbData.is_null() {
        return Err(LegacySecretError::Damaged);
    }
    // SAFETY: on success `output` describes `cbData` readable bytes owned by us.
    let plain = unsafe {
        let bytes = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let copy = Zeroizing::new(bytes.to_vec());
        bytes.fill(0);
        LocalFree(output.pbData.cast());
        copy
    };
    Ok(plain)
}
