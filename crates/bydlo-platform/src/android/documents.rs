//! `.bydlo` files through the Android document provider (ADR-0014). The activity opens the
//! system file picker, the save dialog and the share sheet; files the user opens with BYDLO
//! from other apps arrive the same way. Results wait in the activity until [`take`] reads
//! them, so Java never calls into Rust.

/// Result of a document request, or a file opened from another app.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// Bytes of an opened file, at most `IMPORT_BYTES` + 1.
    Opened(Vec<u8>),
    /// The file could not be read.
    ReadFailed,
    Saved,
    SaveFailed,
    /// The user closed the picker or the save dialog.
    Cancelled,
}

/// Decode the activity's reply: one tag byte, then the file for [`Event::Opened`].
pub fn decode(reply: &[u8]) -> Option<Event> {
    let (&tag, rest) = reply.split_first()?;
    match tag {
        1 => Some(Event::Opened(rest.to_vec())),
        2 => Some(Event::Saved),
        3 => Some(Event::SaveFailed),
        4 => Some(Event::ReadFailed),
        5 => Some(Event::Cancelled),
        _ => None,
    }
}

#[cfg(target_os = "android")]
pub use bridge::{open, save, share, take};

#[cfg(target_os = "android")]
mod bridge {
    use super::{Event, decode};
    use crate::KeyringUnavailable as Unavailable;
    use jni::jni_str;

    /// Show the system file picker. The result arrives through [`take`].
    pub fn open() -> Result<(), Unavailable> {
        super::super::jni_keystore::call(jni_str!("openTransfer"), &[]).map(drop)
    }
    /// Ask where to save `bytes` as `profiles.bydlo`. The result arrives through [`take`].
    pub fn save(bytes: &[u8]) -> Result<(), Unavailable> {
        super::super::jni_keystore::call(jni_str!("saveTransfer"), bytes).map(drop)
    }
    /// Offer `bytes` as `profiles.bydlo` to other apps through the share sheet.
    pub fn share(bytes: &[u8]) -> Result<(), Unavailable> {
        super::super::jni_keystore::call(jni_str!("shareTransfer"), bytes).map(drop)
    }
    /// The next pending result, if any.
    pub fn take() -> Option<Event> {
        decode(&super::super::jni_keystore::call(jni_str!("takeTransfer"), &[]).ok()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replies_decode_to_events() {
        assert_eq!(decode(&[]), None);
        assert_eq!(decode(&[0]), None);
        assert_eq!(decode(&[9, 1]), None);
        assert_eq!(decode(&[1, 7, 8]), Some(Event::Opened(vec![7, 8])));
        assert_eq!(decode(&[1]), Some(Event::Opened(Vec::new())));
        assert_eq!(decode(&[2]), Some(Event::Saved));
        assert_eq!(decode(&[3]), Some(Event::SaveFailed));
        assert_eq!(decode(&[4]), Some(Event::ReadFailed));
        assert_eq!(decode(&[5]), Some(Event::Cancelled));
    }
}
