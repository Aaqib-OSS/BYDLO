//! Child processes of the Windows helper: no console window, one job object for the whole
//! tree, and the tree is killed when its handle is dropped.
use process_wrap::std::{CommandWrap, CreationFlags, JobObject, KillOnDrop};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

pub(crate) fn hide(cmd: &mut CommandWrap) {
    cmd.wrap(CreationFlags(CREATE_NO_WINDOW))
        .wrap(JobObject)
        .wrap(KillOnDrop);
}
