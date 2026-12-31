//! Cairn OS `std::io::IsTerminal` backend backed by `LAUNCH_FLAG_INTERACTIVE`.

use crate::sys::pal::ffi;

pub fn is_terminal<T>(_val: &T) -> bool {
    if core::any::type_name::<T>().ends_with("::File") {
        return false;
    }
    unsafe { ffi::cairn_app_is_interactive() != 0 }
}
