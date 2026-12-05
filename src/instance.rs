//! Prevent concurrent application instances in the current interactive session.

use std::ptr::{null, null_mut};

use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject},
    UI::WindowsAndMessaging::{MB_ICONINFORMATION, MB_OK, MessageBoxW},
};

pub struct Instance(HANDLE);

pub fn acquire() -> Option<Instance> {
    let name: Vec<u16> = "Local\\SR-Windows-Instance"
        .encode_utf16()
        .chain(Some(0))
        .collect();
    // SAFETY: The name is NUL-terminated and the returned handle is owned.
    let handle = unsafe { CreateMutexW(null(), 0, name.as_ptr()) };
    if handle.is_null() {
        notify("Unable to initialize the application instance lock.");
        return None;
    }
    // SAFETY: The handle remains valid while the wait executes.
    match unsafe { WaitForSingleObject(handle, 0) } {
        WAIT_OBJECT_0 | WAIT_ABANDONED => Some(Instance(handle)),
        result => {
            // SAFETY: This handle was opened successfully but is not owned.
            unsafe { CloseHandle(handle) };
            let message = if result == WAIT_TIMEOUT {
                "SR Windows is already running. Open it from the system tray."
            } else {
                "Unable to acquire the application instance lock."
            };
            notify(message);
            None
        }
    }
}

fn notify(message: &str) {
    let title: Vec<u16> = "SR Windows".encode_utf16().chain(Some(0)).collect();
    let message: Vec<u16> = message.encode_utf16().chain(Some(0)).collect();
    // SAFETY: Both strings remain valid for the synchronous message box.
    unsafe {
        MessageBoxW(
            null_mut(),
            message.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONINFORMATION,
        );
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        // SAFETY: The main thread holds the mutex until the GUI exits.
        unsafe {
            ReleaseMutex(self.0);
            CloseHandle(self.0);
        }
    }
}
