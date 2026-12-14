//! Diagnostic binary: what a sandboxed process may do with the Win32 clipboard.
//!
//! This is the behavioral half of the `ui.clipboard` policy (`--clipboard` /
//! profile `ui.clipboard`): the unit tests prove the request carries the
//! contract field, this proves the container's job objects enforce it. Run it
//! inside a session:
//!
//!   cargo build --bin clipboard-probe
//!   saife run --clipboard all --allow-cwd -- target\debug\clipboard-probe.exe
//!
//! Output is machine-readable and the process always exits 0, so the caller
//! decides what a posture means:
//!
//!   write=ok | write=denied:<win32 error>
//!   read=ok  | read=denied:<win32 error>
//!   value=<what was read back>        (only when read=ok)
//!
//! Measured 2026-12-07 in an `mxc` session: `none` (the default) gives
//! `write=denied:5` and `read=denied:5` (`ERROR_ACCESS_DENIED`) even though
//! `OpenClipboard`/`EmptyClipboard` succeed - the job object's
//! `JOB_OBJECT_UILIMIT_*` mask is enforced at the data hand-off, which is why a
//! TUI can report "copied" while the clipboard stays unchanged.

use windows::Win32::Foundation::{
    ERROR_SUCCESS, GetLastError, GlobalFree, HANDLE, HGLOBAL, SetLastError,
};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, EnumClipboardFormats, GetClipboardData,
    IsClipboardFormatAvailable, OpenClipboard, SetClipboardData,
};
use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};

/// `CF_UNICODETEXT`.
const CF_UNICODETEXT: u32 = 13;
/// Enough for any sentinel this probe is asked to carry.
const MAX_READ_CHARS: usize = 4096;

/// The Win32 error the failed call just set. Read immediately after the call:
/// the `windows` crate's `Result` conversion does not touch it, but nothing else
/// may run in between.
fn last_error() -> u32 {
    unsafe { GetLastError().0 }
}

/// Write `text` and report whether the OS accepted the data.
fn write(text: &str) -> String {
    unsafe {
        if OpenClipboard(None).is_err() {
            return format!("denied:{}", last_error());
        }
        // `EmptyClipboard` does not consult the job's WRITECLIPBOARD limit, so
        // its success is NOT evidence of a working write; `SetClipboardData`
        // below is.
        let _ = EmptyClipboard();

        let utf16: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        let bytes = utf16.len() * std::mem::size_of::<u16>();

        let status = match GlobalAlloc(GMEM_MOVEABLE, bytes) {
            Err(_) => format!("denied:{}", last_error()),
            Ok(handle) => {
                let dst = GlobalLock(handle) as *mut u16;
                if dst.is_null() {
                    let code = last_error();
                    let _ = GlobalFree(Some(handle));
                    format!("denied:{code}")
                } else {
                    std::ptr::copy_nonoverlapping(utf16.as_ptr(), dst, utf16.len());
                    let _ = GlobalUnlock(HGLOBAL(handle.0));
                    match SetClipboardData(CF_UNICODETEXT, Some(HANDLE(handle.0))) {
                        Ok(_) => "ok".to_string(),
                        Err(_) => {
                            let code = last_error();
                            // Ownership only transfers on success.
                            let _ = GlobalFree(Some(handle));
                            format!("denied:{code}")
                        }
                    }
                }
            }
        };

        let _ = CloseClipboard();
        status
    }
}

/// Read the clipboard as text; `Err` carries the Win32 error that refused it.
fn read() -> Result<String, String> {
    unsafe {
        SetLastError(ERROR_SUCCESS);
        if OpenClipboard(None).is_err() {
            let code = last_error();
            let _ = CloseClipboard();
            return Err(format!("open:{code}"));
        }
        if IsClipboardFormatAvailable(CF_UNICODETEXT).is_err() {
            let mut formats = String::new();
            let mut f = 0u32;
            loop {
                f = EnumClipboardFormats(f);
                if f == 0 {
                    break;
                }
                formats.push_str(&format!("{f},"));
            }
            println!("avail=false formats={formats}");
        }
        // `IsClipboardFormatAvailable` reports availability without setting the
        // last error, so it cannot say WHY a read was refused. Ask for the data
        // directly from a cleared last-error state: the refusal code is the
        // evidence (5 = ERROR_ACCESS_DENIED when the job blocks reading).
        SetLastError(ERROR_SUCCESS);
        let result = match GetClipboardData(CF_UNICODETEXT) {
            Err(_) => Err(format!("data:{}", last_error())),
            Ok(handle) => {
                let src = GlobalLock(HGLOBAL(handle.0)) as *const u16;
                if src.is_null() {
                    Err(format!("lock:{}", last_error()))
                } else {
                    let mut len = 0usize;
                    while len < MAX_READ_CHARS && *src.add(len) != 0 {
                        len += 1;
                    }
                    let text = String::from_utf16_lossy(std::slice::from_raw_parts(src, len));
                    let _ = GlobalUnlock(HGLOBAL(handle.0));
                    Ok(text)
                }
            }
        };
        let _ = CloseClipboard();
        result
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let read_only = args.iter().any(|a| a == "--read-only");
    let text = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .cloned()
        .unwrap_or_else(|| "saife-clipboard-probe".to_string());

    if read_only {
        println!("write=skipped");
    } else {
        let write_status = write(&text);
        println!("write={write_status}");
    }

    match read() {
        Ok(value) => {
            println!("read=ok");
            println!("value={value}");
        }
        Err(code) => println!("read=denied:{code}"),
    }
}
