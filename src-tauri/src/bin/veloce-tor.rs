/*!
 * Windows Tor launcher (GUI subsystem, so it never gets a console
 * window of its own).
 *
 * The Hiddify (x-ray, sing-box) core execs the tor outbound's
 * executable_path directly. Pointing it at the bundled tor.exe, a
 * console program, makes Windows allocate a fresh visible console
 * window for Tor whenever the core worker has no console to inherit
 * (the worker is the GUI-subsystem Veloce.exe; CREATE_NEW_CONSOLE on
 * a GUI process allocates no console at all, which is why the
 * previous hidden-console spawn still showed the Tor window).
 *
 * This launcher is what the core execs instead: being GUI-subsystem
 * it opens no window, and it starts the real tor.exe beside itself
 * with CREATE_NO_WINDOW, forwarding every argument and the stdio
 * handles the core gave it, so Tor's logs and control channel behave
 * exactly as before. Tor runs in a KILL_ON_JOB_CLOSE job owned by
 * this launcher, so if the core kills the launcher (Tor restart,
 * disconnect, crash) Tor and lyrebird die with it instead of being
 * orphaned and duplicated on the next connect. The launcher waits
 * for Tor and exits with Tor's exit code.
 */
#![cfg_attr(all(not(debug_assertions), windows), windows_subsystem = "windows")]

#[cfg(windows)]
fn quote(arg: &str) -> String {
    // CommandLineToArgvW quoting: quote when empty or containing
    // whitespace or a quote, doubling backslashes before a quote
    // or at the end of a quoted argument.
    if !arg.is_empty()
        && !arg
            .bytes()
            .any(|b| matches!(b, b' ' | b'\t' | b'\n' | b'"'))
    {
        return arg.to_owned();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                out.push(ch);
                backslashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

#[cfg(windows)]
fn run() -> i32 {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE},
        System::{
            Console::{GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE},
            JobObjects::{
                AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
                SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            },
            Threading::{
                CreateProcessW, GetExitCodeProcess, ResumeThread, TerminateProcess,
                WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED, INFINITE,
                PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW,
            },
        },
    };
    fn wide(text: &std::ffi::OsStr) -> Vec<u16> {
        text.encode_wide().chain([0]).collect()
    }
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(_) => return 1,
    };
    let tor = exe.with_file_name("tor.exe");
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut command_line = quote(&tor.to_string_lossy());
    for arg in &args {
        command_line.push(' ');
        command_line.push_str(&quote(arg));
    }
    let mut command_line = wide(std::ffi::OsStr::new(&command_line));
    let application = wide(tor.as_os_str());
    let directory = exe
        .parent()
        .map(|dir| wide(dir.as_os_str()))
        .unwrap_or_default();
    unsafe {
        let mut startup: STARTUPINFOW = std::mem::zeroed();
        startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        startup.dwFlags = STARTF_USESTDHANDLES;
        startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        startup.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
        startup.hStdError = GetStdHandle(STD_ERROR_HANDLE);
        let mut process: PROCESS_INFORMATION = std::mem::zeroed();
        // Suspended first: Tor goes into the kill-on-close job
        // before it can spawn lyrebird, so neither can be orphaned.
        let created = CreateProcessW(
            application.as_ptr(),
            command_line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            CREATE_NO_WINDOW | CREATE_SUSPENDED,
            std::ptr::null(),
            if directory.is_empty() {
                std::ptr::null()
            } else {
                directory.as_ptr()
            },
            &startup,
            &mut process,
        );
        if created == 0 {
            eprintln!("Tor could not start");
            return 1;
        }
        let job: HANDLE = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if !job.is_null() {
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &limits as *const _ as *const std::ffi::c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            AssignProcessToJobObject(job, process.hProcess);
        }
        if ResumeThread(process.hThread) == u32::MAX {
            TerminateProcess(process.hProcess, 1);
        }
        CloseHandle(process.hThread);
        WaitForSingleObject(process.hProcess, INFINITE);
        let mut code: u32 = 1;
        GetExitCodeProcess(process.hProcess, &mut code);
        CloseHandle(process.hProcess);
        if !job.is_null() {
            // Closing the job reaps lyrebird if Tor left it behind.
            CloseHandle(job);
        }
        code as i32
    }
}

#[cfg(windows)]
fn main() {
    std::process::exit(run());
}

#[cfg(not(windows))]
fn main() {
    // Only Windows needs the launcher; other platforms exec the
    // bundled tor binary directly and never ship this helper.
    eprintln!("veloce-tor is a Windows-only launcher");
    std::process::exit(1);
}

#[cfg(all(test, windows))]
mod tests {
    use super::quote;

    #[test]
    fn quoting_matches_command_line_to_argv() {
        assert_eq!(quote("--SocksPort"), "--SocksPort");
        assert_eq!(quote(""), "\"\"");
        assert_eq!(
            quote(r"C:\Program Files\Veloce\tor data"),
            r#""C:\Program Files\Veloce\tor data""#
        );
        assert_eq!(quote(r#"bridge "x" y"#), r#""bridge \"x\" y""#);
        assert_eq!(quote(r"C:\tor data\"), r#""C:\tor data\\""#);
    }
}
