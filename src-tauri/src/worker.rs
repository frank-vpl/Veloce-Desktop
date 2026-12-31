/*!
 * Hiddify core worker: library loading and tunnel lifecycle.
 *
 * Loads the bundled sing-box (Hiddify) shared library in a child
 * process (a fresh worker owns the Go runtime), speaks to it over a
 * private framed channel, and owns the elevated TUN helper. Session
 * start/stop, delay probes and traffic stats all go through here.
 */
use crate::{
    config::{self, Request},
    err, Result,
};
use rand::Rng;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    env,
    ffi::{c_char, CStr, CString},
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{self, Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, OnceLock,
    },
    thread,
    time::{Duration, Instant},
};
#[cfg(target_os = "linux")]
const LIB: &str = "hiddify-core.so";
#[cfg(windows)]
const LIB: &str = "hiddify-core.dll";
#[cfg(target_os = "macos")]
const LIB: &str = "hiddify-core.dylib";
/// Locate the bundled resources directory holding the core library.
pub fn root() -> Result<PathBuf> {
    let exe = env::current_exe().map_err(err)?;
    let dir = exe.parent().ok_or("Unknown program location")?;
    #[allow(unused_mut)]
    let mut dirs = vec![
        dir.join("resources"),
        dir.join("../Resources/resources"),
        dir.join("../lib/Veloce/resources"),
        dir.join("../lib/veloce/resources"),
    ];
    #[cfg(debug_assertions)]
    dirs.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources"));
    dirs.into_iter()
        .find(|d| d.join(LIB).is_file())
        .ok_or("Bundled Hiddify Core library was not found".into())
}
fn engine(args: &[String]) -> Result<()> {
    let path = root()?.join(LIB);
    // A fresh worker owns the Go runtime. Never unload it or call Cobra twice.
    #[cfg(not(target_os = "macos"))]
    {
        let mut h = Sha256::new();
        std::io::copy(&mut std::fs::File::open(&path).map_err(err)?, &mut h).map_err(err)?;
        // The Win32 Go DLL is built from pinned source. Pin its digest in
        // the executable at compile time, including in the elevated worker.
        #[cfg(all(windows, target_arch = "x86"))]
        let expected = env!(
            "VELOCE_X86_CORE_SHA256",
            "Build the Win32 cores first (see docs/Windows-x86.md)"
        );
        #[cfg(all(windows, not(target_arch = "x86")))]
        let expected = "4c9e836089dab46c086d99cf05f464891029335cc4214f178db3c0d334ba7e6d";
        #[cfg(not(windows))]
        let expected = "bc655f76f19d9989210d826ffe1b93db4a674be0d47a31259845d12f1e547b1f";
        if format!("{:x}", h.finalize()) != expected {
            return Err("Unexpected Hiddify Core checksum".into());
        }
    }
    let argv = args
        .iter()
        .map(|x| CString::new(x.as_str()).map_err(err))
        .collect::<Result<Vec<_>>>()?;
    let mut ptrs = argv
        .iter()
        .map(|x| x.as_ptr() as *mut c_char)
        .collect::<Vec<_>>();
    // ABI from hiddify-core v6.2.1 platform/desktop/cmd_interface.go
    unsafe {
        let lib = Box::leak(Box::new(libloading::Library::new(path).map_err(err)?));
        let parse: libloading::Symbol<unsafe extern "C" fn(i32, *mut *mut c_char) -> *mut c_char> =
            lib.get(b"parseCli\0").map_err(err)?;
        let result = parse(ptrs.len() as i32, ptrs.as_mut_ptr());
        if !result.is_null() && !CStr::from_ptr(result).to_bytes().is_empty() {
            return Err("Hiddify rejected this request".into());
        }
    }
    Ok(())
}
/// Child-process entry points (--parse/--srun/--helper/...), if invoked.
pub fn dispatch() {
    let args = env::args().skip(1).collect::<Vec<_>>();
    #[cfg(unix)]
    if crate::aether::watchdog(&args) || crate::guard::watchdog(&args) {
        process::exit(0);
    }
    let r = match args.first().map(String::as_str) {
        Some("--parse") if args.len() == 2 => {
            engine(&["veloce".into(), "parse".into(), args[1].clone()])
        }
        Some("--srun") if args.len() == 1 => {
            engine(&["veloce".into(), "srun".into(), "-c".into(), "stdin".into()])
        }
        Some("--core-version") => engine(&["veloce".into(), "version".into()]),
        Some("--supervise") if args.len() == 3 => supervise(&args[1], &args[2]),
        Some("--helper") if args.len() == 3 => helper(&args[1], &args[2]),
        _ => return,
    };
    if let Err(e) = r {
        eprintln!("{e}");
        process::exit(1)
    }
    process::exit(0)
}
pub fn quiet(cmd: &mut Command) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    cmd
}
/// Parse imported text through the core parser into config JSON.
pub fn parse(input: String) -> Result<Value> {
    if input.trim().is_empty() || input.len() > 4 * 1024 * 1024 {
        return Err("Empty input or more than 4 MiB".into());
    }
    // Hiddify parse accepts a file path only. NamedTempFile creates a private random file.
    let mut f = tempfile::NamedTempFile::new().map_err(err)?;
    f.write_all(input.as_bytes()).map_err(err)?;
    let mut child = quiet(
        Command::new(env::current_exe().map_err(err)?)
            .arg("--parse")
            .arg(f.path()),
    )
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null())
    .spawn()
    .map_err(err)?;
    let mut stdout = child.stdout.take().unwrap();
    let reader = thread::spawn(move || {
        let mut b = vec![];
        let _ = stdout.by_ref().take(32 * 1024 * 1024).read_to_end(&mut b);
        b
    });
    let start = Instant::now();
    while child.try_wait().map_err(err)?.is_none() {
        if start.elapsed() > Duration::from_secs(30) {
            stop(&mut child);
            return Err("Import timed out".into());
        }
        thread::sleep(Duration::from_millis(25))
    }
    let bytes = reader.join().map_err(|_| "Import failed")?;
    if !child.wait().map_err(err)?.success() {
        return Err("Core rejected the profile. Check the format and required fields.".into());
    }
    let config = parse_output(&bytes)?;
    Ok(
        json!({"outbounds":config["outbounds"],"endpoints":config["endpoints"],"dns":{"servers":config["dns"]["servers"]}}),
    )
}
fn stop(child: &mut Child) {
    #[cfg(unix)]
    {
        if matches!(child.try_wait(), Ok(None)) {
            unsafe {
                libc::kill(child.id() as i32, libc::SIGTERM);
            }
            for _ in 0..25 {
                if let Ok(Some(_)) = child.try_wait() {
                    return;
                }
                thread::sleep(Duration::from_millis(40));
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}
/*
 * The core worker plus, on Windows, the job object that owns its
 * whole process tree. The Hiddify (x-ray, sing-box) core execs
 * tor.exe (and tor execs lyrebird.exe for bridges) as grandchildren;
 * killing only the worker left Tor running after disconnect, so the
 * next connect spawned a second Tor window. Closing the job handle
 * terminates every process in the job, and Drop then waits for the
 * worker itself, so termination is confirmed before a new session
 * starts. If the supervise/helper process dies first, Windows
 * closes the job handle and reaps the tree the same way.
 */
// Keep only a small, in-memory tail. Never write sensitive core output
// to the profile vault, a new file, or an unauthenticated endpoint.
type LogBuffer = Arc<Mutex<VecDeque<String>>>;
const LOG_LINES: usize = 400;
const LOG_LINE_BYTES: usize = 2048;

/*
 * The core colourises its output (there is no log.disable_color
 * field the bundled core accepts); strip ANSI escape sequences
 * so the log viewer and error messages stay readable.
 */
fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // CSI sequence: ESC [ params final-byte (0x40..=0x7e).
            let mut peek = chars.clone();
            if peek.next() == Some('[') {
                chars = peek;
                for c in chars.by_ref() {
                    if ('\u{40}'..='\u{7e}').contains(&c) {
                        break;
                    }
                }
                continue;
            }
        }
        out.push(c);
    }
    out
}
fn drain_logs(mut output: impl Read + Send + 'static, logs: LogBuffer) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut chunk = [0u8; 4096];
        let mut line = Vec::with_capacity(LOG_LINE_BYTES);
        let push = |line: &mut Vec<u8>| {
            if !line.is_empty() {
                let text = strip_ansi(String::from_utf8_lossy(line).trim_end_matches('\r'));
                if let Ok(mut tail) = logs.lock() {
                    if tail.len() == LOG_LINES {
                        tail.pop_front();
                    }
                    tail.push_back(text);
                }
                line.clear();
            }
        };
        loop {
            match output.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    for &byte in &chunk[..n] {
                        if byte == b'\n' {
                            push(&mut line);
                        } else if line.len() < LOG_LINE_BYTES {
                            line.push(byte);
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        push(&mut line);
    })
}
fn log_tail(logs: &LogBuffer, clear: bool) -> Vec<String> {
    let Ok(mut tail) = logs.lock() else {
        return vec![];
    };
    if clear {
        tail.clear();
    }
    tail.iter().cloned().collect()
}
fn previous_logs() -> &'static Mutex<Vec<String>> {
    static LAST: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
    LAST.get_or_init(|| Mutex::new(vec![]))
}
pub fn last_logs(clear: bool) -> Vec<String> {
    let Ok(mut last) = previous_logs().lock() else {
        return vec![];
    };
    if clear {
        last.clear();
    }
    last.clone()
}
struct Core {
    child: CoreChild,
    logs: LogBuffer,
    #[cfg(windows)]
    job: Option<crate::aether::Job>,
}
enum CoreChild {
    Std(Child),
    // Raw process handle from CreateProcessW (no-window spawn);
    // std has no Child::from_raw_handle on Windows.
    #[cfg(windows)]
    Raw(Option<isize>),
}
impl CoreChild {
    fn exited(&mut self) -> bool {
        match self {
            CoreChild::Std(child) => matches!(child.try_wait(), Ok(Some(_))),
            #[cfg(windows)]
            CoreChild::Raw(handle) => match handle {
                Some(handle) => unsafe {
                    windows_sys::Win32::System::Threading::WaitForSingleObject(*handle as _, 0) == 0
                },
                None => true,
            },
        }
    }
    fn terminate_and_wait(&mut self) {
        match self {
            CoreChild::Std(child) => stop(child),
            #[cfg(windows)]
            CoreChild::Raw(handle) => {
                if let Some(handle) = handle.take() {
                    unsafe {
                        windows_sys::Win32::System::Threading::TerminateProcess(handle as _, 1);
                        windows_sys::Win32::System::Threading::WaitForSingleObject(
                            handle as _,
                            0xFFFF_FFFF,
                        );
                        windows_sys::Win32::Foundation::CloseHandle(handle as _);
                    }
                }
            }
        }
    }
}
impl Core {
    fn exited(&mut self) -> bool {
        self.child.exited()
    }
}
impl Drop for Core {
    fn drop(&mut self) {
        // Close the job first: KILL_ON_JOB_CLOSE terminates the core
        // and its Tor/lyrebird children together, with no orphans.
        #[cfg(windows)]
        drop(self.job.take());
        self.child.terminate_and_wait();
    }
}
fn supervise(port: &str, key: &str) -> Result<()> {
    if key.len() != 64 {
        return Err("Invalid session".into());
    }
    let mut stream =
        TcpStream::connect(("127.0.0.1", port.parse::<u16>().map_err(err)?)).map_err(err)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .map_err(err)?;
    stream.write_all(key.as_bytes()).map_err(err)?;
    let mut len = [0; 4];
    stream.read_exact(&mut len).map_err(err)?;
    let size = u32::from_be_bytes(len) as usize;
    if size > 16 * 1024 * 1024 {
        return Err("Profile too large".into());
    }
    let mut data = vec![0; size];
    stream.read_exact(&mut data).map_err(err)?;
    let payload: Value = serde_json::from_slice(&data).map_err(err)?;
    let mut core = if let Some(config) = payload.get("probe_group") {
        // Only the authenticated parent sends this generated, probe-only config.
        spawn_core_config(&root()?, config)?
    } else {
        let (req, port, api, secret, probe): (Request, u16, u16, String, bool) =
            serde_json::from_value(payload).map_err(err)?;
        spawn_core(&req, port, api, &secret, probe)?
    };
    stream
        .set_read_timeout(Some(Duration::from_millis(250)))
        .map_err(err)?;
    /*
     * Answer status/log commands for probe sessions too, and stay
     * alive after the core exits until the parent disconnects:
     * otherwise a probe core that dies on a bad config takes its
     * FATAL log line with it and the parent can only guess.
     */
    loop {
        let mut command = [0u8];
        match stream.read(&mut command) {
            Ok(1) => {
                let reply = match command[0] {
                    b'S' => json!({"running": !core.exited()}),
                    b'L' | b'C' => json!({"logs": log_tail(&core.logs, command[0] == b'C')}),
                    _ => break,
                };
                if write_frame(&mut stream, &reply).is_err() {
                    break;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                ()
            }
            _ => break,
        }
    }
    Ok(())
}
fn spawn_core(req: &Request, port: u16, api: u16, secret: &str, probe: bool) -> Result<Core> {
    let root = root()?;
    let config = config::build(req, &root, port, api, secret, probe)?;
    spawn_core_config(&root, &config)
}
fn spawn_core_config(root: &Path, config: &Value) -> Result<Core> {
    /*
     * The bundled Tor daemon loads its libraries from beside the
     * executable; point the loader there for the core (and the tor
     * child it spawns). Windows searches the executable directory.
     */
    #[cfg_attr(windows, allow(unused_variables))]
    let tor_lib = config::tor_dir(root);
    let mut command = Command::new(env::current_exe().map_err(err)?);
    command.arg("--srun").current_dir(root);
    #[cfg(target_os = "linux")]
    command.env(
        "LD_LIBRARY_PATH",
        match env::var_os("LD_LIBRARY_PATH") {
            Some(existing) => {
                let mut paths = vec![tor_lib.clone()];
                paths.extend(env::split_paths(&existing));
                env::join_paths(paths).unwrap_or_default()
            }
            None => tor_lib.clone().into_os_string(),
        },
    );
    #[cfg(target_os = "macos")]
    command.env(
        "DYLD_LIBRARY_PATH",
        match env::var_os("DYLD_LIBRARY_PATH") {
            Some(existing) => {
                let mut paths = vec![tor_lib.clone()];
                paths.extend(env::split_paths(&existing));
                env::join_paths(paths).unwrap_or_default()
            }
            None => tor_lib.clone().into_os_string(),
        },
    );
    #[cfg(windows)]
    {
        // Windows spawn: no console window + job object, assigned
        // before the worker resumes. No silent fallback: if this
        // spawn fails the connect fails with a clear error instead
        // of degrading to a spawn that can show a Tor window.
        return spawn_core_windows(root, config);
    }
    /*
     * Always capture: log.disabled only quiets normal core logs,
     * but a fatal config error is printed regardless and must
     * reach the log viewer / error message instead of /dev/null
     * (that is how 0.3.22-0.3.24 hid the real failure reason).
     * The tail is bounded (LOG_LINES), so this stays small.
     */
    let child = quiet(&mut command)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(err)?;
    #[cfg(windows)]
    let job = Some(crate::aether::Job::attach(&child));
    let mut core = Core {
        child: CoreChild::Std(child),
        logs: LogBuffer::default(),
        #[cfg(windows)]
        job,
    };
    if let CoreChild::Std(child) = &mut core.child {
        if let Some(output) = child.stdout.take() {
            let _ = drain_logs(output, core.logs.clone());
        }
        if let Some(output) = child.stderr.take() {
            let _ = drain_logs(output, core.logs.clone());
        }
        child
            .stdin
            .take()
            .unwrap()
            .write_all(config.to_string().as_bytes())
            .map_err(err)?;
    }
    Ok(core)
}

/*
 * Windows core spawn without a console window.
 *
 * The worker is this same GUI-subsystem executable, so it has no
 * console; CREATE_NEW_CONSOLE allocates none for a GUI process,
 * which is why the earlier hidden-console spawn still let Windows
 * open a visible console for the tor.exe the core exec'd. Tor now
 * goes through the GUI-subsystem veloce-tor launcher (see
 * config::tor_executable), which starts the real tor.exe with
 * CREATE_NO_WINDOW, so no console window ever appears.
 *
 * The worker is created suspended, assigned to a KILL_ON_JOB_CLOSE
 * job before it can spawn anything, then resumed; closing the job
 * on disconnect terminates the whole tree with no orphan Tor.
 */
#[cfg(windows)]
fn spawn_core_windows(root: &Path, config: &Value) -> Result<Core> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::{
        Foundation::{CloseHandle, SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT},
        Security::SECURITY_ATTRIBUTES,
        Storage::FileSystem::{
            CreateFileW, FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        },
        System::{
            Pipes::CreatePipe,
            Threading::{
                CreateProcessW, ResumeThread, CREATE_NO_WINDOW, CREATE_SUSPENDED,
                PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW,
            },
        },
    };
    fn wide(text: &std::ffi::OsStr) -> Vec<u16> {
        text.encode_wide().chain([0]).collect()
    }
    let exe = env::current_exe().map_err(err)?;
    let mut command_line = wide(format!("\"{}\" --srun", exe.display()).as_ref());
    let application = wide(exe.as_os_str());
    let directory = wide(root.as_os_str());
    let inherit = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 1,
    };
    unsafe {
        let mut read_pipe: HANDLE = std::ptr::null_mut();
        let mut write_pipe: HANDLE = std::ptr::null_mut();
        if CreatePipe(&mut read_pipe, &mut write_pipe, &inherit, 0) == 0 {
            return Err("Core pipe could not be created".into());
        }
        // Only the read end is inherited by the worker.
        SetHandleInformation(write_pipe, HANDLE_FLAG_INHERIT, 0);
        let capture = true; // always: see spawn_core
        let mut log_read: HANDLE = std::ptr::null_mut();
        let log_write: HANDLE;
        if capture {
            let mut pipe: HANDLE = std::ptr::null_mut();
            if CreatePipe(&mut log_read, &mut pipe, &inherit, 0) == 0 {
                CloseHandle(read_pipe);
                CloseHandle(write_pipe);
                return Err("Core output pipe could not be created".into());
            }
            if SetHandleInformation(log_read, HANDLE_FLAG_INHERIT, 0) == 0 {
                CloseHandle(read_pipe);
                CloseHandle(write_pipe);
                CloseHandle(log_read);
                CloseHandle(pipe);
                return Err("Core output pipe could not be protected".into());
            }
            log_write = pipe;
        } else {
            let nul_name = wide("NUL".as_ref());
            let nul = CreateFileW(
                nul_name.as_ptr(),
                FILE_GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                &inherit,
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            );
            if nul.is_null() || nul as isize == -1 {
                CloseHandle(read_pipe);
                CloseHandle(write_pipe);
                return Err("Core output could not be opened".into());
            }
            log_write = nul;
        }
        let mut startup: STARTUPINFOW = std::mem::zeroed();
        startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        startup.dwFlags = STARTF_USESTDHANDLES;
        startup.hStdInput = read_pipe;
        startup.hStdOutput = log_write;
        startup.hStdError = log_write;
        let mut process: PROCESS_INFORMATION = std::mem::zeroed();
        let created = CreateProcessW(
            application.as_ptr(),
            command_line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            CREATE_NO_WINDOW | CREATE_SUSPENDED,
            std::ptr::null(),
            directory.as_ptr(),
            &startup,
            &mut process,
        );
        CloseHandle(read_pipe);
        CloseHandle(log_write);
        if created == 0 {
            if capture {
                CloseHandle(log_read);
            }
            CloseHandle(write_pipe);
            return Err("Core could not start".into());
        }
        // Into the job before resuming, so Tor can never escape it.
        let job = crate::aether::Job::attach_handle(process.hProcess as isize);
        ResumeThread(process.hThread);
        CloseHandle(process.hThread);
        let core = Core {
            child: CoreChild::Raw(Some(process.hProcess as isize)),
            logs: LogBuffer::default(),
            job: Some(job),
        };
        use std::os::windows::io::FromRawHandle;
        if capture {
            let _ = drain_logs(
                std::fs::File::from_raw_handle(log_read as _),
                core.logs.clone(),
            );
        }
        let mut stdin = std::fs::File::from_raw_handle(write_pipe as _);
        // Dropping the pipe after the write gives the core its EOF,
        // exactly like dropping ChildStdin on the plain spawn path.
        // On error the Core drop closes the job and reaps the tree.
        stdin
            .write_all(config.to_string().as_bytes())
            .map_err(err)?;
        drop(stdin);
        Ok(core)
    }
}
/*
 * Windows: a socket accepted from a nonblocking listener inherits
 * nonblocking mode, so plain read_exact/write_all can fail instantly with
 * WSAEWOULDBLOCK (os error 10035) even though the peer is healthy. These
 * helpers treat WouldBlock/TimedOut as "wait and retry" (bounded), tracking
 * the offset so partial transfers are never corrupted or duplicated.
 */
fn read_exact_retry(stream: &mut TcpStream, buf: &mut [u8]) -> std::io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut filled = 0;
    while filled < buf.len() {
        match stream.read(&mut buf[filled..]) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "connection closed",
                ))
            }
            Ok(n) => filled += n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                if Instant::now() >= deadline {
                    return Err(e);
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
fn write_all_retry(stream: &mut TcpStream, buf: &[u8]) -> std::io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut written = 0;
    while written < buf.len() {
        match stream.write(&buf[written..]) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "connection closed",
                ))
            }
            Ok(n) => written += n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                if Instant::now() >= deadline {
                    return Err(e);
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
fn write_frame(stream: &mut TcpStream, value: &Value) -> Result<()> {
    let bytes = serde_json::to_vec(value).map_err(err)?;
    write_all_retry(stream, &(bytes.len() as u32).to_be_bytes()).map_err(err)?;
    write_all_retry(stream, &bytes).map_err(err)
}
// Ok(None) means the peer closed the connection at a frame boundary.
fn read_frame(stream: &mut TcpStream) -> Result<Option<Value>> {
    let mut len = [0; 4];
    match read_exact_retry(stream, &mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(err(e)),
    }
    let size = u32::from_be_bytes(len) as usize;
    if size > 16 * 1024 * 1024 {
        return Err("Profile too large".into());
    }
    let mut data = vec![0; size];
    read_exact_retry(stream, &mut data).map_err(err)?;
    serde_json::from_slice(&data).map(Some).map_err(err)
}
/*
 * Persistent elevated helper for TUN mode. It is started (and the admin
 * prompt shown) once per app session, then stays alive in the background:
 * connect, disconnect and server switches are commands over the same
 * authenticated loopback connection, so no further prompt appears. It exits
 * when the app sends "exit" or the connection closes (app quit/crash).
 */
fn helper(port: &str, key: &str) -> Result<()> {
    if key.len() != 64 {
        return Err("Invalid session".into());
    }
    let mut stream =
        TcpStream::connect(("127.0.0.1", port.parse::<u16>().map_err(err)?)).map_err(err)?;
    stream.write_all(key.as_bytes()).map_err(err)?;
    let mut core: Option<Core> = None;
    /*
     * WebRTC guard (guard.rs): installed before the core starts
     * and dropped with it on stop/switch/exit, so its firewall
     * rules never outlive the TUN session.
     */
    let mut guard: Option<crate::guard::WebRtcGuard> = None;
    #[cfg(target_os = "macos")]
    let mut mac_dns: Option<crate::smartdns::MacDnsGuard> = None;
    loop {
        let command = match read_frame(&mut stream) {
            Ok(Some(command)) => command,
            _ => break,
        };
        let reply = match command["cmd"].as_str() {
            Some("start") => {
                core = None;
                guard = None;
                #[cfg(target_os = "macos")]
                {
                    mac_dns = None;
                }
                match serde_json::from_value::<(Request, u16, u16, String, bool, Option<u32>)>(
                    command["data"].clone(),
                )
                .map_err(err)
                .and_then(|(req, port, api, secret, probe, exempt_pid)| {
                    let installed = crate::guard::install(&req, &root()?, probe, exempt_pid)?;
                    #[cfg(target_os = "macos")]
                    let dns_guard = if !probe && config::is_smart_dns(&req.node) {
                        crate::smartdns::MacDnsGuard::install()?
                    } else {
                        None
                    };
                    let started = spawn_core(&req, port, api, &secret, probe)?;
                    #[cfg(target_os = "macos")]
                    {
                        mac_dns = dns_guard;
                    }
                    Ok((started, installed))
                }) {
                    Ok((started, installed)) => {
                        core = Some(started);
                        guard = installed;
                        json!({"ok": true})
                    }
                    Err(e) => json!({"ok": false, "error": e}),
                }
            }
            Some("stop") => {
                core = None;
                guard = None;
                #[cfg(target_os = "macos")]
                {
                    mac_dns = None;
                }
                json!({"ok": true})
            }
            Some("logs") => {
                let lines = core
                    .as_ref()
                    .map(|core| log_tail(&core.logs, command["clear"] == true))
                    .unwrap_or_default();
                json!({"ok": true, "logs": lines})
            }
            Some("status") => {
                let running = match core.as_mut() {
                    Some(core) => !core.exited(),
                    None => false,
                };
                json!({"ok": true, "running": running})
            }
            Some("exit") => {
                let _ = write_frame(&mut stream, &json!({"ok": true}));
                break;
            }
            _ => json!({"ok": false, "error": "Unknown command"}),
        };
        if write_frame(&mut stream, &reply).is_err() {
            break;
        }
    }
    Ok(())
}
struct Helper {
    stream: TcpStream,
    // Kept so the elevated child is reaped on Linux/macOS; Windows
    // ShellExecuteW gives no handle.
    _child: Option<Child>,
}
fn helper_slot() -> &'static Mutex<Option<Helper>> {
    static SLOT: OnceLock<Mutex<Option<Helper>>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(None))
}
fn helper_command(command: &Value) -> Result<Value> {
    let mut slot = helper_slot().lock().map_err(err)?;
    let helper = slot.as_mut().ok_or("TUN helper is not running")?;
    let reply = write_frame(&mut helper.stream, command)
        .and_then(|()| read_frame(&mut helper.stream))
        .and_then(|reply| reply.ok_or_else(|| "TUN helper closed the connection".into()));
    if reply.is_err() {
        // Dead or wedged helper: drop it (closing the socket makes it exit)
        // so the next TUN connect elevates a fresh one.
        *slot = None;
    }
    reply
}
fn ensure_helper() -> Result<()> {
    if helper_command(&json!({"cmd": "status"})).is_ok() {
        return Ok(());
    }
    let listener = bind()?;
    let control = listener.local_addr().map_err(err)?.port().to_string();
    let key = format!(
        "{:032x}{:032x}",
        rand::thread_rng().gen::<u128>(),
        rand::thread_rng().gen::<u128>()
    );
    let exe = env::current_exe().map_err(err)?;
    listener.set_nonblocking(true).map_err(err)?;
    let mut child = elevate(&exe, &control, &key)?;
    let stderr_logs = child.as_mut().and_then(|c| {
        c.stderr.take().map(|stderr| {
            let logs = LogBuffer::default();
            let _ = drain_logs(stderr, logs.clone());
            logs
        })
    });
    let start = Instant::now();
    let stream = loop {
        if start.elapsed() > Duration::from_secs(60) {
            return Err("Core startup timed out".into());
        }
        if let Some(h) = child.as_mut() {
            if h.try_wait().map_err(err)?.is_some() {
                return Err(format_helper_error(stderr_logs.as_ref(), &key));
            }
        }
        if let Ok((mut conn, _)) = listener.accept() {
            /*
             * Accepted sockets inherit the listener nonblocking mode on
             * Windows; without this the first frame read fails instantly
             * with WSAEWOULDBLOCK (os error 10035).
             */
            let _ = conn.set_nonblocking(false);
            conn.set_read_timeout(Some(Duration::from_secs(1)))
                .map_err(err)?;
            let mut challenge = [0; 64];
            if read_exact_retry(&mut conn, &mut challenge).is_ok() && challenge == key.as_bytes() {
                break conn;
            }
        }
        thread::sleep(Duration::from_millis(35));
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .map_err(err)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(err)?;
    *helper_slot().lock().map_err(err)? = Some(Helper {
        stream,
        _child: child,
    });
    Ok(())
}
// Called on real app exit so the elevated helper does not linger.
pub fn shutdown_helper() {
    let _ = helper_command(&json!({"cmd": "exit"}));
    if let Ok(mut slot) = helper_slot().lock() {
        *slot = None;
    }
}
#[cfg(windows)]
fn elevate(exe: &Path, port: &str, key: &str) -> Result<Option<Child>> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    fn wide(x: &std::ffi::OsStr) -> Vec<u16> {
        x.encode_wide().chain([0]).collect()
    }
    let action = wide("runas".as_ref());
    let path = wide(exe.as_os_str());
    let params = wide(format!("--helper {port} {key}").as_ref());
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            action.as_ptr(),
            path.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            0,
        )
    };
    if result as isize <= 32 {
        Err("Administrator permission was not granted".into())
    } else {
        Ok(None)
    }
}
fn format_helper_error(logs: Option<&LogBuffer>, secret: &str) -> String {
    let base = "Core could not start. Check permissions.";
    let Some(logs) = logs else {
        return base.to_owned();
    };
    let deadline = Instant::now() + Duration::from_millis(200);
    loop {
        if let Some(line) = log_tail(logs, false)
            .into_iter()
            .rev()
            .find(|l| !l.trim().is_empty())
        {
            let line = line.trim().replace(secret, "[redacted]");
            let line = if line.chars().count() > 300 {
                line.chars().take(300).collect::<String>() + "..."
            } else {
                line
            };
            return format!("{base} {line}");
        }
        if Instant::now() >= deadline {
            return base.to_owned();
        }
        thread::sleep(Duration::from_millis(25));
    }
}
#[cfg(any(target_os = "linux", test))]
fn appimage_matches_exe(exe: &Path, appdir: &Path, appimage: &Path) -> bool {
    if appdir.as_os_str().is_empty()
        || !appdir.is_absolute()
        || !appimage.is_absolute()
        || !appimage.is_file()
    {
        return false;
    }
    exe.starts_with(appdir)
        || std::fs::canonicalize(appdir)
            .map(|canon| exe.starts_with(canon))
            .unwrap_or(false)
}
#[cfg(target_os = "linux")]
fn helper_exe(exe: &Path) -> PathBuf {
    // Inside an AppImage, current_exe() lives on a user-owned FUSE mount
    // without allow_other, which root/pkexec cannot access. Elevating the
    // AppImage file itself lets root mount it cleanly, and AppRun forwards
    // --helper <port> <key> to usr/bin/veloce.
    if let (Some(appimage), Some(appdir)) = (env::var_os("APPIMAGE"), env::var_os("APPDIR")) {
        let appimage = PathBuf::from(appimage);
        let appdir = PathBuf::from(appdir);
        if appimage_matches_exe(exe, &appdir, &appimage) {
            return appimage;
        }
    }
    exe.to_path_buf()
}
#[cfg(target_os = "linux")]
fn elevate(exe: &Path, port: &str, key: &str) -> Result<Option<Child>> {
    Command::new("/usr/bin/pkexec")
        .arg(helper_exe(exe))
        .args(["--helper", port, key])
        .stderr(Stdio::piped())
        .spawn()
        .map(Some)
        .map_err(|_| "TUN requires polkit (pkexec)".into())
}
#[cfg(target_os = "macos")]
fn elevate(exe: &Path, port: &str, key: &str) -> Result<Option<Child>> {
    Command::new("/usr/bin/osascript")
        .args(["-e","on run argv","-e","do shell script (quoted form of (item 1 of argv) & \" --helper \" & item 2 of argv & \" \" & item 3 of argv) with administrator privileges","-e","end run"])
        .arg(exe)
        .args([port, key])
        .stderr(Stdio::piped())
        .spawn()
        .map(Some)
        .map_err(err)
}

/*
 * Clash API totals include every routed connection, including the
 * child core's own dials through the internal v-chain-in inbound in
 * chain modes where Aether/Psiphon is the exit hop. Those bytes are
 * the same user traffic already counted on the v-in/v-tun
 * connection, so keep the last cumulative counters for each internal
 * connection and subtract them. The API lists only active
 * connections while its totals retain closed ones, hence entries are
 * retained for the whole session after an internal connection closes.
 */
#[derive(Default)]
struct TrafficTotals {
    internal: HashMap<String, (u64, u64)>,
    displayed_down: u64,
    displayed_up: u64,
}
impl TrafficTotals {
    fn adjust(&mut self, response: &Value) -> Option<(u64, u64)> {
        let total_down = response["downloadTotal"].as_u64()?;
        let total_up = response["uploadTotal"].as_u64()?;
        if let Some(connections) = response["connections"].as_array() {
            for connection in connections {
                let Some(inbound) = connection["metadata"]["type"].as_str() else {
                    continue;
                };
                if inbound != "v-chain-in" && !inbound.ends_with("/v-chain-in") {
                    continue;
                }
                let Some(id) = internal_connection_id(connection) else {
                    continue;
                };
                let entry = self.internal.entry(id).or_insert((0, 0));
                if let Some(download) = connection["download"].as_u64() {
                    entry.0 = entry.0.max(download);
                }
                if let Some(upload) = connection["upload"].as_u64() {
                    entry.1 = entry.1.max(upload);
                }
            }
        }
        let (excluded_down, excluded_up) =
            self.internal.values().fold((0u64, 0u64), |sum, bytes| {
                (sum.0.saturating_add(bytes.0), sum.1.saturating_add(bytes.1))
            });
        self.displayed_down = self
            .displayed_down
            .max(total_down.saturating_sub(excluded_down));
        self.displayed_up = self.displayed_up.max(total_up.saturating_sub(excluded_up));
        Some((self.displayed_down, self.displayed_up))
    }
}
fn internal_connection_id(connection: &Value) -> Option<String> {
    if let Some(id) = connection["id"].as_str().filter(|id| !id.is_empty()) {
        return Some(id.to_owned());
    }
    // The bundled core always sends an id; this fallback only keeps a
    // malformed-but-identifiable snapshot from losing the exclusion
    // when the connection later disappears from the active list.
    let metadata = &connection["metadata"];
    let parts = [
        connection["start"].as_str()?,
        metadata["sourceIP"].as_str()?,
        metadata["sourcePort"].as_str()?,
        metadata["destinationIP"].as_str()?,
        metadata["destinationPort"].as_str()?,
    ];
    if parts.iter().any(|part| part.is_empty()) {
        return None;
    }
    Some(parts.join("\0"))
}
pub struct Session {
    // One-shot supervisor connection for non-TUN sessions; TUN sessions use
    // the persistent elevated helper instead.
    control: Option<TcpStream>,
    helper: Option<Child>,
    tun: bool,
    interactive: bool,
    pub port: u16,
    api: u16,
    secret: String,
    pub started: Instant,
    pub hold: bool,
    pub proxy: bool,
    pub smart_dns: bool,
    /*
     * The bundled Aether core when the selected profile is Aether.
     * Owned here so disconnect, server switch and app exit all drop
     * (and therefore kill) it with the session.
     */
    aether: Option<crate::aether::Aether>,
    traffic: Mutex<TrafficTotals>,
}
impl Drop for Session {
    fn drop(&mut self) {
        if self.interactive {
            if let Ok(lines) = self.logs(false) {
                if let Ok(mut last) = previous_logs().lock() {
                    *last = lines;
                }
            }
        }
        if self.tun {
            // Stop the core but keep the elevated helper alive, so the next
            // connect or server switch needs no new admin prompt.
            let _ = helper_command(&json!({"cmd": "stop"}));
            return;
        }
        if let Some(control) = self.control.as_mut() {
            let _ = control.shutdown(std::net::Shutdown::Write);
            let _ = control.set_nonblocking(false);
            let _ = control.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = control.read(&mut [0]);
        }
        if let Some(mut helper) = self.helper.take() {
            /*
             * Confirm termination before returning, so a reconnect
             * right after disconnect cannot race a still-dying Tor
             * (same data directory, second window). The supervisor
             * normally exits as soon as the control socket closes;
             * killing it closes its job handle, which reaps the
             * core/Tor/lyrebird tree on Windows.
             */
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                match helper.try_wait() {
                    Ok(Some(_)) | Err(_) => break,
                    Ok(None) if Instant::now() < deadline => {
                        thread::sleep(Duration::from_millis(25));
                    }
                    Ok(None) => {
                        let _ = helper.kill();
                        let _ = helper.wait();
                        break;
                    }
                }
            }
        }
    }
}
fn bind() -> Result<TcpListener> {
    TcpListener::bind(("127.0.0.1", 0)).map_err(err)
}
// Keep the child owned until the handshake succeeds; errors or cancellation
// must not leave a supervisor (or its core) behind.
fn start_supervised(bytes: &[u8], cancel: &AtomicBool) -> Result<(TcpStream, Child)> {
    if bytes.len() > 16 * 1024 * 1024 {
        return Err("Profile too large".into());
    }
    let listener = bind()?;
    let control = listener.local_addr().map_err(err)?.port().to_string();
    let key = format!(
        "{:032x}{:032x}",
        rand::thread_rng().gen::<u128>(),
        rand::thread_rng().gen::<u128>()
    );
    let exe = env::current_exe().map_err(err)?;
    listener.set_nonblocking(true).map_err(err)?;
    let mut helper = quiet(Command::new(exe).args(["--supervise", &control, &key]))
        .spawn()
        .map_err(err)?;
    let result = (|| {
        let start = Instant::now();
        let mut stream = loop {
            if cancel.load(Ordering::SeqCst) {
                return Err(crate::aether::CANCELLED.into());
            }
            if start.elapsed() > Duration::from_secs(10) {
                return Err("Core startup timed out".into());
            }
            if helper.try_wait().map_err(err)?.is_some() {
                return Err("Core could not start. Check permissions.".into());
            }
            if let Ok((mut conn, _)) = listener.accept() {
                let _ = conn.set_nonblocking(false);
                conn.set_read_timeout(Some(Duration::from_millis(250)))
                    .map_err(err)?;
                let mut challenge = [0; 64];
                let deadline = Instant::now() + Duration::from_secs(1);
                let mut read = 0;
                while read < challenge.len() && Instant::now() < deadline {
                    if cancel.load(Ordering::SeqCst) {
                        return Err(crate::aether::CANCELLED.into());
                    }
                    match conn.read(&mut challenge[read..]) {
                        Ok(0) => break,
                        Ok(n) => read += n,
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock
                                    | std::io::ErrorKind::TimedOut
                                    | std::io::ErrorKind::Interrupted
                            ) =>
                        {
                            thread::sleep(Duration::from_millis(10))
                        }
                        Err(_) => break,
                    }
                }
                if read == challenge.len() && challenge == key.as_bytes() {
                    break conn;
                }
            }
            thread::sleep(Duration::from_millis(15));
        };
        write_all_retry(&mut stream, &(bytes.len() as u32).to_be_bytes()).map_err(err)?;
        write_all_retry(&mut stream, bytes).map_err(err)?;
        stream.set_nonblocking(true).map_err(err)?;
        Ok(stream)
    })();
    match result {
        Ok(stream) => Ok((stream, helper)),
        Err(error) => {
            stop(&mut helper);
            Err(error)
        }
    }
}
impl Session {
    /// One unelevated, supervised core for independent URL probes.
    pub fn start_probe_group(
        config: &Value,
        ports: &[u16],
        api: u16,
        secret: String,
        cancel: &AtomicBool,
    ) -> Result<Self> {
        let port = *ports.first().ok_or("Missing test ports")?;
        let bytes = serde_json::to_vec(&json!({"probe_group": config})).map_err(err)?;
        let (control, helper) = start_supervised(&bytes, cancel)?;
        let session = Self {
            control: Some(control),
            helper: Some(helper),
            tun: false,
            interactive: false,
            port,
            api,
            secret,
            started: Instant::now(),
            hold: false,
            proxy: false,
            smart_dns: false,
            aether: None,
            traffic: Mutex::new(TrafficTotals::default()),
        };
        // One readiness check for the entire group, not a blocking stats
        // request and a separate process startup for every server.
        while session.started.elapsed() < Duration::from_secs(15) {
            if cancel.load(Ordering::SeqCst) {
                return Err(crate::aether::CANCELLED.into());
            }
            if !session.alive() {
                return Err(session.stopped_error("Hiddify Core stopped.").into());
            }
            if TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
                Duration::from_millis(30),
            )
            .is_ok()
                && session.stats().is_some()
                && ports.iter().all(|p| {
                    TcpStream::connect_timeout(
                        &std::net::SocketAddr::from(([127, 0, 0, 1], *p)),
                        Duration::from_millis(30),
                    )
                    .is_ok()
                })
            {
                return Ok(session);
            }
            thread::sleep(Duration::from_millis(25));
        }
        Err("Hiddify Core did not become ready".into())
    }

    pub fn is_aether(&self) -> bool {
        self.aether.is_some()
    }
    /// Start a tunnel session (or a one-off delay probe) for a node.
    pub fn start(req: &Request, probe: bool, base: &Path, cancel: &AtomicBool) -> Result<Self> {
        if !probe {
            last_logs(true);
        }
        let mut owned = req.clone();
        owned.normalize();
        let req = &mut owned;
        let smart_dns = config::is_smart_dns(&req.node);
        // Smart DNS profiles are DNS-only TUN configs with no proxy outbound.
        let tun = !probe && (smart_dns || req.settings["mode"] == "tun");
        // Proxy service mode serves the mixed inbound on its own
        // custom port and never touches the OS system proxy or TUN.
        let proxy_mode = !probe && !smart_dns && req.settings["mode"] == "proxy";
        req.data_dir = Some(base.to_string_lossy().into_owned());
        let _ = std::fs::create_dir_all(base.join("tor"));
        let _ = std::fs::create_dir_all(base.join("tailscale"));
        let port_socket = if probe || smart_dns {
            bind()?
        } else {
            TcpListener::bind((
                "127.0.0.1",
                config::number(
                    &req.settings,
                    if proxy_mode { "proxyPort" } else { "port" },
                    1024,
                    65535,
                )? as u16,
            ))
            .map_err(|_| {
                if proxy_mode {
                    "Proxy port already in use"
                } else {
                    "Mixed port already in use"
                }
            })?
        };
        let api = bind()?.local_addr().map_err(err)?.port();
        let port = port_socket.local_addr().map_err(err)?.port();
        let secret = format!("{:032x}", rand::thread_rng().gen::<u128>());
        let root = root()?;
        /*
         * Validate everything up front (with a placeholder Aether
         * port) so a bad profile fails before the admin prompt and
         * before a potentially minutes-long gateway scan.
         */
        {
            let mut check = req.clone();
            if crate::aether::is_aether(&check.node)
                || crate::aether::is_psiphon(&check.node)
                || (config::is_tor_profile(&check.node)
                    && matches!(
                        config::tor_mode(&check.node).as_str(),
                        "tor-aether" | "aether-after" | "psiphon-after" | "tor-after-psiphon"
                    ))
                || config::chain_mode(&check.node) != "alone"
            {
                check.aether_port = Some(1);
                check.chain_port = Some(2);
            }
            config::build(&check, &root, port, api, &secret, probe)?;
        }
        if tun {
            /*
             * Elevate first so the admin prompt appears immediately,
             * not after Aether's gateway scan. Aether itself is
             * spawned below, from this unelevated main process.
             */
            ensure_helper()?;
        }
        /*
         * Aether/Psiphon start before sing-box and, in system-proxy
         * mode, before the system proxy is set (Proxy::start runs
         * after Session::start returns), with a cleaned proxy
         * environment. The one exception is Psiphon after server:
         * Psiphon dials through the embedded VLESS outbound, so
         * sing-box (with its chain inbound) must start first and
         * Psiphon is spawned after the core is ready, below.
         */
        // Psiphon after server/Tor: Psiphon dials through the
        // embedded first hop, so it starts after the core.
        let psiphon_after_server = crate::aether::is_psiphon(&req.node)
            && matches!(
                crate::aether::psiphon_mode(&req.node).as_str(),
                "after-server" | "after-tor"
            )
            && config::chain_mode(&req.node) == "alone";
        // Tor profile with a child exit (Psiphon/Aether after Tor):
        // the child dials through Tor, so it starts after the core
        // with --upstream, like a universal chain child exit.
        let tor_child_exit: Option<(String, Value)> = if config::is_tor_profile(&req.node)
            && config::chain_mode(&req.node) == "alone"
        {
            match config::tor_mode(&req.node).as_str() {
                "psiphon-after" => Some((
                    "psiphon".into(),
                    json!({"raw": {
                        "type": "psiphon",
                        "tag": req.node["raw"]["tag"],
                        "psiphon": {"mode": "alone", "region": req.node["raw"]["tor"]["psiphonRegion"]},
                    }}),
                )),
                "aether-after" => Some((
                    "aether".into(),
                    json!({"raw": {"type": "aether", "tag": "Aether", "aether": req.node["raw"]["tor"]["aether"]}}),
                )),
                _ => None,
            }
        } else {
            None
        };
        /*
         * Universal chain child plan: a synthetic Psiphon <->
         * Aether profile starts before the core like a legacy
         * Psiphon profile; a child exit hop (Aether/Psiphon after
         * a generic/Tor first hop) starts after the core, dialing
         * through the chain inbound; a child first hop starts
         * before the core and the exit detours through it.
         */
        let chain = config::chain_info(req)?;
        let chain_child = chain
            .as_ref()
            .and_then(|info| config::chain_child(req, info));
        let synthetic = chain.as_ref().and_then(|info| info.synthetic.clone());
        // (kind, node) of a child that must start after the core.
        let after_child: Option<(String, Value)> = if psiphon_after_server {
            Some(("psiphon".into(), req.node.clone()))
        } else if tor_child_exit.is_some() {
            tor_child_exit.clone()
        } else if let Some((kind, node, true)) = &chain_child {
            Some((kind.clone(), node.clone()))
        } else {
            None
        };
        if after_child.is_some() {
            req.aether_port = Some(bind()?.local_addr().map_err(err)?.port());
            req.chain_port = Some(bind()?.local_addr().map_err(err)?.port());
        }
        let tor_aether = chain.is_none()
            && config::is_tor_profile(&req.node)
            && config::tor_mode(&req.node) == "tor-aether";
        // Psiphon before Tor: the child starts before the core and
        // Tor detours through its SOCKS listener.
        let tor_after_psiphon = chain.is_none()
            && config::is_tor_profile(&req.node)
            && config::tor_mode(&req.node) == "tor-after-psiphon";
        let aether = if let Some(synthetic) = &synthetic {
            let started =
                crate::aether::start_psiphon(&root, base, synthetic, probe, cancel, None, None)?;
            req.aether_port = Some(started.port);
            Some(started)
        } else if after_child.is_some() {
            None
        } else if let Some((kind, node, false)) = &chain_child {
            let started = if kind == "aether" {
                crate::aether::start(&root, base, node, probe, cancel, None, None)?
            } else {
                crate::aether::start_psiphon(&root, base, node, probe, cancel, None, None)?
            };
            req.aether_port = Some(started.port);
            Some(started)
        } else if tor_after_psiphon {
            let synthetic = json!({"raw": {
                "type": "psiphon",
                "tag": req.node["raw"]["tag"],
                "psiphon": {"mode": "alone", "region": req.node["raw"]["tor"]["psiphonRegion"]},
            }});
            let started =
                crate::aether::start_psiphon(&root, base, &synthetic, probe, cancel, None, None)?;
            req.aether_port = Some(started.port);
            Some(started)
        } else if tor_aether {
            // Aether (WARP) before Tor: same child process, with the
            // Aether settings embedded in the Tor profile.
            let synthetic = json!({"raw": {"type": "aether", "tag": "Aether", "aether": req.node["raw"]["tor"]["aether"]}});
            let started = crate::aether::start(&root, base, &synthetic, probe, cancel, None, None)?;
            req.aether_port = Some(started.port);
            Some(started)
        } else if crate::aether::is_aether(&req.node) {
            let started = crate::aether::start(&root, base, &req.node, probe, cancel, None, None)?;
            req.aether_port = Some(started.port);
            Some(started)
        } else if crate::aether::is_psiphon(&req.node) && !psiphon_after_server {
            let started =
                crate::aether::start_psiphon(&root, base, &req.node, probe, cancel, None, None)?;
            req.aether_port = Some(started.port);
            Some(started)
        } else {
            None
        };
        if cancel.load(Ordering::SeqCst) {
            return Err(crate::aether::CANCELLED.into());
        }
        config::build(req, &root, port, api, &secret, probe)?;
        drop(port_socket);
        let (control, helper) = if tun {
            /*
             * The helper was ensured above (before any Aether scan);
             * it stays alive across sessions, so the admin prompt
             * appears only for the first TUN connect of this app
             * session (or after the helper died).
             */
            // Aether/Psiphon already run (started above, before
            // the TUN); the Linux/macOS WebRTC guard exempts
            // their open sockets by pid. Psiphon-after-server
            // starts later, through the TUN, and needs no exempt.
            let exempt_pid = aether.as_ref().and_then(|aether| aether.pid());
            let reply = helper_command(&json!({
                "cmd": "start",
                "data": (&*req, port, api, &secret, probe, exempt_pid),
            }))?;
            if reply["ok"] != true {
                return Err(reply["error"]
                    .as_str()
                    .unwrap_or("Core could not start. Check permissions.")
                    .into());
            }
            (None, None)
        } else {
            let bytes = serde_json::to_vec(&(&*req, port, api, &secret, probe)).map_err(err)?;
            let (stream, helper) = start_supervised(&bytes, cancel)?;
            (Some(stream), Some(helper))
        };
        let mut session = Self {
            control,
            helper,
            tun,
            interactive: !probe,
            port,
            api,
            secret,
            started: Instant::now(),
            hold: !smart_dns && req.settings["hold"] == true && !tun && !proxy_mode,
            // Only System Proxy mode changes the OS proxy; VPN (TUN),
            // Smart DNS (DNS-only TUN) and Proxy do not.
            proxy: !smart_dns && !tun && !proxy_mode && !probe,
            smart_dns,
            aether,
            traffic: Mutex::new(TrafficTotals::default()),
        };
        while session.started.elapsed() < Duration::from_secs(15) {
            if cancel.load(Ordering::SeqCst) {
                return Err(crate::aether::CANCELLED.into());
            }
            if !session.alive() {
                return Err(session
                    .stopped_error(
                        "Hiddify Core stopped. Check server, DNS, permissions and network support.",
                    )
                    .into());
            }
            let ready = session.stats().is_some()
                && (smart_dns || TcpStream::connect(("127.0.0.1", port)).is_ok());
            if ready {
                if let Some((kind, node)) = &after_child {
                    /*
                     * sing-box and its chain inbound are up; now
                     * the child exit hop can dial through the
                     * first hop (--upstream). Dropping the session
                     * on error stops the core again.
                     */
                    let started = if kind == "aether" {
                        crate::aether::start(
                            &root,
                            base,
                            node,
                            probe,
                            cancel,
                            req.chain_port,
                            req.aether_port,
                        )?
                    } else {
                        crate::aether::start_psiphon(
                            &root,
                            base,
                            node,
                            probe,
                            cancel,
                            req.chain_port,
                            req.aether_port,
                        )?
                    };
                    session.aether = Some(started);
                }
                return Ok(session);
            }
            thread::sleep(Duration::from_millis(100))
        }
        Err("Hiddify Core did not become ready".into())
    }
    fn supervisor_command(&self, command: u8) -> Result<Value> {
        let mut stream = self
            .control
            .as_ref()
            .ok_or("Core is not running")?
            .try_clone()
            .map_err(err)?;
        write_all_retry(&mut stream, &[command]).map_err(err)?;
        read_frame(&mut stream)?.ok_or_else(|| "Core closed the connection".into())
    }
    pub fn logs(&self, clear: bool) -> Result<Vec<String>> {
        // Probe sessions too: their fatal lines explain a failed
        // delay test. Only interactive sessions are saved as the
        // previous session's logs (see Drop).
        let _ = self.interactive;
        let reply = if self.tun {
            helper_command(&json!({"cmd":"logs","clear":clear}))?
        } else {
            self.supervisor_command(if clear { b'C' } else { b'L' })?
        };
        serde_json::from_value(reply["logs"].clone()).map_err(err)
    }
    /*
     * "Hiddify Core stopped" alone sent users (and us) guessing
     * for three releases. Append the core's own last log line --
     * usually the exact FATAL reason -- waiting briefly for the
     * capture thread to deliver it after the process exits.
     */
    pub fn stopped_error(&self, base: &str) -> String {
        let deadline = Instant::now() + Duration::from_millis(600);
        loop {
            if let Ok(lines) = self.logs(false) {
                if let Some(line) = lines.iter().rev().find(|l| !l.trim().is_empty()) {
                    let line = line.trim();
                    let line = if line.chars().count() > 300 {
                        line.chars().take(300).collect::<String>() + "..."
                    } else {
                        line.to_owned()
                    };
                    return format!("{base} Core said: {line}");
                }
            }
            if Instant::now() >= deadline {
                return base.to_owned();
            }
            thread::sleep(Duration::from_millis(50));
        }
    }
    pub fn alive(&self) -> bool {
        if self.aether.as_ref().is_some_and(|a| !a.alive()) {
            return false;
        }
        if self.tun {
            return helper_command(&json!({"cmd": "status"}))
                .map(|reply| reply["running"] == true)
                .unwrap_or(false);
        }
        // The supervisor stays up after the core exits (so its log
        // tail can still be read), so ask it instead of peeking at
        // the control socket for EOF.
        self.supervisor_command(b'S')
            .map(|reply| reply["running"] == true)
            .unwrap_or(false)
    }
    pub fn stats(&self) -> Option<Value> {
        let resp = reqwest::blocking::Client::builder()
            .no_proxy()
            .timeout(Duration::from_millis(900))
            .build()
            .ok()?
            .get(format!("http://127.0.0.1:{}/connections", self.api))
            .bearer_auth(&self.secret)
            .send()
            .ok()?
            .error_for_status()
            .ok()?
            .json::<Value>()
            .ok()?;
        let (down, up) = self
            .traffic
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .adjust(&resp)?;
        Some(json!({"down":down,"up":up,"seconds":self.started.elapsed().as_secs(),"active":true}))
    }
}

// Some converters print a status line to stdout before the JSON.
fn parse_output(bytes: &[u8]) -> Result<Value> {
    let line = bytes
        .split(|&v| v == b'\n')
        .rev()
        .find(|line| line.starts_with(b"{"))
        .ok_or("Missing Hiddify JSON")?;
    let parsed: Value = serde_json::from_slice(line).map_err(|_| "Invalid Hiddify output")?;
    if !parsed["outbounds"].is_array() && !parsed["endpoints"].is_array() {
        return Err("No compatible servers".into());
    }
    Ok(parsed)
}
#[test]
fn core_log_tail_is_bounded_and_clearable() {
    let logs = LogBuffer::default();
    let mut input = (0..LOG_LINES + 20)
        .map(|index| format!("line {index}\r\n"))
        .collect::<String>();
    input.push_str(&"x".repeat(LOG_LINE_BYTES * 3));
    drain_logs(std::io::Cursor::new(input.into_bytes()), logs.clone())
        .join()
        .unwrap();
    let lines = log_tail(&logs, false);
    assert_eq!(lines.len(), LOG_LINES);
    assert_eq!(lines[0], "line 21");
    assert_eq!(lines.last().unwrap().len(), LOG_LINE_BYTES);
    assert!(log_tail(&logs, true).is_empty());
    assert!(log_tail(&logs, false).is_empty());
}
#[test]
fn ansi_colours_are_stripped_from_core_logs() {
    assert_eq!(
        strip_ansi("\u{1b}[31mFATAL\u{1b}[0m[0000] decode config"),
        "FATAL[0000] decode config"
    );
    assert_eq!(strip_ansi("plain"), "plain");
}
#[test]
fn cli_output() {
    assert!(parse_output(b"Convert using singbox\n{\"outbounds\":[]}\n").is_ok());
    assert!(parse_output(b"invalid").is_err());
}
#[test]
fn traffic_totals_without_internal_connections_are_unchanged() {
    let mut totals = TrafficTotals::default();
    let response = json!({
        "downloadTotal": 1_000,
        "uploadTotal": 200,
        "connections": [
            {"id":"user-1","metadata":{"type":"mixed/v-in"},"download":700,"upload":100},
            {"id":"user-2","metadata":{"type":"tun/v-tun"},"download":300,"upload":100}
        ]
    });
    assert_eq!(totals.adjust(&response), Some((1_000, 200)));
    // A repeated poll must not subtract anything twice.
    assert_eq!(totals.adjust(&response), Some((1_000, 200)));
}
#[test]
fn traffic_totals_exclude_active_and_closed_chain_connections() {
    let mut totals = TrafficTotals::default();
    let active = json!({
        "downloadTotal": 2_100,
        "uploadTotal": 420,
        "connections": [
            {"id":"user","metadata":{"type":"tun/v-tun"},"download":1_000,"upload":200},
            {"id":"chain-1","metadata":{"type":"mixed/v-chain-in"},"download":1_000,"upload":200},
            {"id":"chain-2","metadata":{"type":"mixed/v-chain-in"},"download":100,"upload":20}
        ]
    });
    assert_eq!(totals.adjust(&active), Some((1_000, 200)));
    assert_eq!(totals.adjust(&active), Some((1_000, 200)));

    // Totals retain closed connections even though the active list no
    // longer does; the last internal counters stay excluded while new
    // user traffic continues to accumulate.
    let closed = json!({
        "downloadTotal": 2_600,
        "uploadTotal": 520,
        "connections": [
            {"id":"user","metadata":{"type":"tun/v-tun"},"download":1_500,"upload":300}
        ]
    });
    assert_eq!(totals.adjust(&closed), Some((1_500, 300)));
}
#[test]
fn traffic_totals_clamp_malformed_and_inconsistent_snapshots() {
    let mut totals = TrafficTotals::default();
    let response = json!({
        "downloadTotal": 50,
        "uploadTotal": 10,
        "connections": [
            null,
            {"start":"2026-12-29T00:00:00Z","metadata":{"type":"mixed/v-chain-in","sourceIP":"127.0.0.1","sourcePort":"1234","destinationIP":"203.0.113.1","destinationPort":"443"},"download":"bad","upload":5},
            {"id":"chain","metadata":{"type":"mixed/v-chain-in"},"download":100,"upload":"bad"},
            {"id":"user","metadata":{"type":"mixed/v-in"},"download":50,"upload":10}
        ]
    });
    assert_eq!(totals.adjust(&response), Some((0, 5)));

    // A later inconsistent/reset snapshot never moves the display back.
    let reset = json!({"downloadTotal": 1, "uploadTotal": 1, "connections": []});
    assert_eq!(totals.adjust(&reset), Some((0, 5)));
    assert_eq!(totals.adjust(&json!({"downloadTotal": 1})), None);
}
#[test]
fn appimage_helper_selection_requires_matching_appdir_and_file() {
    let dir = tempfile::tempdir().unwrap();
    let appdir = dir.path().join("mount");
    let exe = appdir.join("usr/bin/veloce");
    let other_exe = dir.path().join("bin/veloce");
    let appimage = dir.path().join("Veloce-linux-x86_64.AppImage");
    std::fs::write(&appimage, b"stub").unwrap();

    assert!(appimage_matches_exe(&exe, &appdir, &appimage));
    assert!(!appimage_matches_exe(&other_exe, &appdir, &appimage));
    assert!(!appimage_matches_exe(
        &exe,
        Path::new("relative/mount"),
        &appimage
    ));
    assert!(!appimage_matches_exe(
        &exe,
        &appdir,
        Path::new("rel.AppImage")
    ));
    assert!(!appimage_matches_exe(
        &exe,
        &appdir,
        &dir.path().join("missing")
    ));
    assert!(!appimage_matches_exe(&exe, &appdir, dir.path()));
}
#[test]
fn format_helper_error_includes_redacted_stderr_tail() {
    let base = "Core could not start. Check permissions.";
    assert_eq!(format_helper_error(None, "secret"), base);

    let logs = LogBuffer::default();
    assert_eq!(format_helper_error(Some(&logs), "secret"), base);

    drain_logs(
        std::io::Cursor::new(
            b"first line\nError accessing /tmp/.mount_x/usr/bin/veloce: Permission denied\n"
                .to_vec(),
        ),
        logs.clone(),
    )
    .join()
    .unwrap();
    assert_eq!(
        format_helper_error(Some(&logs), "secret"),
        format!("{base} Error accessing /tmp/.mount_x/usr/bin/veloce: Permission denied")
    );

    let secret_logs = LogBuffer::default();
    drain_logs(
        std::io::Cursor::new(b"failed with deadbeef1234\n".to_vec()),
        secret_logs.clone(),
    )
    .join()
    .unwrap();
    assert_eq!(
        format_helper_error(Some(&secret_logs), "deadbeef1234"),
        format!("{base} failed with [redacted]")
    );
}
