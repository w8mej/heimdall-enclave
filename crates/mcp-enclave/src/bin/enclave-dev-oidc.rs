//! depot dev OIDC authority (L2 beta B5): a stand-in IdP and broker that
//! custody's unchanged `NativeIntentOidcProvider` reaches over the broker
//! protocol. Development fleet only; see `mcp_enclave::dev_oidc`.
//!
//!   enclave-dev-oidc init     --dir D   choose the passphrase, create the key
//!   enclave-dev-oidc identity --dir D   print the session record to install
//!   enclave-dev-oidc serve    --dir D   answer custody's step-up requests
//!
//! Installed fixture fleet (B8.2): add `--socket S` to `identity` and `serve`,
//! where S is `/var/run/enclave/oidc/<console uid>/broker.sock`. The socket
//! then lives in the root-provisioned per-console directory (console
//! user:`_piivault` 2710, checked before binding), is 0660 so custody's group
//! can connect, and only UID 703 running the pinned custody build is answered.
use enclave_core::error::EnclaveResult;
use enclave_core::{err, fail};
use mcp_enclave::dev_oidc;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

/// Positive-control marker the pin script checks for.
const MARKER: &str = "depot dev OIDC authority";
/// Session record lifetime.
const IDENTITY_LIFETIME_S: i64 = 12 * 3600;
const MAX_REQUEST: usize = 16 * 1024;

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("[FAIL] {}: {e}", MARKER);
            std::process::ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> EnclaveResult<()> {
    if enclave_core::deployment::selected().is_some() {
        fail!(EPERM, "DEV_OIDC_DEPLOYMENT_SELECTED");
    }
    let usage = || err!(EINVAL, "DEV_OIDC_USAGE", "init|identity|serve --dir DIR [--socket S]");
    let (command, dir, socket) = match args {
        [command, flag, dir] if flag == "--dir" => (command.as_str(), PathBuf::from(dir), None),
        [command, flag, dir, sflag, socket] if flag == "--dir" && sflag == "--socket" && command != "init" => {
            (command.as_str(), PathBuf::from(dir), Some(PathBuf::from(socket)))
        }
        _ => return Err(usage()),
    };
    if !dir.is_absolute() {
        fail!(EINVAL, "DEV_OIDC_USAGE", "--dir must be absolute");
    }
    let place = match socket {
        None => Place::DevFleet(dir.join(dev_oidc::SOCKET)),
        Some(socket) => Place::Installed(installed_socket(&socket)?),
    };
    match command {
        "init" => init(&dir),
        "identity" => identity(&dir, &place),
        "serve" => serve(&dir, &place),
        _ => Err(usage()),
    }
}

/// Where the broker socket lives, and so who may call it.
enum Place {
    /// Same-UID dev fleet: the authority directory; the caller is this UID.
    DevFleet(PathBuf),
    /// Installed fleet: the per-console directory; the caller is UID 703.
    Installed(PathBuf),
}

impl Place {
    fn socket(&self) -> &Path {
        match self { Place::DevFleet(p) | Place::Installed(p) => p }
    }
}

/// The installed per-console broker socket: exactly
/// `/var/run/enclave/oidc/<this uid>/broker.sock`, in a directory the root
/// installer provisioned as console user:`_piivault` 2710 (YKD-14 layout).
fn installed_socket(socket: &Path) -> EnclaveResult<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let uid = unsafe { libc::getuid() };
    let expected = Path::new(enclave_core::runtime::DEFAULT_SOCKET_DIR).join("oidc").join(uid.to_string()).join(dev_oidc::SOCKET);
    if socket != expected {
        fail!(EINVAL, "DEV_OIDC_SOCKET_PATH", "expected {}", expected.display());
    }
    let parent = expected.parent().ok_or_else(|| err!(EINVAL, "DEV_OIDC_SOCKET_PATH"))?;
    let meta = std::fs::symlink_metadata(parent).map_err(|e| err!(EACCES, "DEV_OIDC_SOCKET_DIR", "{e}"))?;
    let custody_gid = 8703;
    if !meta.is_dir() || meta.uid() != uid || meta.gid() != custody_gid || meta.mode() & 0o7777 != 0o2710 {
        fail!(EACCES, "DEV_OIDC_SOCKET_DIR", "{} must be console user:_piivault 2710 (install.sh provisions it)", parent.display());
    }
    Ok(expected)
}

fn session() -> EnclaveResult<(u32, u32)> {
    let own = unsafe { libc::getuid() };
    match enclave_custody_vaultd::oidc_acquisition::current_console_session() {
        Some((uid, asid)) if uid == own => Ok((uid, asid)),
        _ => fail!(EACCES, "DEV_OIDC_CONSOLE_SESSION", "run at the logged-in console, as the console user"),
    }
}

fn init(dir: &Path) -> EnclaveResult<()> {
    let first = prompt_secret("Choose the dev OIDC passphrase (8+ characters): ", None)?;
    let again = prompt_secret("Repeat it: ", None)?;
    if first != again {
        fail!(EINVAL, "DEV_OIDC_PASSPHRASE_MISMATCH");
    }
    dev_oidc::init(dir, &first)?;
    println!("[OK] {MARKER} created in {}", dir.display());
    Ok(())
}

fn identity(dir: &Path, place: &Place) -> EnclaveResult<()> {
    dev_oidc::signing_key(dir)?;
    let expires = enclave_crypto::time::now_unix() + IDENTITY_LIFETIME_S;
    let raw = dev_oidc::identity_json(place.socket(), session()?, expires)?;
    std::io::stdout().write_all(&raw).map_err(|e| err!(EIO, "DEV_OIDC_WRITE", "{e}"))
}

fn serve(dir: &Path, place: &Place) -> EnclaveResult<()> {
    let key = dev_oidc::signing_key(dir)?;
    let session = session()?;
    let socket = place.socket().to_path_buf();
    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).map_err(|e| err!(EIO, "DEV_OIDC_BIND", "{e}"))?;
    // Installed: custody (UID 703) connects through its group, the directory's.
    let mode = match place { Place::DevFleet(_) => 0o600, Place::Installed(_) => 0o660 };
    std::fs::set_permissions(&socket, std::os::unix::fs::PermissionsExt::from_mode(mode))
        .map_err(|e| err!(EIO, "DEV_OIDC_BIND", "{e}"))?;
    let caller = match place {
        Place::DevFleet(_) => session.0,
        Place::Installed(_) => enclave_core::daemon::DaemonId::CustodyVault.uid(),
    };
    println!("DEV_OIDC_READY socket={}", socket.display());
    // One request at a time: a step-up is single-flight by construction.
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        match answer(dir, &key, session, caller, stream) {
            Ok(()) => println!("[OK] step-up issued"),
            Err(e) => println!("[REFUSED] {e}"),
        }
    }
    Ok(())
}

/// Admit only the pinned custody binary at `caller`, then one request.
fn answer(dir: &Path, key: &ed25519_dalek::SigningKey, session: (u32, u32), caller: u32, mut stream: UnixStream) -> EnclaveResult<()> {
    let peer = enclave_core::ipc::peer_credentials(&stream)?;
    if peer.uid != caller {
        fail!(EACCES, "DEV_OIDC_PEER_UID");
    }
    if enclave_core::codesign::enforced() {
        let custody = enclave_core::daemon::DaemonId::CustodyVault.launchd_label();
        let requirement = enclave_core::codesign::CodeRequirement::pinned_boundary(&custody)?;
        let token = peer.audit_token.ok_or_else(|| err!(EACCES, "PEER_AUDIT_TOKEN_MISSING"))?;
        enclave_core::codesign::verify_peer(&token, &requirement)?;
    }
    stream.set_read_timeout(Some(std::time::Duration::from_secs(2))).ok();
    let mut length = [0; 4];
    stream.read_exact(&mut length).map_err(|_| err!(EIO, "DEV_OIDC_IO"))?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > MAX_REQUEST {
        fail!(E2BIG, "DEV_OIDC_REQUEST");
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).map_err(|_| err!(EIO, "DEV_OIDC_IO"))?;
    let request: dev_oidc::StepUpRequest =
        ciborium::from_reader(body.as_slice()).map_err(|_| err!(EACCES, "DEV_OIDC_REQUEST"))?;
    let result = step_up(dir, key, session, &request);
    let reply = match &result {
        Ok(token) => enclave_core::ipc::Reply::Ok(dev_oidc::StepUpResponse {
            protocol: dev_oidc::PROTOCOL.into(),
            nonce: request.nonce.clone(),
            token: serde_bytes::ByteBuf::from(token.as_bytes().to_vec()),
        }),
        Err(e) => enclave_core::ipc::Reply::Err(e.clone()),
    };
    let mut out = Vec::new();
    ciborium::into_writer(&reply, &mut out).map_err(|_| err!(EIO, "DEV_OIDC_ENCODE"))?;
    stream.write_all(&(out.len() as u32).to_be_bytes()).and_then(|_| stream.write_all(&out))
        .map_err(|_| err!(EIO, "DEV_OIDC_IO"))?;
    result.map(|_| ())
}

fn step_up(dir: &Path, key: &ed25519_dalek::SigningKey, session: (u32, u32), req: &dev_oidc::StepUpRequest)
    -> EnclaveResult<String> {
    dev_oidc::check_request(req, session, enclave_core::clock::boot_clock_ns())?;
    println!("\nA4 sign-in requested. Intent digest {}…", &req.d_jcs[..16]);
    let passphrase = prompt_secret("Dev OIDC passphrase: ", Some(req.deadline_ns))?;
    dev_oidc::check_passphrase(dir, &passphrase)?;
    // auth_time is taken after the sign-in, never before custody's request.
    let token = dev_oidc::mint(key, &req.nonce, enclave_crypto::time::now_unix())?;
    if enclave_core::clock::boot_clock_ns() >= req.deadline_ns {
        fail!(ETIMEDOUT, "DEV_OIDC_DEADLINE");
    }
    Ok(token)
}

/// Read one line from the controlling terminal without echo, by `deadline_ns`
/// (boot clock) when given. Never reads secrets from argv or the environment.
fn prompt_secret(prompt: &str, deadline_ns: Option<u64>) -> EnclaveResult<String> {
    let mut tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty")
        .map_err(|_| err!(EIO, "DEV_OIDC_TTY", "run in a terminal"))?;
    let fd = tty.as_raw_fd();
    let mut saved: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut saved) } != 0 {
        fail!(EIO, "DEV_OIDC_TTY");
    }
    let mut quiet = saved;
    quiet.c_lflag &= !libc::ECHO;
    quiet.c_lflag |= libc::ICANON;
    unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &quiet) };
    let _ = tty.write_all(prompt.as_bytes());
    let line = read_line(&mut tty, deadline_ns);
    unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &saved) };
    let _ = tty.write_all(b"\n");
    line
}

fn read_line(tty: &mut std::fs::File, deadline_ns: Option<u64>) -> EnclaveResult<String> {
    let mut line = Vec::new();
    loop {
        if let Some(deadline) = deadline_ns {
            let now = enclave_core::clock::boot_clock_ns();
            if now >= deadline {
                fail!(ETIMEDOUT, "DEV_OIDC_DEADLINE");
            }
            let wait = ((deadline - now) / 1_000_000).clamp(1, i32::MAX as u64) as i32;
            let mut poll = libc::pollfd { fd: tty.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            if unsafe { libc::poll(&mut poll, 1, wait) } <= 0 {
                fail!(ETIMEDOUT, "DEV_OIDC_DEADLINE");
            }
        }
        let mut chunk = [0u8; 256];
        let n = tty.read(&mut chunk).map_err(|_| err!(EIO, "DEV_OIDC_TTY"))?;
        if n == 0 {
            fail!(EIO, "DEV_OIDC_TTY");
        }
        line.extend_from_slice(&chunk[..n]);
        if line.len() > 1024 {
            fail!(E2BIG, "DEV_OIDC_PASSPHRASE");
        }
        if let Some(end) = line.iter().position(|&b| b == b'\n') {
            line.truncate(end);
            return String::from_utf8(line).map_err(|_| err!(EINVAL, "DEV_OIDC_PASSPHRASE"));
        }
    }
}
