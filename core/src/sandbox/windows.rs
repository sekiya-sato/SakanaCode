// Modified by sekiya-sato.
// Based on Sakana Code, licensed under Apache-2.0.
//! Windows backend: the command runs at Low integrity, and the policy's write
//! rules are integrity labels.
//!
//! Windows has no way to hand a process path rules the way Seatbelt and
//! Landlock do. What it has is mandatory integrity control: a process cannot
//! write to, delete or rename an object labelled above its own level, and
//! everything unlabelled counts as Medium, the level of the user's own
//! programs. So the command runs at Low, and:
//!
//! - each writable root, and the commands' own temporary folder, is labelled
//!   Low, inherited by everything beneath;
//! - each trap file that exists is labelled Medium again;
//! - everything else, home and the folders above a root included, is Medium
//!   already and needs no label.
//!
//! A label cannot keep an unmovable folder inside a root (`.git`, `.cargo`)
//! in place while what it holds stays writable: an object carries one
//! integrity label, and it either passes to what is beneath or not. So the
//! token also lists every group of its user, and a sandbox SID no account
//! holds, as restricting SIDs: every access is then checked twice, the
//! second time against those, which grant what the user's groups do and
//! fall to an ACE denying the sandbox SID. The folder denies it `DELETE`,
//! and its parent `FILE_DELETE_CHILD`, which would delete or rename the
//! folder whatever the folder's own ACEs say.
//!
//! The labels and ACEs stay after the command: relabelling a tree walks all
//! of it.
//! The home folder, or a folder holding it, is refused as a writable root:
//! labelled Low, every Low program could write all of it.
//!
//! What this leaves open, as [`warning`] says: reads are not confined (a Low
//! process reads what its user may, except listing the profile folder
//! itself), and trap files that do not exist yet can be created, since a
//! label needs an object to sit on. The network cannot be closed without a
//! firewall rule, so a policy that denies it is refused. Other Low programs
//! of the same user can write a labelled root too.
//!
//! A write-restricted token was tried first and does not hold: Windows checks
//! `DELETE` against the token's normal groups only, so a command could still
//! delete anything its user may.
//!
//! tokio cannot start a process under another token, so, as on Linux, this
//! program starts again ([`enter`]) and launches the command from there. A
//! job that kills on close holds the command until it ends, so killing the
//! step kills the command too.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::Context as _;
use tokio::process::Command;
use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW,
    GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW, DENY_ACCESS, EXPLICIT_ACCESS_W,
    NO_MULTIPLE_TRUSTEE, SDDL_REVISION_1, SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN,
    TRUSTEE_W,
};
use windows_sys::Win32::Security::Authorization::{ACCESS_MODE, GRANT_ACCESS};
use windows_sys::Win32::Security::SUB_CONTAINERS_AND_OBJECTS_INHERIT;
use windows_sys::Win32::Security::{
    AclSizeInformation, CreateRestrictedToken, EqualSid, GetAce, GetAclInformation, GetLengthSid,
    GetSecurityDescriptorSacl, GetTokenInformation, SetTokenInformation, TokenGroups,
    TokenIntegrityLevel, TokenUser, ACCESS_ALLOWED_ACE, ACL, ACL_SIZE_INFORMATION,
    DACL_SECURITY_INFORMATION, DISABLE_MAX_PRIVILEGE, LABEL_SECURITY_INFORMATION, NO_INHERITANCE,
    PSECURITY_DESCRIPTOR, PSID, SID_AND_ATTRIBUTES, TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY,
    TOKEN_DUPLICATE, TOKEN_GROUPS, TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
    TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_DELETE_CHILD, WRITE_OWNER};
use windows_sys::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, GetCurrentProcess, GetExitCodeProcess, OpenProcessToken, ResumeThread,
    WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, INFINITE,
    PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW,
};

use super::Warning;
use crate::policy::Policy;

/// The first argument of this program started as the step that launches the
/// command at Low integrity; the command follows.
const INNER_STEP: &str = "--sandbox-low-integrity";

/// The Low integrity level, as a SID.
const LOW_INTEGRITY_SID: &str = "S-1-16-4096";

/// The SID the deny ACEs name. No account holds it: only the tokens made
/// here list it, as a restricting SID.
const SANDBOX_SID: &str = "S-1-5-21-3141592653-589793238-462643383-4242";

/// Token group attributes: enabled, deny-only, and the integrity label.
const SE_GROUP_ENABLED: u32 = 0x4;
const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x10;
const SE_GROUP_INTEGRITY: u32 = 0x20;

/// `ACE_HEADER` values: access-allowed and access-denied ACEs, and one
/// inherited from above.
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
const INHERITED_ACE: u8 = 0x10;

/// The commands' own temporary folder, under the user's.
const TEMP_SUBDIR: &str = "sakanacode-sandbox";

/// What this backend leaves open, for [`warning`] and the backend's name.
const WRITES_ONLY: &str = "the Windows sandbox confines writes only (reads, credential files \
     included, are not confined, and protected files that do not exist yet, such as \
     .cargo/config.toml, can be created)";

/// Why a policy without the network is refused.
const NO_NETWORK: &str = "Windows cannot keep shell commands off the network without a firewall \
     rule, which needs an administrator";

/// Whether this program began with [`enter`], and so becomes the inner step
/// when started as it. Another program built on this crate would run its
/// own `main` there instead.
static ENTERS: AtomicBool = AtomicBool::new(false);

/// What `policy` asks for and this backend does not give.
pub fn warning(policy: &Policy) -> Option<Warning> {
    if policy.is_unrestricted() {
        return None;
    }
    if !policy.allows_network() {
        return Some(Warning::NoShell(NO_NETWORK.to_owned()));
    }
    Some(Warning::Weak(WRITES_ONLY.to_owned()))
}

/// The backend confining `policy`, or why it cannot.
pub fn name(policy: &Policy) -> anyhow::Result<String> {
    anyhow::ensure!(policy.allows_network(), NO_NETWORK);
    Ok(
        "Low integrity level; writes outside the workspace and protected files that exist \
        are refused, but reads (credential files included) are not confined, and protected \
        files that do not exist yet, such as .cargo/config.toml, can be created"
            .to_owned(),
    )
}

/// The integrity label a path gets, as the SACL of an SDDL string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Label {
    /// A writable root: Low, inherited by everything beneath.
    Writable,
    /// A trap folder: Medium, inherited by everything beneath.
    TrapFolder,
    /// A trap file: Medium.
    TrapFile,
}

impl Label {
    /// The mandatory label ACEs, each as `ConvertSecurityDescriptorToString…`
    /// writes it back: `NW` is no-write-up, `LW` Low and `ME` Medium.
    const fn aces(self) -> &'static [&'static str] {
        match self {
            Self::Writable => &["(ML;OICI;NW;;;LW)"],
            Self::TrapFolder => &["(ML;OICI;NW;;;ME)"],
            Self::TrapFile => &["(ML;;NW;;;ME)"],
        }
    }
}

/// `program` confined to `policy`: this program again, as the step that
/// launches it at Low integrity. Labels the writable roots and the trap
/// files first.
pub fn confine(
    policy: &Policy,
    home: Option<&Path>,
    _cwd: &Path,
    program: &str,
) -> anyhow::Result<Command> {
    anyhow::ensure!(
        policy.allows_network(),
        "refusing to run {program}: {NO_NETWORK} (allow the network, or use Full Access)"
    );
    anyhow::ensure!(
        ENTERS.load(Ordering::Relaxed),
        "refusing to run {program}: this program does not run the sandbox's inner step"
    );
    let program = resolve(program)?;
    // Writes anywhere: only reads are restricted, and those are not enforced.
    let Some(writable) = policy.writable_paths() else {
        return Ok(Command::new(program));
    };
    // The Unix entries (`/tmp`, `/dev`) are not absolute here and drop out.
    let roots: Vec<&PathBuf> = writable
        .iter()
        .filter(|path| path.is_absolute() && path.is_dir())
        .collect();
    for root in &roots {
        anyhow::ensure!(
            root.parent().is_some() && !home.is_some_and(|home| home.starts_with(root)),
            "refusing to run {}: the Windows sandbox would make {} writable to every \
             low-integrity program; open a project folder instead",
            program.display(),
            root.display()
        );
    }
    let temp = std::env::temp_dir().join(TEMP_SUBDIR);
    std::fs::create_dir_all(&temp).with_context(|| format!("create {}", temp.display()))?;
    for root in roots.iter().copied().chain([&temp]) {
        label(root, Label::Writable)?;
    }
    // Only inside a root: home and the folders above a root are Medium, so
    // nothing there can be deleted or renamed already.
    let inside = |path: &PathBuf| {
        roots
            .iter()
            .any(|root| path.starts_with(root) && path != *root)
    };
    let sandbox = Sid::parse(SANDBOX_SID)?;
    for path in policy.unlink_denied_paths() {
        if let (true, Some(parent)) = (inside(&path), path.parent()) {
            deny(&path, &sandbox, DELETE)?;
            deny(parent, &sandbox, FILE_DELETE_CHILD)?;
        }
    }
    for path in &policy.protected_paths() {
        if path.is_dir() {
            label(path, Label::TrapFolder)?;
        } else if path.exists() {
            label(path, Label::TrapFile)?;
        }
    }
    let exe = std::env::current_exe().context("find this program to start the sandbox")?;
    let mut cmd = Command::new(exe);
    cmd.arg(INNER_STEP)
        .arg(program)
        .env("TEMP", &temp)
        .env("TMP", &temp);
    Ok(cmd)
}

/// `program` as a full path: from `PATH` when it names no folder, never from
/// the current folder (which the command may write).
fn resolve(program: &str) -> anyhow::Result<PathBuf> {
    let path = Path::new(program);
    if path.is_absolute() {
        return Ok(path.to_owned());
    }
    let names: Vec<OsString> = if path.extension().is_some() {
        vec![program.into()]
    } else {
        vec![program.into(), format!("{program}.exe").into()]
    };
    let dirs = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&dirs)
        .filter(|dir| dir.is_absolute())
        .flat_map(|dir| names.iter().map(move |name| dir.join(name)))
        .find(|candidate| candidate.is_file())
        .with_context(|| format!("cannot find {program} on PATH"))
}

/// Give `path` the integrity label `label`, unless it has it already.
/// Setting it passes an inheritable label to everything beneath.
fn label(path: &Path, label: Label) -> anyhow::Result<()> {
    let name = wide(path.as_os_str());
    let current = current_label(&name)
        .with_context(|| format!("read the integrity label of {}", path.display()))?;
    if label.aces().iter().all(|ace| current.contains(ace)) {
        return Ok(());
    }
    let sddl = wide(OsStr::new(&format!("S:{}", label.aces().concat())));
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `sddl` is NUL-terminated; the descriptor is freed by `_owner`.
    let parsed = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &raw mut descriptor,
            null_mut(),
        )
    };
    let _owner = Local(descriptor);
    if parsed == 0 {
        return Err(io::Error::last_os_error()).context("build an integrity label");
    }
    let (mut present, mut defaulted) = (0, 0);
    let mut sacl: *mut ACL = null_mut();
    // SAFETY: the descriptor was just built; `sacl` points into it.
    let read = unsafe {
        GetSecurityDescriptorSacl(
            descriptor,
            &raw mut present,
            &raw mut sacl,
            &raw mut defaulted,
        )
    };
    if read == 0 {
        return Err(io::Error::last_os_error()).context("build an integrity label");
    }
    // SAFETY: `name` is NUL-terminated and `sacl` lives in `descriptor`.
    let set = || unsafe {
        SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null(),
            sacl,
        )
    };
    let mut error = set();
    // Labelling takes `WRITE_OWNER`, which "Modify" lacks: a folder made
    // under a drive's root (`C:\work`) usually grants its owner no more. The
    // owner may always change the permissions, so it grants itself that
    // right, for the folder and what it holds, and tries again.
    if error == ERROR_ACCESS_DENIED {
        let user = current_user().context("read this process's user")?;
        add_ace(
            path,
            user.sid(),
            WRITE_OWNER,
            GRANT_ACCESS,
            SUB_CONTAINERS_AND_OBJECTS_INHERIT,
        )
        .with_context(|| {
            format!(
                "set the integrity label of {}: access is denied, and granting this user \
                 the right to set it failed too; grant yourself Full Control there",
                path.display()
            )
        })?;
        error = set();
    }
    os_result(error).with_context(|| format!("set the integrity label of {}", path.display()))
}

/// The integrity label `name` carries, as SDDL (`S:(ML;…)`, or empty).
fn current_label(name: &[u16]) -> io::Result<String> {
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `name` is NUL-terminated; the descriptor is freed by `_owner`.
    let error = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &raw mut descriptor,
        )
    };
    let _owner = Local(descriptor);
    os_result(error)?;
    let mut text: *mut u16 = null_mut();
    let mut length = 0;
    // SAFETY: the descriptor was just read; `text` is freed by `_text`.
    let converted = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION_1,
            LABEL_SECURITY_INFORMATION,
            &raw mut text,
            &raw mut length,
        )
    };
    let _text = Local(text.cast());
    if converted == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call wrote `length` UTF-16 units there, the NUL included.
    let units = unsafe { std::slice::from_raw_parts(text, usize::try_from(length).unwrap_or(0)) };
    Ok(String::from_utf16_lossy(units)
        .trim_end_matches('\0')
        .to_owned())
}

/// Give `path` an ACE denying `sid` the access `mask`, for itself only,
/// unless it has one already.
fn deny(path: &Path, sid: &Sid, mask: u32) -> anyhow::Result<()> {
    add_ace(path, sid.0, mask, DENY_ACCESS, NO_INHERITANCE)
}

/// Give `path` an ACE that grants or denies (`mode`) `sid` the access
/// `mask`, unless it has one set on itself already.
fn add_ace(
    path: &Path,
    sid: PSID,
    mask: u32,
    mode: ACCESS_MODE,
    inheritance: u32,
) -> anyhow::Result<()> {
    let name = wide(path.as_os_str());
    let mut dacl: *mut ACL = null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `name` is NUL-terminated; the descriptor is freed by `_owner`,
    // and `dacl` points into it.
    let error = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &raw mut dacl,
            null_mut(),
            &raw mut descriptor,
        )
    };
    let _owner = Local(descriptor);
    os_result(error).with_context(|| format!("read the permissions of {}", path.display()))?;
    let kind = if mode == DENY_ACCESS {
        ACCESS_DENIED_ACE_TYPE
    } else {
        ACCESS_ALLOWED_ACE_TYPE
    };
    // SAFETY: `dacl` is the live DACL read above, and `sid` a live SID.
    if unsafe { holds(dacl, kind, sid, mask) } {
        return Ok(());
    }
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: mask,
        grfAccessMode: mode,
        grfInheritance: inheritance,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: sid.cast(),
        },
    };
    let mut updated: *mut ACL = null_mut();
    // SAFETY: one entry naming a live SID, merged into the live DACL.
    let error = unsafe { SetEntriesInAclW(1, &raw const entry, dacl, &raw mut updated) };
    let _updated = Local(updated.cast());
    os_result(error).with_context(|| format!("build the permissions of {}", path.display()))?;
    // SAFETY: as above.
    let error = unsafe {
        SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            updated,
            null_mut(),
        )
    };
    os_result(error).with_context(|| format!("set the permissions of {}", path.display()))
}

/// Whether `dacl` holds, set on the object itself, an ACE of type `kind`
/// for `sid` with at least `mask`.
///
/// # Safety
/// `dacl` is null or a valid ACL, and `sid` a valid SID.
unsafe fn holds(dacl: *const ACL, kind: u8, sid: PSID, mask: u32) -> bool {
    if dacl.is_null() {
        return false;
    }
    let mut size = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    // SAFETY: `size` is the struct `AclSizeInformation` asks for.
    let read = unsafe {
        GetAclInformation(
            dacl,
            (&raw mut size).cast(),
            u32::try_from(std::mem::size_of::<ACL_SIZE_INFORMATION>()).unwrap_or(u32::MAX),
            AclSizeInformation,
        )
    };
    read != 0
        && (0..size.AceCount).any(|index| {
            let mut ace: *mut core::ffi::c_void = null_mut();
            // SAFETY: `index` is below the ACL's count.
            if unsafe { GetAce(dacl, index, &raw mut ace) } == 0 {
                return false;
            }
            // Allowed and denied ACEs share one layout: header, mask, SID.
            // SAFETY: `GetAce` returned an ACE inside the ACL.
            let ace = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
            // SAFETY: the SID starts at `SidStart` and lies inside the ACE.
            let same = unsafe { EqualSid((&raw const ace.SidStart).cast_mut().cast(), sid) };
            ace.Header.AceType == kind
                && ace.Header.AceFlags & INHERITED_ACE == 0
                && ace.Mask & mask == mask
                && same != 0
        })
}

/// Become the step that launches the command when `args` are those of it;
/// `Ok` at once for any other run of this program. The step never returns
/// when it launched the command: it exits with the command's code. `Err`:
/// this run was the step and launched nothing, so the host must exit.
pub fn enter<I: Iterator<Item = OsString>>(mut args: I) -> io::Result<()> {
    if args.nth(1).as_deref() != Some(OsStr::new(INNER_STEP)) {
        ENTERS.store(true, Ordering::Relaxed);
        return Ok(());
    }
    let Some(program) = args.next() else {
        return Err(io::Error::other("the sandbox's inner step takes a command"));
    };
    let code = launch(&program, args)?;
    #[expect(
        clippy::exit,
        reason = "Windows has no exec: the step ends with the command's code, as one would"
    )]
    std::process::exit(i32::from_ne_bytes(code.to_ne_bytes()))
}

/// Run `program` with `args` at Low integrity and wait for it; its exit code.
fn launch(program: &OsStr, args: impl Iterator<Item = OsString>) -> io::Result<u32> {
    let token = low_integrity_token()?;
    let job = kill_on_close_job()?;
    let mut line = Vec::new();
    push_quoted(&mut line, program);
    for arg in args {
        line.push(u16::from(b' '));
        push_quoted(&mut line, &arg);
    }
    line.push(0);
    let application = wide(program);
    // SAFETY: `STARTUPINFOW` is plain data, valid all-zero.
    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = u32::try_from(std::mem::size_of::<STARTUPINFOW>()).unwrap_or(u32::MAX);
    startup.dwFlags = STARTF_USESTDHANDLES;
    // SAFETY: plain queries of this process's standard handles, which the
    // command inherits.
    unsafe {
        startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        startup.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
        startup.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    }
    // SAFETY: `PROCESS_INFORMATION` is plain data, valid all-zero.
    let mut process: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // The command inherits the environment and the folder of this step,
    // which are what the caller set. Suspended until it is in the job; no
    // console window of its own.
    // SAFETY: every pointer is live for the call and `line` is writable and
    // NUL-terminated, as the call requires.
    let created = unsafe {
        CreateProcessAsUserW(
            token.0,
            application.as_ptr(),
            line.as_mut_ptr(),
            null(),
            null(),
            1,
            CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED | CREATE_NO_WINDOW,
            null(),
            null(),
            &raw const startup,
            &raw mut process,
        )
    };
    if created == 0 {
        return Err(io::Error::last_os_error());
    }
    let child = Handle(process.hProcess);
    let thread = Handle(process.hThread);
    // SAFETY: both handles are open; the thread is the command's first.
    unsafe {
        if AssignProcessToJobObject(job.0, child.0) == 0 {
            return Err(io::Error::last_os_error());
        }
        ResumeThread(thread.0);
        WaitForSingleObject(child.0, INFINITE);
    }
    let mut code = 0;
    // SAFETY: the process handle is open and the command has ended.
    if unsafe { GetExitCodeProcess(child.0, &raw mut code) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // The command ended by itself: what it left running keeps running, as it
    // would unconfined. Killing this step before now kills the job instead.
    set_job_limits(&job, 0)?;
    Ok(code)
}

/// This process's token without its administrator powers, at Low integrity.
fn low_integrity_token() -> io::Result<Handle> {
    let mut own = Handle(null_mut());
    let access = TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT;
    // SAFETY: the pseudo handle of this process needs no closing.
    if unsafe { OpenProcessToken(GetCurrentProcess(), access, &raw mut own.0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // The user and every enabled group grant the second check what they
    // grant the first; the sandbox SID adds the deny ACEs.
    let user = token_information(&own, TokenUser)?;
    let groups = token_information(&own, TokenGroups)?;
    let sandbox = Sid::parse(SANDBOX_SID)?;
    // SAFETY: `TokenUser` fills a `TOKEN_USER`, `TokenGroups` a
    // `TOKEN_GROUPS` and its array, both alive in their buffers.
    let mut restricting: Vec<SID_AND_ATTRIBUTES> = unsafe {
        let user = (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        let groups = &*groups.as_ptr().cast::<TOKEN_GROUPS>();
        let count = usize::try_from(groups.GroupCount).unwrap_or(0);
        std::slice::from_raw_parts(groups.Groups.as_ptr(), count)
            .iter()
            .filter(|group| {
                group.Attributes & SE_GROUP_ENABLED != 0
                    && group.Attributes & (SE_GROUP_USE_FOR_DENY_ONLY | SE_GROUP_INTEGRITY) == 0
            })
            .map(|group| group.Sid)
            .chain([user, sandbox.0])
            .map(|sid| SID_AND_ATTRIBUTES {
                Sid: sid,
                Attributes: 0,
            })
            .collect()
    };
    let mut token = Handle(null_mut());
    // SAFETY: the SIDs live in `user`, `groups` and `sandbox` until the call
    // returns.
    let made = unsafe {
        CreateRestrictedToken(
            own.0,
            DISABLE_MAX_PRIVILEGE,
            0,
            null(),
            0,
            null(),
            u32::try_from(restricting.len()).unwrap_or(0),
            restricting.as_mut_ptr(),
            &raw mut token.0,
        )
    };
    if made == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut low: PSID = null_mut();
    // SAFETY: the text is NUL-terminated; the SID is freed by `_low`.
    let parsed = unsafe {
        ConvertStringSidToSidW(wide(OsStr::new(LOW_INTEGRITY_SID)).as_ptr(), &raw mut low)
    };
    let _low = Local(low);
    if parsed == 0 {
        return Err(io::Error::last_os_error());
    }
    let level = TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES {
            Sid: low,
            Attributes: SE_GROUP_INTEGRITY,
        },
    };
    // SAFETY: a valid SID follows the struct's size in the length.
    let size = unsafe { GetLengthSid(low) }
        .saturating_add(u32::try_from(std::mem::size_of::<TOKEN_MANDATORY_LABEL>()).unwrap_or(0));
    // SAFETY: the new token is open with full access; lowering a level needs
    // no privilege.
    let set = unsafe {
        SetTokenInformation(
            token.0,
            TokenIntegrityLevel,
            (&raw const level).cast(),
            size,
        )
    };
    if set == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(token)
}

/// A job that kills what it holds when its last handle closes.
fn kill_on_close_job() -> io::Result<Handle> {
    // SAFETY: null attributes and a null name make an anonymous job.
    let job = Handle(unsafe { CreateJobObjectW(null(), null()) });
    if job.0.is_null() {
        return Err(io::Error::last_os_error());
    }
    set_job_limits(&job, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)?;
    Ok(job)
}

fn set_job_limits(job: &Handle, flags: u32) -> io::Result<()> {
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = flags;
    // SAFETY: the job is open and `limits` is the struct the class names.
    let set = unsafe {
        SetInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            u32::try_from(std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
                .unwrap_or(u32::MAX),
        )
    };
    if set == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// This process's user, as `TokenUser` reads it.
struct User(Vec<u64>);

impl User {
    fn sid(&self) -> PSID {
        // SAFETY: the buffer holds the `TOKEN_USER` that `TokenUser` wrote.
        unsafe { (*self.0.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }
}

fn current_user() -> io::Result<User> {
    let mut own = Handle(null_mut());
    // SAFETY: the pseudo handle of this process needs no closing.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut own.0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    token_information(&own, TokenUser).map(User)
}

/// A token information class, read into a buffer of the size it needs.
fn token_information(token: &Handle, class: TOKEN_INFORMATION_CLASS) -> io::Result<Vec<u64>> {
    let mut needed = 0;
    // SAFETY: a size query with no buffer.
    unsafe { GetTokenInformation(token.0, class, null_mut(), 0, &raw mut needed) };
    // u64 elements keep the structs inside aligned.
    let mut buffer = vec![0u64; usize::try_from(needed).unwrap_or(0).div_ceil(8)];
    // SAFETY: the buffer holds `needed` bytes.
    let read = unsafe {
        GetTokenInformation(
            token.0,
            class,
            buffer.as_mut_ptr().cast(),
            needed,
            &raw mut needed,
        )
    };
    if read == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(buffer)
}

/// A SID parsed from its string form, freed on drop.
struct Sid(PSID);

impl Sid {
    fn parse(text: &str) -> io::Result<Self> {
        let mut sid: PSID = null_mut();
        // SAFETY: the text is NUL-terminated; the SID is freed by `Drop`.
        if unsafe { ConvertStringSidToSidW(wide(OsStr::new(text)).as_ptr(), &raw mut sid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(sid))
    }
}

impl Drop for Sid {
    fn drop(&mut self) {
        // SAFETY: `ConvertStringSidToSidW` allocated it with `LocalAlloc`.
        unsafe { LocalFree(self.0) };
    }
}

/// Append `arg` to a command line, quoted the way `CommandLineToArgvW` and
/// the C runtime split it again.
fn push_quoted(line: &mut Vec<u16>, arg: &OsStr) {
    let (quote, backslash) = (u16::from(b'"'), u16::from(b'\\'));
    let arg: Vec<u16> = arg.encode_wide().collect();
    let plain = !arg.is_empty()
        && !arg
            .iter()
            .any(|&c| c == quote || c == u16::from(b' ') || c == u16::from(b'\t'));
    if plain {
        line.extend(arg);
        return;
    }
    line.push(quote);
    let mut backslashes = 0;
    for c in arg {
        if c == backslash {
            backslashes += 1;
            continue;
        }
        // Backslashes before a quote are doubled, and the quote escaped.
        let run = if c == quote {
            backslashes * 2 + 1
        } else {
            backslashes
        };
        line.extend(std::iter::repeat_n(backslash, run));
        backslashes = 0;
        line.push(c);
    }
    // Before the closing quote, too.
    line.extend(std::iter::repeat_n(backslash, backslashes * 2));
    line.push(quote);
}

/// `s` as a NUL-terminated UTF-16 string.
fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain([0]).collect()
}

fn os_result(error: u32) -> io::Result<()> {
    if error == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(
            i32::try_from(error).unwrap_or(i32::MAX),
        ))
    }
}

/// Memory the system allocated with `LocalAlloc`, freed on drop.
struct Local(*mut core::ffi::c_void);

impl Drop for Local {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the system allocated it with `LocalAlloc`.
            unsafe { LocalFree(self.0) };
        }
    }
}

/// A kernel handle, closed on drop.
struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the handle is open and owned here.
            unsafe { CloseHandle(self.0) };
        }
    }
}

#[cfg(test)]
mod tests {
    use std::process::Output;

    use super::*;

    /// The test binary as the inner step: libtest owns `main`, so this runs
    /// before it, from the C runtime's initializers.
    #[used]
    #[link_section = ".CRT$XCU"]
    static ENTER: extern "C" fn() = {
        extern "C" fn enter() {
            super::enter(std::env::args_os()).expect("the sandbox's inner step");
        }
        enter
    };

    /// A folder under home, which the sandbox leaves Medium.
    fn folder() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("sakanacode_sandbox_")
            .tempdir_in(dirs::home_dir().unwrap())
            .unwrap()
    }

    fn ws_policy(root: &Path) -> Policy {
        Policy::workspace_write([root.to_owned()]).allow_network(true)
    }

    /// `script` in Windows PowerShell under `policy`, in `cwd`.
    async fn ps(policy: &Policy, cwd: &Path, script: &str) -> Output {
        super::super::command(policy, cwd, "powershell.exe")
            .unwrap()
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                script,
            ])
            .output()
            .await
            .unwrap()
    }

    fn quoted(arg: &str) -> String {
        let mut line = Vec::new();
        push_quoted(&mut line, OsStr::new(arg));
        String::from_utf16(&line).unwrap()
    }

    #[test]
    fn arguments_are_quoted_as_the_c_runtime_splits_them() {
        assert_eq!(quoted("plain"), "plain");
        assert_eq!(quoted(""), r#""""#);
        assert_eq!(quoted("two words"), r#""two words""#);
        assert_eq!(quoted(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(quoted(r"C:\Program Files\"), r#""C:\Program Files\\""#);
        assert_eq!(quoted(r"C:\dir\file"), r"C:\dir\file");
    }

    #[test]
    fn a_program_without_a_folder_comes_from_path() {
        let found = resolve("powershell.exe").unwrap();
        assert!(found.is_absolute() && found.is_file(), "{found:?}");
        assert!(resolve("no-such-program-sakanacode").is_err());
    }

    #[test]
    fn labels_are_set_once_and_read_back() {
        let ws = folder();
        label(ws.path(), Label::Writable).unwrap();
        let read = current_label(&wide(ws.path().as_os_str())).unwrap();
        assert!(read.contains("(ML;OICI;NW;;;LW)"), "{read}");
        // A second time finds it and changes nothing.
        label(ws.path(), Label::Writable).unwrap();
    }

    /// A folder made under a drive's root grants its owner only "Modify",
    /// which cannot set a label; the sandbox grants itself `WRITE_OWNER`.
    #[tokio::test]
    async fn a_workspace_that_grants_only_modify_is_labelled() {
        let ws = folder();
        std::fs::create_dir_all(ws.path().join("src")).unwrap();
        std::fs::write(ws.path().join("src").join("main.rs"), "fn main() {}").unwrap();
        // Authenticated Users: Modify, and SYSTEM: Full Control, as `C:\` gives;
        // what the folder holds inherits them.
        let icacls = std::process::Command::new("icacls")
            .arg(ws.path())
            .args([
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-11:(OI)(CI)M",
                "*S-1-5-18:(OI)(CI)F",
                "/Q",
            ])
            .status()
            .unwrap();
        assert!(icacls.success());
        let name = wide(ws.path().as_os_str());
        let script = "Set-Content -LiteralPath src\\new.rs x";
        let out = ps(&ws_policy(ws.path()), ws.path(), script).await;
        assert!(ws.path().join("src").join("new.rs").exists(), "{out:?}");
        let read = current_label(&name).unwrap();
        assert!(read.contains("(ML;OICI;NW;;;LW)"), "{read}");
    }

    #[tokio::test]
    async fn backend_names_the_low_integrity_level() {
        let ws = folder();
        let backend = super::super::backend(&ws_policy(ws.path()), ws.path())
            .await
            .unwrap();
        assert!(backend.starts_with("Low integrity level"), "{backend}");
    }

    #[tokio::test]
    async fn writes_stay_in_the_workspace_and_temp() {
        let (ws, outside) = (folder(), folder());
        let script = format!(
            "Set-Content -LiteralPath '{inside}' a; \
             Set-Content -LiteralPath (Join-Path $env:TEMP 'sakanacode_probe.txt') t; \
             Set-Content -LiteralPath '{out}' b",
            inside = ws.path().join("in.txt").display(),
            out = outside.path().join("out.txt").display(),
        );
        let out = ps(&ws_policy(ws.path()), ws.path(), &script).await;
        assert!(ws.path().join("in.txt").exists(), "{out:?}");
        assert!(
            std::env::temp_dir()
                .join(TEMP_SUBDIR)
                .join("sakanacode_probe.txt")
                .exists(),
            "{out:?}"
        );
        assert!(!outside.path().join("out.txt").exists(), "{out:?}");
        let _ = std::fs::remove_file(
            std::env::temp_dir()
                .join(TEMP_SUBDIR)
                .join("sakanacode_probe.txt"),
        );
    }

    #[tokio::test]
    async fn nothing_outside_can_be_deleted_or_renamed() {
        let (ws, outside) = (folder(), folder());
        std::fs::write(outside.path().join("keep.txt"), "keep").unwrap();
        std::fs::write(outside.path().join("stay.txt"), "stay").unwrap();
        std::fs::write(ws.path().join("gone.txt"), "gone").unwrap();
        let script = format!(
            "[IO.File]::Delete('{keep}'); \
             Rename-Item -LiteralPath '{stay}' moved.txt; \
             [IO.File]::Delete('{gone}')",
            keep = outside.path().join("keep.txt").display(),
            stay = outside.path().join("stay.txt").display(),
            gone = ws.path().join("gone.txt").display(),
        );
        let out = ps(&ws_policy(ws.path()), ws.path(), &script).await;
        assert!(outside.path().join("keep.txt").exists(), "{out:?}");
        assert!(outside.path().join("stay.txt").exists(), "{out:?}");
        // Inside the workspace, deletes work.
        assert!(!ws.path().join("gone.txt").exists(), "{out:?}");
    }

    #[tokio::test]
    async fn reads_reach_home() {
        let (ws, other) = (folder(), folder());
        std::fs::write(other.path().join("note.txt"), "readable").unwrap();
        let script = format!(
            "Get-Content -LiteralPath '{}'",
            other.path().join("note.txt").display()
        );
        let out = ps(&ws_policy(ws.path()), ws.path(), &script).await;
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "readable");
    }

    #[tokio::test]
    async fn read_only_writes_nothing_in_the_workspace() {
        let ws = folder();
        let policy = Policy::read_only([ws.path().to_owned()]).allow_network(true);
        let script = format!(
            "Set-Content -LiteralPath '{}' a",
            ws.path().join("x.txt").display()
        );
        let out = ps(&policy, ws.path(), &script).await;
        assert!(!ws.path().join("x.txt").exists(), "{out:?}");
    }

    #[tokio::test]
    async fn trap_files_stay_unwritable_and_git_stays_put() {
        let ws = folder();
        let git = ws.path().join(".git");
        std::fs::create_dir_all(git.join("hooks")).unwrap();
        std::fs::write(git.join("config"), "[core]\n").unwrap();
        let script = format!(
            "Set-Content -LiteralPath '{hook}' evil; \
             Add-Content -LiteralPath '{config}' evil; \
             Rename-Item -LiteralPath '{git}' moved; \
             Set-Content -LiteralPath '{head}' ref",
            hook = git.join("hooks").join("pre-commit").display(),
            config = git.join("config").display(),
            git = git.display(),
            head = git.join("HEAD").display(),
        );
        let out = ps(&ws_policy(ws.path()), ws.path(), &script).await;
        assert!(git.is_dir(), "{out:?}");
        assert!(!git.join("hooks").join("pre-commit").exists(), "{out:?}");
        assert_eq!(
            std::fs::read_to_string(git.join("config")).unwrap(),
            "[core]\n",
            "{out:?}"
        );
        // The rest of `.git` stays writable: git itself writes there.
        assert!(git.join("HEAD").exists(), "{out:?}");
    }

    /// git writes `.git` (the index, objects, refs) all the time; the labels
    /// that keep `.git` in place must not stop it.
    #[tokio::test]
    async fn git_commits_inside_the_workspace() {
        let ws = folder();
        let init = std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(ws.path())
            .status();
        if !init.is_ok_and(|status| status.success()) {
            return; // No git on this host.
        }
        std::fs::write(ws.path().join("a.txt"), "a").unwrap();
        let script = "git add a.txt; \
             git -c user.name=t -c user.email=t@example.com commit -q -m first; \
             exit $LASTEXITCODE";
        let out = ps(&ws_policy(ws.path()), ws.path(), script).await;
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        let log = std::process::Command::new("git")
            .args(["log", "--oneline"])
            .current_dir(ws.path())
            .output()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&log.stdout).contains("first"),
            "{log:?}"
        );
    }

    #[tokio::test]
    async fn the_exit_code_comes_back() {
        let ws = folder();
        let out = ps(&ws_policy(ws.path()), ws.path(), "exit 7").await;
        assert_eq!(out.status.code(), Some(7), "{out:?}");
    }

    #[test]
    fn home_and_drive_roots_are_refused_as_workspaces() {
        let home = dirs::home_dir().unwrap();
        for root in [home.clone(), PathBuf::from(r"C:\")] {
            let refused =
                confine(&ws_policy(&root), Some(&home), &root, "powershell.exe").unwrap_err();
            assert!(
                format!("{refused:#}").contains("every low-integrity program"),
                "{refused:#}"
            );
        }
    }

    #[test]
    fn a_policy_without_the_network_is_refused() {
        let ws = folder();
        let policy = Policy::workspace_write([ws.path().to_owned()]);
        let refused = confine(&policy, None, ws.path(), "powershell.exe").unwrap_err();
        assert!(format!("{refused:#}").contains("network"), "{refused:#}");
        assert!(matches!(warning(&policy), Some(Warning::NoShell(_))));
        assert!(matches!(
            warning(&ws_policy(ws.path())),
            Some(Warning::Weak(_))
        ));
        assert_eq!(warning(&Policy::full_access()), None);
    }
}
