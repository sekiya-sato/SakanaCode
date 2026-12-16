//! Windows backend: a write-restricted token, with the policy's write rules
//! as ACEs for one sandbox SID.
//!
//! Windows has no way to hand a process path rules the way Seatbelt and
//! Landlock do. What it has is the access check itself: a token created with
//! `WRITE_RESTRICTED` passes a write only when one of its restricting SIDs is
//! granted it too. The restricting SIDs here are a sandbox SID that no
//! account holds, Everyone and the logon session (the last two keep the
//! console, pipes and session objects working). So:
//!
//! - each writable root carries an inheritable ACE granting the sandbox SID
//!   write access, and the command writes nowhere else that Everyone or the
//!   logon session may not;
//! - each trap file that exists carries an ACE denying the sandbox SID write
//!   access, and each unmovable directory one denying it `DELETE`;
//! - commands get a temporary folder of their own, since the user's `%TEMP%`
//!   is too large to label.
//!
//! The ACEs stay on the folders after the command: they name a SID only these
//! tokens hold, and labelling a tree again would walk it again.
//!
//! Reads and the network are not confined: [`warning`] says so, and a policy
//! that denies the network is refused. Trap files that do not exist yet can
//! be created, since an ACE needs an object to sit on.
//!
//! tokio cannot start a process under another token, so, as on Linux, this
//! program starts again ([`enter`]) and launches the command under the token
//! from there. A job that kills on close holds the command until it ends, so
//! killing the step kills the command too.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::Context as _;
use tokio::process::Command;
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, GENERIC_ALL, HANDLE};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSidToSidW, GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW,
    DENY_ACCESS, EXPLICIT_ACCESS_W, GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT,
    TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    AclSizeInformation, CreateRestrictedToken, EqualSid, GetAce, GetAclInformation,
    GetTokenInformation, SetTokenInformation, TokenDefaultDacl, TokenGroups, TokenUser,
    ACCESS_ALLOWED_ACE, ACE_FLAGS, ACL, ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION,
    DISABLE_MAX_PRIVILEGE, NO_INHERITANCE, PSECURITY_DESCRIPTOR, PSID, SID_AND_ATTRIBUTES,
    SUB_CONTAINERS_AND_OBJECTS_INHERIT, TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY,
    TOKEN_DEFAULT_DACL, TOKEN_DUPLICATE, TOKEN_GROUPS, TOKEN_INFORMATION_CLASS, TOKEN_QUERY,
    TOKEN_USER, WRITE_RESTRICTED,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_APPEND_DATA, FILE_DELETE_CHILD, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ,
    FILE_GENERIC_WRITE, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA, WRITE_DAC,
    WRITE_OWNER,
};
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
/// command under the token; the command follows.
const INNER_STEP: &str = "--sandbox-restricted-token";

/// The SID the ACEs grant and deny. No account holds it: only the tokens made
/// here list it, as a restricting SID.
const SANDBOX_SID: &str = "S-1-5-21-3141592653-589793238-462643383-4242";

/// The two other restricting SIDs: Everyone, and (looked up per token) the
/// logon session.
const EVERYONE_SID: &str = "S-1-1-0";

/// `SE_GROUP_LOGON_ID`: the token group naming the logon session.
const SE_GROUP_LOGON_ID: u32 = 0xC000_0000;

/// `ACE_HEADER::AceType` of an access-allowed and an access-denied ACE.
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
/// `ACE_HEADER::AceFlags`: inherited from the parent, not set here.
const INHERITED_ACE: u8 = 0x10;

/// The commands' own temporary folder, under the user's.
const TEMP_SUBDIR: &str = "sakanacode-sandbox";

/// What this backend leaves open, for [`warning`] and the backend's name.
const WRITES_ONLY: &str = "the Windows sandbox confines writes only (reads, credential files \
     included, are not confined, and protected files that do not exist yet can be created)";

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
    Ok(format!(
        "restricted token (write-restricted); {}",
        Warning::Weak(WRITES_ONLY.to_owned())
    ))
}

/// `program` confined to `policy`: this program again, as the step that
/// launches it under a write-restricted token. Labels the writable roots and
/// the trap files first.
pub fn confine(
    policy: &Policy,
    _home: Option<&Path>,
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
    let sandbox = Sid::parse(SANDBOX_SID)?;
    let temp = std::env::temp_dir().join(TEMP_SUBDIR);
    std::fs::create_dir_all(&temp).with_context(|| format!("create {}", temp.display()))?;
    // The Unix entries (`/tmp`, `/dev`) are not absolute here and drop out.
    let roots = writable.iter().filter(|path| path.is_absolute() && path.is_dir());
    for root in roots.chain([&temp]) {
        label(root, &sandbox, Rule::Write)?;
    }
    for path in policy.protected_paths().iter().filter(|path| path.exists()) {
        label(path, &sandbox, Rule::DenyWrite)?;
    }
    for path in policy.unlink_denied_paths().iter().filter(|path| path.exists()) {
        label(path, &sandbox, Rule::DenyDelete)?;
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

/// The ACE a path carries for the sandbox SID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rule {
    /// A writable root: writes allowed, inherited by everything beneath.
    Write,
    /// A trap file or folder: writes denied, inherited by everything beneath.
    DenyWrite,
    /// An unmovable folder: it cannot be deleted or renamed away.
    DenyDelete,
}

impl Rule {
    /// The access mask the ACE names. `Write` leaves out `FILE_DELETE_CHILD`,
    /// which would let a folder's entries be deleted, or renamed, whatever
    /// their own ACEs deny.
    const fn mask(self) -> u32 {
        match self {
            Self::Write => FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE,
            Self::DenyWrite => {
                FILE_WRITE_DATA
                    | FILE_APPEND_DATA
                    | FILE_WRITE_EA
                    | FILE_WRITE_ATTRIBUTES
                    | DELETE
                    | FILE_DELETE_CHILD
                    | WRITE_DAC
                    | WRITE_OWNER
            }
            Self::DenyDelete => DELETE,
        }
    }

    const fn allows(self) -> bool {
        matches!(self, Self::Write)
    }

    /// Inheritance: folders pass `Write` and `DenyWrite` down; a file, and
    /// `DenyDelete`, keep the ACE to themselves.
    fn inheritance(self, path: &Path) -> ACE_FLAGS {
        if self != Self::DenyDelete && path.is_dir() {
            SUB_CONTAINERS_AND_OBJECTS_INHERIT
        } else {
            NO_INHERITANCE
        }
    }
}

/// Give `path` the ACE `rule` describes for `sid`, unless it has it already.
fn label(path: &Path, sid: &Sid, rule: Rule) -> anyhow::Result<()> {
    let inheritance = rule.inheritance(path);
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
    // SAFETY: `dacl` is the live DACL read above.
    if unsafe { has_ace(dacl, sid, rule, inheritance) } {
        return Ok(());
    }
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: rule.mask(),
        grfAccessMode: if rule.allows() {
            GRANT_ACCESS
        } else {
            DENY_ACCESS
        },
        grfInheritance: inheritance,
        Trustee: trustee(sid),
    };
    let mut updated: *mut ACL = null_mut();
    // SAFETY: one entry naming a live SID, merged into the live DACL.
    let error = unsafe { SetEntriesInAclW(1, &raw const entry, dacl, &raw mut updated) };
    let _updated = Local(updated.cast());
    os_result(error).with_context(|| format!("build the permissions of {}", path.display()))?;
    // SAFETY: as above. This also passes inheritable ACEs to what is beneath.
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

/// Whether `dacl` already holds, set on the object itself, the ACE `rule`
/// describes for `sid`.
///
/// # Safety
/// `dacl` is null or a valid ACL.
unsafe fn has_ace(dacl: *const ACL, sid: &Sid, rule: Rule, inheritance: ACE_FLAGS) -> bool {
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
    if read == 0 {
        return false;
    }
    let kind = if rule.allows() {
        ACCESS_ALLOWED_ACE_TYPE
    } else {
        ACCESS_DENIED_ACE_TYPE
    };
    let mask = rule.mask();
    (0..size.AceCount).any(|index| {
        let mut ace: *mut core::ffi::c_void = null_mut();
        // SAFETY: `index` is below the ACL's count.
        if unsafe { GetAce(dacl, index, &raw mut ace) } == 0 {
            return false;
        }
        // Allowed and denied ACEs share one layout: header, mask, SID.
        // SAFETY: `GetAce` returned an ACE inside the ACL.
        let ace = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
        let flags = ace.Header.AceFlags;
        // SAFETY: the SID starts at `SidStart` and lies inside the ACE.
        let same_sid = unsafe { EqualSid((&raw const ace.SidStart).cast_mut().cast(), sid.0) };
        ace.Header.AceType == kind
            && flags & INHERITED_ACE == 0
            && u32::from(flags) & 0b11 == inheritance & 0b11
            && ace.Mask & mask == mask
            && same_sid != 0
    })
}

fn trustee(sid: &Sid) -> TRUSTEE_W {
    TRUSTEE_W {
        pMultipleTrustee: null_mut(),
        MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
        TrusteeForm: TRUSTEE_IS_SID,
        TrusteeType: TRUSTEE_IS_UNKNOWN,
        ptstrName: sid.0.cast(),
    }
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
    std::process::exit(i32::from_ne_bytes(code.to_ne_bytes()))
}

/// Run `program` with `args` under the write-restricted token and wait for
/// it; its exit code.
fn launch(program: &OsStr, args: impl Iterator<Item = OsString>) -> io::Result<u32> {
    let token = restricted_token()?;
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
    let mut keep = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    keep.BasicLimitInformation.LimitFlags = 0;
    // SAFETY: the job is open and `keep` is the struct the class names.
    unsafe {
        SetInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            (&raw const keep).cast(),
            u32::try_from(std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
                .unwrap_or(u32::MAX),
        );
    }
    Ok(code)
}

/// This process's token, restricted: writes need the sandbox SID, Everyone
/// or the logon session too, and objects the command makes stay its own.
fn restricted_token() -> io::Result<Handle> {
    let mut own = Handle(null_mut());
    let access = TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT;
    // SAFETY: the pseudo handle of this process needs no closing.
    if unsafe { OpenProcessToken(GetCurrentProcess(), access, &raw mut own.0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let sandbox = Sid::parse(SANDBOX_SID)?;
    let everyone = Sid::parse(EVERYONE_SID)?;
    let groups = token_information(&own, TokenGroups)?;
    // SAFETY: `TokenGroups` fills a `TOKEN_GROUPS` and its array.
    let logon = unsafe {
        let groups = &*groups.as_ptr().cast::<TOKEN_GROUPS>();
        let count = usize::try_from(groups.GroupCount).unwrap_or(0);
        std::slice::from_raw_parts(groups.Groups.as_ptr(), count)
            .iter()
            .find(|group| group.Attributes & SE_GROUP_LOGON_ID == SE_GROUP_LOGON_ID)
            .map(|group| group.Sid)
    }
    .ok_or_else(|| io::Error::other("this token names no logon session"))?;
    let user = token_information(&own, TokenUser)?;
    // SAFETY: `TokenUser` fills a `TOKEN_USER`.
    let user = unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid };

    let restricting = [sandbox.0, everyone.0, logon].map(|sid| SID_AND_ATTRIBUTES {
        Sid: sid,
        Attributes: 0,
    });
    let mut token = Handle(null_mut());
    // SAFETY: the SIDs live until the call returns.
    let made = unsafe {
        CreateRestrictedToken(
            own.0,
            WRITE_RESTRICTED | DISABLE_MAX_PRIVILEGE,
            0,
            null(),
            0,
            null(),
            u32::try_from(restricting.len()).unwrap_or(0),
            restricting.as_ptr(),
            &raw mut token.0,
        )
    };
    if made == 0 {
        return Err(io::Error::last_os_error());
    }

    // Objects the command creates (its pipes, its named objects) get this
    // DACL: without the sandbox SID in it, the command could not write them.
    let system = Sid::parse("S-1-5-18")?;
    let entries = [user, logon, sandbox.0, system.0].map(|sid| EXPLICIT_ACCESS_W {
        grfAccessPermissions: GENERIC_ALL,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: NO_INHERITANCE,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: sid.cast(),
        },
    });
    let mut dacl: *mut ACL = null_mut();
    // SAFETY: the entries name live SIDs.
    let error = unsafe {
        SetEntriesInAclW(
            u32::try_from(entries.len()).unwrap_or(0),
            entries.as_ptr(),
            null(),
            &raw mut dacl,
        )
    };
    let _dacl = Local(dacl.cast());
    os_result(error)?;
    let default = TOKEN_DEFAULT_DACL { DefaultDacl: dacl };
    // SAFETY: the token is open with full access, and `default` is the struct
    // the class names.
    let set = unsafe {
        SetTokenInformation(
            token.0,
            TokenDefaultDacl,
            (&raw const default).cast(),
            u32::try_from(std::mem::size_of::<TOKEN_DEFAULT_DACL>()).unwrap_or(u32::MAX),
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
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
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
    Ok(job)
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

    /// A folder under home, since the sandbox's temporary folder is writable.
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
            .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script])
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

    #[tokio::test]
    async fn backend_names_the_restricted_token() {
        let ws = folder();
        let backend = super::super::backend(&ws_policy(ws.path()), ws.path())
            .await
            .unwrap();
        assert!(backend.starts_with("restricted token"), "{backend}");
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
        let hooks = ws.path().join(".git").join("hooks");
        std::fs::create_dir_all(&hooks).unwrap();
        std::fs::write(ws.path().join(".git").join("config"), "[core]\n").unwrap();
        let script = format!(
            "Set-Content -LiteralPath '{hook}' evil; \
             Add-Content -LiteralPath '{config}' evil; \
             Rename-Item -LiteralPath '{git}' moved; \
             Set-Content -LiteralPath '{head}' ref",
            hook = hooks.join("pre-commit").display(),
            config = ws.path().join(".git").join("config").display(),
            git = ws.path().join(".git").display(),
            head = ws.path().join(".git").join("HEAD").display(),
        );
        let out = ps(&ws_policy(ws.path()), ws.path(), &script).await;
        assert!(!hooks.join("pre-commit").exists(), "{out:?}");
        let config = std::fs::read_to_string(ws.path().join(".git").join("config")).unwrap();
        assert_eq!(config, "[core]\n", "{out:?}");
        assert!(ws.path().join(".git").is_dir(), "{out:?}");
        // The rest of `.git` stays writable: git itself writes there.
        assert!(ws.path().join(".git").join("HEAD").exists(), "{out:?}");
    }

    #[tokio::test]
    async fn the_exit_code_comes_back() {
        let ws = folder();
        let out = ps(&ws_policy(ws.path()), ws.path(), "exit 7").await;
        assert_eq!(out.status.code(), Some(7), "{out:?}");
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
