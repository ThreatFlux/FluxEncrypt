//! Directory-handle keygen locks preserve filesystem basename aliases and
//! avoid appending a lock path to an otherwise valid near-limit destination.

use rustix::fs::{self, Gid, Mode, OFlags, RawMode};
use rustix::io::Errno;
use rustix::process::geteuid;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::time::Duration;

const LOCK_DIRECTORY: &str = ".fluxencrypt-keygen-locks";

pub(super) fn lock_keygen_basename(public_path: &Path) -> io::Result<File> {
    let name = public_path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing key basename"))?;
    let parent = public_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent_fd = fs::openat(
        fs::CWD,
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let parent_stat = fs::fstat(&parent_fd)?;
    let (directory_mode, file_mode, group_access) = desired_modes(parent_stat.st_mode as u32);
    let directory = open_lock_directory(&parent_fd, &parent_stat, directory_mode, group_access)?;
    let lock = open_lock_file(
        &directory,
        name,
        parent_stat.st_gid as u32,
        file_mode,
        group_access,
    )?;
    lock.lock()?;
    Ok(lock)
}

fn desired_modes(parent_mode: u32) -> (Mode, Mode, bool) {
    let group_access = parent_mode & 0o030 == 0o030;
    let other_access = parent_mode & 0o003 == 0o003;
    let directory = 0o700
        | if group_access || other_access {
            0o070
        } else {
            0
        }
        | if group_access { 0o2000 } else { 0 }
        | if other_access { 0o007 } else { 0 }
        | if group_access || other_access {
            0o1000
        } else {
            0
        };
    let file = 0o600
        | if group_access || other_access {
            0o060
        } else {
            0
        }
        | if other_access { 0o006 } else { 0 };
    (
        Mode::from_raw_mode(directory as RawMode),
        Mode::from_raw_mode(file as RawMode),
        group_access,
    )
}

fn open_lock_directory(
    parent: &OwnedFd,
    parent_stat: &fs::Stat,
    desired: Mode,
    group_access: bool,
) -> io::Result<OwnedFd> {
    match fs::mkdirat(parent, LOCK_DIRECTORY, desired) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(error) => return Err(error.into()),
    }
    let directory = retry_access(|| {
        fs::openat(
            parent,
            LOCK_DIRECTORY,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
    })?;
    let group = group_access.then(|| Gid::from_raw(parent_stat.st_gid as _));
    repair_or_wait(&directory, desired, group, "directory")?;
    Ok(directory)
}

fn open_lock_file(
    directory: &OwnedFd,
    name: &std::ffi::OsStr,
    parent_gid: u32,
    desired: Mode,
    group_access: bool,
) -> io::Result<File> {
    let flags = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = match fs::openat(
        directory,
        name,
        flags | OFlags::CREATE | OFlags::EXCL,
        desired,
    ) {
        Ok(file) => file,
        Err(Errno::EXIST) => retry_access(|| fs::openat(directory, name, flags, Mode::empty()))?,
        Err(error) => return Err(error.into()),
    };
    let stat = fs::fstat(&file)?;
    let file: File = file.into();
    if !file.metadata()?.is_file() || stat.st_nlink != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "keygen lock must be a regular file with one link",
        ));
    }
    let group = group_access.then(|| Gid::from_raw(parent_gid as _));
    repair_or_wait(&file, desired, group, "file")?;
    Ok(file)
}

fn retry_access<T>(mut action: impl FnMut() -> rustix::io::Result<T>) -> io::Result<T> {
    for attempt in 0..100 {
        match action() {
            Ok(value) => return Ok(value),
            Err(Errno::ACCESS | Errno::PERM) if attempt < 99 => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => return Err(error.into()),
        }
    }
    unreachable!()
}

fn repair_or_wait<Fd: AsFd>(
    fd: &Fd,
    desired: Mode,
    group: Option<Gid>,
    kind: &'static str,
) -> io::Result<()> {
    let required = desired.as_raw_mode() as u32;
    for attempt in 0..100 {
        let stat = fs::fstat(fd)?;
        let needs_group = group.is_some_and(|gid| stat.st_gid != gid.as_raw());
        let current = stat.st_mode as u32 & 0o7777;
        if !needs_group && current & required == required {
            return Ok(());
        }
        if stat.st_uid == geteuid().as_raw() {
            if needs_group {
                fs::fchown(fd, None, group)?;
            }
            let current = fs::fstat(fd)?.st_mode as u32 & 0o7777;
            fs::fchmod(fd, Mode::from_raw_mode((current | required) as RawMode))?;
            return Ok(());
        }
        if attempt < 99 {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("keygen lock {kind} needs owner permission repair"),
    ))
}
