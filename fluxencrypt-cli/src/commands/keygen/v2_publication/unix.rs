//! Directory-handle keygen locks preserve filesystem basename aliases and
//! avoid appending a lock path to an otherwise valid near-limit destination.

use rustix::fs::{self, Gid, Mode, OFlags, RawMode};
use rustix::io::Errno;
use rustix::process::{getegid, geteuid, getgroups};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::time::Duration;

// The earlier unpublished head used a non-shareable directory under umask 022.
const LOCK_DIRECTORY: &str = ".fluxencrypt-keygen-locks-v2";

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
        parent_open_flags() | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let parent_stat = fs::fstat(&parent_fd)?;
    let (directory_mode, file_mode, group_access) = desired_modes(parent_stat.st_mode as u32);
    let parent_group = Gid::from_raw(parent_stat.st_gid as _);
    let can_assign_group =
        geteuid().is_root() || parent_group == getegid() || getgroups()?.contains(&parent_group);
    let other_access = parent_stat.st_mode as u32 & 0o003 == 0o003;
    if group_access && !can_assign_group && !other_access {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cannot preserve the output directory group for keygen locks",
        ));
    }
    let group = (group_access && can_assign_group).then_some(parent_group);
    let directory = open_lock_directory(&parent_fd, directory_mode, group)?;
    let lock = open_lock_file(&directory, name, file_mode, group)?;
    lock.lock()?;
    Ok(lock)
}

#[cfg(target_os = "linux")]
fn parent_open_flags() -> OFlags {
    OFlags::PATH
}

#[cfg(target_os = "macos")]
fn parent_open_flags() -> OFlags {
    OFlags::from_bits_retain(libc::O_EXEC as _)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn parent_open_flags() -> OFlags {
    OFlags::RDONLY
}

fn desired_modes(parent_mode: u32) -> (Mode, Mode, bool) {
    let group_access = parent_mode & 0o030 == 0o030;
    let other_access = parent_mode & 0o003 == 0o003;
    let directory = 0o700
        | if group_access { 0o070 } else { 0 }
        | if group_access { 0o2000 } else { 0 }
        | if other_access { 0o007 } else { 0 }
        | if group_access || other_access {
            0o1000
        } else {
            0
        };
    let file = 0o600 | if group_access { 0o060 } else { 0 } | if other_access { 0o006 } else { 0 };
    (
        Mode::from_raw_mode(directory as RawMode),
        Mode::from_raw_mode(file as RawMode),
        group_access,
    )
}

fn open_lock_directory(parent: &OwnedFd, desired: Mode, group: Option<Gid>) -> io::Result<OwnedFd> {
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
    repair_or_wait(&directory, desired, group, "directory")?;
    Ok(directory)
}

fn open_lock_file(
    directory: &OwnedFd,
    name: &std::ffi::OsStr,
    desired: Mode,
    group: Option<Gid>,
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
        if !needs_group && current == required {
            return Ok(());
        }
        if stat.st_uid == geteuid().as_raw() {
            if needs_group {
                fs::fchown(fd, None, group)?;
            }
            fs::fchmod(fd, desired)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn asymmetric_parent_does_not_grant_its_group_write_access() {
        let (directory, file, group_access) = desired_modes(0o713);
        assert!(!group_access);
        assert_eq!(directory.as_raw_mode() as u32 & 0o070, 0);
        assert_eq!(file.as_raw_mode() as u32 & 0o060, 0);
    }

    #[test]
    fn owner_repairs_overpermissive_lock_objects() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let public = directory.path().join("recipient.pub");
        drop(lock_keygen_basename(&public).unwrap());
        let lock_dir = directory.path().join(LOCK_DIRECTORY);
        let lock_file = lock_dir.join("recipient.pub");
        std::fs::set_permissions(&lock_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        std::fs::set_permissions(&lock_file, std::fs::Permissions::from_mode(0o666)).unwrap();

        drop(lock_keygen_basename(&public).unwrap());
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(&lock_dir), 0o700);
        assert_eq!(mode(&lock_file), 0o600);
    }

    #[test]
    fn obsolete_lock_directory_is_left_untouched() {
        let directory = tempfile::tempdir().unwrap();
        let old = directory.path().join(".fluxencrypt-keygen-locks");
        std::fs::create_dir(&old).unwrap();
        std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o2755)).unwrap();
        let public = directory.path().join("recipient.pub");
        drop(lock_keygen_basename(&public).unwrap());
        assert_eq!(
            std::fs::metadata(&old).unwrap().permissions().mode() & 0o7777,
            0o2755
        );
        assert!(directory.path().join(LOCK_DIRECTORY).is_dir());
    }
}
