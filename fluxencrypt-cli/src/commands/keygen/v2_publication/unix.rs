//! Directory-handle keygen locks preserve filesystem basename aliases and
//! avoid appending a lock path to an otherwise valid near-limit destination.

#[cfg(target_os = "macos")]
use rustix::fs::FileType;
use rustix::fs::{self, AtFlags, Gid, Mode, OFlags, RawMode};
use rustix::io::Errno;
use rustix::process::{getegid, geteuid, getgroups};
use std::fs::File;
use std::io;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::time::Duration;

mod acl_policy;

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
    let parent_mode = parent_stat.st_mode as u32;
    acl_policy::reject_extended_acl(&parent_fd, "output directory")?;
    let (directory_mode, file_mode, _) = desired_modes(parent_mode);
    let parent_group = Gid::from_raw(parent_stat.st_gid as _);
    let can_assign_group =
        geteuid().is_root() || parent_group == getegid() || getgroups()?.contains(&parent_group);
    let group = required_lock_group(parent_mode, can_assign_group, parent_group)?;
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

#[cfg(target_os = "linux")]
fn directory_open_flags() -> OFlags {
    OFlags::PATH
}

#[cfg(target_os = "macos")]
fn directory_open_flags() -> OFlags {
    OFlags::from_bits_retain(libc::O_EXEC as _)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn directory_open_flags() -> OFlags {
    OFlags::RDONLY
}

fn desired_modes(parent_mode: u32) -> (Mode, Mode, bool) {
    let group_access = parent_mode & 0o030 == 0o030;
    let other_access = parent_mode & 0o003 == 0o003;
    // When both classes may publish, the lock directory can have a different
    // GID from the output directory. Listing must be allowed to both classes
    // or neither; otherwise its key basenames leak to the wrong group.
    let directory_read = if group_access && other_access && parent_mode & 0o044 != 0o044 {
        0
    } else {
        parent_mode & 0o044
    };
    let directory = 0o700
        | if group_access {
            0o030 | (directory_read & 0o040)
        } else {
            0
        }
        // Asymmetric group/other access needs a stable inherited group. When
        // both classes may publish, the lock namespace is independent of GID.
        | if group_access != other_access {
            0o2000
        } else {
            0
        }
        | if other_access {
            0o003 | (directory_read & 0o004)
        } else {
            0
        }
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

fn required_lock_group(
    parent_mode: u32,
    can_assign_group: bool,
    parent_group: Gid,
) -> io::Result<Option<Gid>> {
    let group_access = parent_mode & 0o030 == 0o030;
    let other_access = parent_mode & 0o003 == 0o003;
    let asymmetric_access = group_access != other_access;
    let needs_parent_group = asymmetric_access;
    // Asymmetric access needs the parent GID for consistent group-vs-other
    // precedence. ACL-only outside-group publishers are rejected above.
    if asymmetric_access && !can_assign_group {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "shared output directory needs membership in its group for keygen locks",
        ));
    }
    Ok(needs_parent_group.then_some(parent_group))
}

fn open_lock_directory(parent: &OwnedFd, desired: Mode, group: Option<Gid>) -> io::Result<OwnedFd> {
    create_lock_directory(parent, desired)?;
    let directory = open_lock_directory_handle(parent)?;
    acl_policy::reject_extended_acl(&directory, "directory")?;
    repair_lock_directory(parent, &directory, desired, group)?;
    Ok(directory)
}

fn create_lock_directory(parent: &OwnedFd, desired: Mode) -> io::Result<()> {
    match fs::mkdirat(parent, LOCK_DIRECTORY, desired) {
        Ok(()) | Err(Errno::EXIST) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn open_lock_directory_handle(parent: &OwnedFd) -> io::Result<OwnedFd> {
    let open = || {
        fs::openat(
            parent,
            LOCK_DIRECTORY,
            directory_open_flags() | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
    };
    match open() {
        Ok(directory) => Ok(directory),
        Err(Errno::ACCESS | Errno::PERM) => {
            // On macOS O_SEARCH cannot open an owner-created mode-000 directory.
            // Recover its owner access without changing the process-wide umask.
            #[cfg(target_os = "macos")]
            {
                let stat = fs::statat(parent, LOCK_DIRECTORY, AtFlags::SYMLINK_NOFOLLOW)?;
                if stat.st_uid == geteuid().as_raw() {
                    bootstrap_macos_directory(parent)?;
                }
            }
            retry_access(open)
        }
        Err(error) => Err(error.into()),
    }
}

fn repair_lock_directory(
    parent: &OwnedFd,
    directory: &OwnedFd,
    desired: Mode,
    group: Option<Gid>,
) -> io::Result<()> {
    let stat = fs::fstat(directory)?;
    let needs_group = group.is_some_and(|gid| stat.st_gid != gid.as_raw());
    if stat.st_mode as u64 & 0o7777 == desired.as_raw_mode() as u64 && !needs_group {
        return Ok(());
    }
    if stat.st_uid == geteuid().as_raw() {
        let identity = (stat.st_dev as u64, stat.st_ino as u64);
        repair_owned_lock_directory(parent, directory, identity, desired, group)
    } else {
        repair_or_wait(directory, desired, group, "directory")
    }
}

fn repair_owned_lock_directory(
    parent: &OwnedFd,
    directory: &OwnedFd,
    identity: (u64, u64),
    desired: Mode,
    group: Option<Gid>,
) -> io::Result<()> {
    let open = || {
        fs::openat(
            parent,
            LOCK_DIRECTORY,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
    };
    let writable = match open() {
        Ok(writable) => writable,
        Err(Errno::ACCESS | Errno::PERM) => {
            bootstrap_directory_owner_access(parent, directory)?;
            retry_access(open)?
        }
        Err(error) => return Err(error.into()),
    };
    let actual = fs::fstat(&writable)?;
    if (actual.st_dev as u64, actual.st_ino as u64) != identity {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "keygen lock directory changed during permission repair",
        ));
    }
    repair_or_wait(&writable, desired, group, "directory")
}

#[cfg(target_os = "linux")]
fn bootstrap_directory_owner_access(_parent: &OwnedFd, directory: &OwnedFd) -> io::Result<()> {
    // /proc/self/fd resolves this pinned O_PATH handle. A parent entry cannot be
    // swapped to redirect the chmod while a shared output directory is in use.
    let pinned = format!("/proc/self/fd/{}", directory.as_raw_fd());
    fs::chmodat(
        fs::CWD,
        pinned.as_str(),
        Mode::from_raw_mode(0o700),
        AtFlags::empty(),
    )?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn bootstrap_directory_owner_access(parent: &OwnedFd, _directory: &OwnedFd) -> io::Result<()> {
    bootstrap_macos_directory(parent)
}

#[cfg(target_os = "macos")]
fn bootstrap_macos_directory(parent: &OwnedFd) -> io::Result<()> {
    let stat = fs::statat(parent, LOCK_DIRECTORY, AtFlags::SYMLINK_NOFOLLOW)?;
    if FileType::from_raw_mode(stat.st_mode as RawMode) != FileType::Directory
        || stat.st_uid != geteuid().as_raw()
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "keygen lock directory needs owner permission repair",
        ));
    }
    fs::chmodat(
        parent,
        LOCK_DIRECTORY,
        Mode::from_raw_mode(0o700),
        AtFlags::SYMLINK_NOFOLLOW,
    )?;
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn bootstrap_directory_owner_access(_parent: &OwnedFd, _directory: &OwnedFd) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "keygen lock directory needs owner permission repair",
    ))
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
    acl_policy::reject_extended_acl(&file, "file")?;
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
    let required = desired.as_raw_mode() as u64;
    for attempt in 0..100 {
        let stat = fs::fstat(fd)?;
        let needs_group = group.is_some_and(|gid| stat.st_gid != gid.as_raw());
        let current = stat.st_mode as u64 & 0o7777;
        if !needs_group && current == required {
            return Ok(());
        }
        if stat.st_uid == geteuid().as_raw() {
            if needs_group {
                fs::fchown(fd, None, group).map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "cannot set keygen lock {kind} to the output directory group: {error}"
                        ),
                    )
                })?;
            }
            fs::fchmod(fd, desired)?;
            let repaired = fs::fstat(fd)?;
            if repaired.st_mode as u64 & 0o7777 == required
                && group.is_none_or(|gid| repaired.st_gid == gid.as_raw())
            {
                return Ok(());
            }
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("keygen lock {kind} could not preserve its required group and mode"),
            ));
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
    use std::process::Command;

    #[test]
    fn asymmetric_parent_does_not_grant_its_group_write_access() {
        let (directory, file, group_access) = desired_modes(0o713);
        assert!(!group_access);
        assert_eq!(directory.as_raw_mode() as u64, 0o3703);
        assert_eq!(directory.as_raw_mode() as u64 & 0o070, 0);
        assert_eq!(file.as_raw_mode() as u64 & 0o060, 0);
    }

    #[test]
    fn asymmetric_access_needs_parent_group_membership() {
        let parent_group = getegid();
        assert_eq!(
            required_lock_group(0o2770, false, parent_group)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            required_lock_group(0o2770, true, parent_group).unwrap(),
            Some(parent_group)
        );
        assert_eq!(
            required_lock_group(0o2713, false, parent_group)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(
            required_lock_group(0o1777, false, parent_group)
                .unwrap()
                .is_none()
        );
        assert!(
            required_lock_group(0o1777, true, parent_group)
                .unwrap()
                .is_none()
        );
        let (directory, file, _) = desired_modes(0o1777);
        assert_eq!(directory.as_raw_mode() as u64, 0o1777);
        assert_eq!(file.as_raw_mode() as u64, 0o666);
        assert_eq!(
            required_lock_group(0o713, false, parent_group)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn readless_shared_parent_does_not_expose_lock_basenames() {
        let (directory, file, group_access) = desired_modes(0o733);
        assert!(group_access);
        assert_eq!(directory.as_raw_mode() as u64, 0o1733);
        assert_eq!(file.as_raw_mode() as u64, 0o666);

        let output = tempfile::tempdir().unwrap();
        std::fs::set_permissions(output.path(), std::fs::Permissions::from_mode(0o733)).unwrap();
        let public = output.path().join("recipient.pub");
        drop(lock_keygen_basename(&public).unwrap());
        let lock_dir = output.path().join(LOCK_DIRECTORY);
        assert_eq!(
            std::fs::metadata(&lock_dir).unwrap().permissions().mode() & 0o7777,
            0o1733
        );
        assert_eq!(
            std::fs::metadata(lock_dir.join("recipient.pub"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o666
        );
    }

    #[test]
    fn mixed_read_classes_do_not_expose_lock_basenames() {
        for parent_mode in [0o773, 0o737] {
            let (directory, file, group_access) = desired_modes(parent_mode);
            assert!(group_access);
            assert_eq!(directory.as_raw_mode() as u64, 0o1733);
            assert_eq!(file.as_raw_mode() as u64, 0o666);

            let output = tempfile::tempdir().unwrap();
            std::fs::set_permissions(output.path(), std::fs::Permissions::from_mode(parent_mode))
                .unwrap();
            drop(lock_keygen_basename(&output.path().join("recipient.pub")).unwrap());
            let lock_dir = output.path().join(LOCK_DIRECTORY);
            assert_eq!(
                std::fs::metadata(lock_dir).unwrap().permissions().mode() & 0o7777,
                0o1733
            );
        }
    }

    #[test]
    fn owner_recovers_zero_mode_lock_directory_without_changing_umask() {
        let output = tempfile::tempdir().unwrap();
        let lock_dir = output.path().join(LOCK_DIRECTORY);
        std::fs::create_dir(&lock_dir).unwrap();
        std::fs::set_permissions(&lock_dir, std::fs::Permissions::from_mode(0o000)).unwrap();

        drop(lock_keygen_basename(&output.path().join("recipient.pub")).unwrap());
        assert_eq!(
            std::fs::metadata(&lock_dir).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        assert!(lock_dir.join("recipient.pub").is_file());
    }

    #[test]
    fn new_lock_objects_recover_from_umask_0777() {
        let output = tempfile::tempdir().unwrap();
        let public = output.path().join("recipient.pub");
        let child = Command::new("/bin/sh")
            .arg("-c")
            .arg("umask 0777; exec \"$0\" --exact \"$1\" --nocapture")
            .arg(std::env::current_exe().unwrap())
            .arg("commands::keygen::v2_publication::unix::tests::lock_under_inherited_umask")
            .env("FLUXENCRYPT_KEYGEN_UMASK_PUBLIC", &public)
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "child failed: {}",
            String::from_utf8_lossy(&child.stderr)
        );
        let lock_dir = output.path().join(LOCK_DIRECTORY);
        assert_eq!(
            std::fs::metadata(&lock_dir).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(lock_dir.join("recipient.pub"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o600
        );
    }

    #[test]
    fn lock_under_inherited_umask() {
        if let Some(public) = std::env::var_os("FLUXENCRYPT_KEYGEN_UMASK_PUBLIC") {
            let lock = lock_keygen_basename(Path::new(&public));
            // The parent launches this isolated test process with umask 0777.
            // Restore a private but readable mask before the coverage runtime
            // writes its profile on process exit.
            let inherited = rustix::process::umask(Mode::from_raw_mode(0o077));
            assert_eq!(inherited.as_raw_mode() as u32 & 0o777, 0o777);
            drop(lock.unwrap());
        }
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
