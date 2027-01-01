//! Which file a path leads to, to protect files from being replaced by an output.

use crate::error::{FluxError, Result};
use std::collections::HashSet;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

/// Check whether writing to `output` would replace `file`
///
/// This follows links and `..`, also through folders that do not exist yet, and
/// recognises hard links on Unix and Windows. Neither file has to be readable.
///
/// # Errors
/// Returns an error if a path cannot be resolved, or if `output` exists and it is
/// not possible to tell whether both are the same file.
pub fn would_replace(output: &Path, file: &Path) -> Result<bool> {
    let [output, file] = [resolve_file(output)?.path, resolve_file(file)?.path];
    let identity = file_identity(&file);
    if is_missing(&identity) {
        return Ok(false);
    }
    if path_key(&output) == path_key(&file) {
        return Ok(true);
    }
    let Some(output) = file_identity(&output)? else {
        return Ok(false);
    };
    Ok(identity?.is_some_and(|file| file == output))
}

/// Refuse an output that would replace the input before all of it was read
pub(super) fn check_not_input(output: &Path, input: &Path) -> Result<()> {
    if would_replace(output, input)? {
        return Err(FluxError::invalid_input(format!(
            "Output path would replace the input: {}",
            output.display()
        )));
    }
    Ok(())
}

#[cfg(windows)]
type FileIdentity = same_file::Handle;
#[cfg(not(windows))]
type FileIdentity = (u64, u64);

/// The inputs of a batch, the other files it has to keep, and the outputs planned so far
pub(super) struct FilesInUse {
    paths: HashSet<PathBuf>,
    identities: HashSet<FileIdentity>,
    /// A file that could not be examined, with the reason
    unknown: Option<(PathBuf, std::io::Error)>,
}

impl FilesInUse {
    /// Reserve the inputs, also those that do not exist, because no output may
    /// become one. Of the other files, only an existing one can be replaced.
    pub(super) fn new<P: AsRef<Path>>(inputs: &[P], other_files: &[P]) -> Result<Self> {
        let mut in_use = Self {
            paths: HashSet::new(),
            identities: HashSet::new(),
            unknown: None,
        };
        let inputs = inputs.iter().map(|file| (file, true));
        let other_files = other_files.iter().map(|file| (file, false));
        for (file, is_input) in inputs.chain(other_files) {
            let path = resolve_file(file.as_ref())?.path;
            let identity = file_identity(&path);
            if !is_input && is_missing(&identity) {
                continue;
            }
            in_use.paths.insert(path_key(&path));
            match identity {
                Ok(identity) => in_use.identities.extend(identity),
                Err(error) => in_use.unknown = Some((path, error)),
            }
        }
        Ok(in_use)
    }

    /// Add an output, unless it would replace one of the files
    pub(super) fn add_output(&mut self, output: &Path) -> Result<()> {
        let output_name = output.display();
        let resolved = resolve_file(output)?;
        if resolved.dangling_link {
            return Err(FluxError::invalid_input(format!(
                "Output path uses a link to a file or folder that does not exist: {output_name}"
            )));
        }
        let is_new_path = self.paths.insert(path_key(&resolved.path));
        let identity = file_identity(&resolved.path)?;
        if let (Some(_), Some((file, error))) = (&identity, &self.unknown) {
            return Err(FluxError::invalid_input(format!(
                "Cannot tell whether {output_name} would replace {}: {error}",
                file.display()
            )));
        }
        let is_new_file = identity.is_none_or(|identity| self.identities.insert(identity));
        if !(is_new_path && is_new_file) {
            return Err(FluxError::invalid_input(format!(
                "Output path overlaps an input or another output: {output_name}"
            )));
        }
        Ok(())
    }
}

/// Where a path leads, for all spellings of a file, which need not exist yet
struct ResolvedPath {
    path: PathBuf,
    /// The path goes through a link whose target does not exist. An
    /// operation may create it, and then the link leads to `path`.
    dangling_link: bool,
}

/// Follow links and `..`. A missing folder counts as an ordinary one, because an
/// operation may create it.
fn resolve_file(path: &Path) -> std::io::Result<ResolvedPath> {
    const MAX_LINKS: usize = 40;

    fn parts(path: &Path) -> impl Iterator<Item = PathBuf> {
        path.components().rev().map(|part| part.as_os_str().into())
    }

    let mut resolved = PathBuf::new();
    let mut links = 0;
    let mut rest: Vec<_> = parts(&std::path::absolute(path)?).collect();
    while let Some(part) = rest.pop() {
        match part.components().next() {
            Some(Component::ParentDir) => {
                resolved.pop();
                continue;
            }
            Some(Component::CurDir) | None => continue,
            Some(_) => resolved.push(part),
        }
        if let Ok(existing) = std::fs::canonicalize(&resolved) {
            resolved = existing;
        } else if let Ok(target) = std::fs::read_link(&resolved) {
            links += 1;
            if links <= MAX_LINKS {
                resolved.pop();
                rest.extend(parts(&target));
            }
        }
    }
    Ok(ResolvedPath {
        path: resolved,
        dangling_link: links > 0,
    })
}

/// What to compare for a resolved path, because these systems usually treat names
/// that differ only by case as one file.
fn path_key(resolved: &Path) -> PathBuf {
    if cfg!(any(windows, target_os = "macos")) {
        resolved.to_string_lossy().to_lowercase().into()
    } else {
        resolved.to_path_buf()
    }
}

/// What all names of an existing file share, so that hard links are recognised, or
/// `None` if there is no such file. It needs no permission to read the file.
#[cfg(unix)]
fn file_identity(path: &Path) -> std::io::Result<Option<FileIdentity>> {
    use std::os::unix::fs::MetadataExt;
    let metadata = existing(std::fs::metadata(path))?;
    Ok(metadata.map(|metadata| (metadata.dev(), metadata.ino())))
}

#[cfg(windows)]
fn file_identity(path: &Path) -> std::io::Result<Option<FileIdentity>> {
    use std::os::windows::fs::OpenOptionsExt;
    // Without it, Windows does not open a directory
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    let file = std::fs::OpenOptions::new()
        .access_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path);
    existing(file)?
        .map(same_file::Handle::from_file)
        .transpose()
}

#[cfg(not(any(unix, windows)))]
fn file_identity(_path: &Path) -> std::io::Result<Option<FileIdentity>> {
    Ok(None)
}

/// Whether there is no such file, on a system that can tell
fn is_missing(identity: &std::io::Result<Option<FileIdentity>>) -> bool {
    cfg!(any(unix, windows)) && matches!(identity, Ok(None))
}

#[cfg(any(unix, windows))]
fn existing<T>(result: std::io::Result<T>) -> std::io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_would_replace_recognises_all_names_of_a_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = |name: &str| directory.path().join(name);
        fs::create_dir(path("folder")).unwrap();
        fs::write(path("folder/file"), "content").unwrap();
        fs::write(path("other"), "content").unwrap();
        fs::hard_link(path("folder/file"), path("hard")).unwrap();
        let mut names = vec![
            "folder/file",
            "folder/./../folder/file",
            "new/../hard",
            "hard",
        ];
        #[cfg(unix)]
        for (target, link) in [
            ("folder", "link"),
            ("folder/file", "soft"),
            ("new/../hard", "dangling"),
        ] {
            std::os::unix::fs::symlink(target, path(link)).unwrap();
        }
        if cfg!(unix) {
            names.extend(["link/file", "soft", "dangling"]);
        }
        for output in &names {
            for file in &names {
                assert!(would_replace(&path(output), &path(file)).unwrap());
            }
            assert!(!would_replace(&path(output), &path("other")).unwrap());
            assert!(!would_replace(&path(output), &path("missing")).unwrap());
            assert!(!would_replace(&path("missing"), &path(output)).unwrap());
        }
        // There is nothing to replace yet
        assert!(!would_replace(&path("missing"), &path("new/../missing")).unwrap());
    }

    #[test]
    fn test_streaming_refuses_its_input_as_output() {
        let directory = tempfile::tempdir().unwrap();
        let [file, link] = ["file", "link"].map(|name| directory.path().join(name));
        fs::write(&file, "content").unwrap();
        fs::hard_link(&file, &link).unwrap();
        let keys = crate::keys::KeyPair::generate(2048).unwrap();
        let cipher = crate::stream::FileStreamCipher::default();
        for output in [&file, &link] {
            cipher
                .encrypt_file(&file, output, keys.public_key(), None)
                .unwrap_err();
            cipher
                .decrypt_file(&file, output, keys.private_key(), None)
                .unwrap_err();
            assert_eq!(fs::read(&file).unwrap(), b"content");
        }
    }
}
