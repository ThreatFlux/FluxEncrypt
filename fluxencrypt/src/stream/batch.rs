//! Batch processing functionality for multiple files and operations.
//!
//! This module provides utilities for processing multiple files in parallel
//! using Rayon for improved performance when dealing with large numbers of
//! files or operations.

use crate::config::Config;
use crate::error::{FluxError, Result};
use crate::keys::{PrivateKey, PublicKey};
use crate::stream::{FileStreamCipher, cipher::ProgressCallback};
use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
#[cfg(feature = "parallel")]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Type alias for batch operation results
type BatchOperationResult = Result<(usize, u64, Vec<(PathBuf, String)>)>;

/// Batch processor for multiple file operations
#[derive(Debug)]
pub struct BatchProcessor {
    cipher: FileStreamCipher,
    parallel: bool,
}

/// Result of a batch operation
#[derive(Debug)]
pub struct BatchResult {
    /// Total number of files processed successfully
    pub processed_count: usize,
    /// Total number of bytes processed
    pub total_bytes: u64,
    /// Files that failed to process
    pub failed_files: Vec<(PathBuf, String)>,
    /// Processing duration
    pub duration: std::time::Duration,
}

/// Configuration for batch operations
#[derive(Debug, Clone)]
pub struct BatchConfig {
    /// Whether to continue processing on error
    pub continue_on_error: bool,
    /// Maximum number of parallel operations; zero counts as one, and `None` leaves
    /// it to the Rayon thread pool, whose size is a limit too
    pub max_parallel: Option<usize>,
    /// File name pattern for output files
    pub output_pattern: Option<String>,
    /// Whether to preserve directory structure
    pub preserve_structure: bool,
}

impl Default for BatchConfig {
    fn default() -> Self {
        Self {
            continue_on_error: true,
            max_parallel: None, // Use default Rayon thread pool
            output_pattern: None,
            preserve_structure: true,
        }
    }
}

/// Add the paths to an error, which names no file on its own. The few kinds that
/// wrap another library's error cannot take them, so the log names the file.
fn name_failed_file(mut error: FluxError, input: &Path, output: &Path) -> FluxError {
    let paths = format!("{} -> {}", input.display(), output.display());
    match &mut error {
        FluxError::IoError { source } => {
            *source = std::io::Error::new(source.kind(), format!("{paths}: {source}"));
        }
        FluxError::CryptoError { message }
        | FluxError::KeyError { message }
        | FluxError::InvalidInput { message }
        | FluxError::ConfigError { message }
        | FluxError::RingError { message }
        | FluxError::StreamError { message }
        | FluxError::MemoryError { message } => *message = format!("{paths}: {message}"),
        other => log::error!("Failed to process {paths}: {other}"),
    }
    error
}

/// Where a path leads, for all spellings of a file, which need not exist yet
struct ResolvedPath {
    path: PathBuf,
    /// The path goes through a link whose target does not exist. The batch may
    /// create it, and then the link leads to `path`.
    dangling_link: bool,
}

/// Follow links and `..`. A missing folder counts as an ordinary one, because the
/// batch may create it.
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

/// What all names of an existing file share, so that hard links are recognised.
#[cfg(unix)]
fn file_identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::metadata(path).ok()?;
    Some((metadata.dev(), metadata.ino()))
}

#[cfg(windows)]
fn file_identity(path: &Path) -> Option<same_file::Handle> {
    same_file::Handle::from_path(path).ok()
}

#[cfg(not(any(unix, windows)))]
fn file_identity(_path: &Path) -> Option<(u64, u64)> {
    None
}

impl BatchProcessor {
    /// Create a new batch processor
    pub fn new(config: Config) -> Self {
        Self {
            cipher: FileStreamCipher::new(config),
            parallel: true,
        }
    }

    /// Create a batch processor without parallel processing
    pub fn sequential(config: Config) -> Self {
        Self {
            cipher: FileStreamCipher::new(config),
            parallel: false,
        }
    }

    /// Encrypt multiple files in batch
    ///
    /// # Arguments
    /// * `input_files` - List of input file paths
    /// * `output_dir` - Directory to write encrypted files to
    /// * `public_key` - The public key to encrypt with
    /// * `batch_config` - Batch processing configuration
    /// * `progress` - Optional progress callback
    ///
    /// # Returns
    /// Batch processing results
    ///
    /// # Errors
    /// Returns an error before writing anything if two outputs share a path or an
    /// output would replace an input, even when `continue_on_error` is set.
    pub fn encrypt_files<P: AsRef<Path>>(
        &self,
        input_files: &[P],
        output_dir: P,
        public_key: &PublicKey,
        batch_config: &BatchConfig,
        progress: Option<ProgressCallback>,
    ) -> Result<BatchResult> {
        let start_time = std::time::Instant::now();
        let output_dir = output_dir.as_ref();

        // Prepare file pairs before anything is written
        let file_pairs = self.plan_file_pairs(input_files, &[], output_dir, batch_config)?;

        // Create output directory
        std::fs::create_dir_all(output_dir)?;

        // Process files
        let result = if self.parallel {
            self.encrypt_files_parallel(&file_pairs, public_key, batch_config, progress)
        } else {
            self.encrypt_files_sequential(&file_pairs, public_key, batch_config, progress)
        }?;

        Ok(BatchResult {
            processed_count: result.0,
            total_bytes: result.1,
            failed_files: result.2,
            duration: start_time.elapsed(),
        })
    }

    /// Decrypt multiple files in batch
    ///
    /// # Arguments
    /// * `input_files` - List of encrypted input file paths
    /// * `output_dir` - Directory to write decrypted files to
    /// * `private_key` - The private key to decrypt with
    /// * `batch_config` - Batch processing configuration
    /// * `progress` - Optional progress callback
    ///
    /// # Returns
    /// Batch processing results
    ///
    /// # Errors
    /// Returns an error before writing anything if two outputs share a path or an
    /// output would replace an input, even when `continue_on_error` is set.
    pub fn decrypt_files<P: AsRef<Path>>(
        &self,
        input_files: &[P],
        output_dir: P,
        private_key: &PrivateKey,
        batch_config: &BatchConfig,
        progress: Option<ProgressCallback>,
    ) -> Result<BatchResult> {
        let start_time = std::time::Instant::now();
        let output_dir = output_dir.as_ref();

        // Prepare file pairs before anything is written
        let file_pairs = self.plan_file_pairs(input_files, &[], output_dir, batch_config)?;

        // Create output directory
        std::fs::create_dir_all(output_dir)?;

        // Process files
        let result = if self.parallel {
            self.decrypt_files_parallel(&file_pairs, private_key, batch_config, progress)
        } else {
            self.decrypt_files_sequential(&file_pairs, private_key, batch_config, progress)
        }?;

        Ok(BatchResult {
            processed_count: result.0,
            total_bytes: result.1,
            failed_files: result.2,
            duration: start_time.elapsed(),
        })
    }

    /// Find files in a directory matching a pattern
    pub fn find_files<P: AsRef<Path>>(
        &self,
        directory: P,
        pattern: Option<&str>,
        recursive: bool,
    ) -> Result<Vec<PathBuf>> {
        let directory = directory.as_ref();

        if !directory.is_dir() {
            return Err(FluxError::invalid_input(format!(
                "Not a directory: {}",
                directory.display()
            )));
        }

        let mut files = Vec::new();
        Self::find_files_recursive(directory, pattern, recursive, &mut files)?;

        Ok(files)
    }

    /// Run `process` on every file pair in parallel; `operation` names it in the log
    #[cfg(feature = "parallel")]
    fn process_parallel(
        file_pairs: &[(PathBuf, PathBuf)],
        batch_config: &BatchConfig,
        progress: Option<ProgressCallback>,
        operation: &str,
        process: impl Fn(&Path, &Path) -> Result<u64> + Sync,
    ) -> BatchOperationResult {
        use rayon::prelude::*;

        let finished = AtomicU64::new(0);
        let stopped = AtomicBool::new(false);
        let process_all = || -> Vec<_> {
            file_pairs
                .par_iter()
                .map(|(input_path, output_path)| {
                    if stopped.load(Ordering::Relaxed) {
                        return None;
                    }
                    let result = process(input_path, output_path);
                    match &result {
                        Ok(_) => {
                            let current = finished.fetch_add(1, Ordering::Relaxed) + 1;
                            if let Some(callback) = &progress {
                                callback(current, file_pairs.len() as u64);
                            }
                        }
                        Err(e) if batch_config.continue_on_error => {
                            log::warn!("Failed to {operation} {}: {e}", input_path.display());
                        }
                        // Files that have started still finish
                        Err(_) => stopped.store(true, Ordering::Relaxed),
                    }
                    Some(result)
                })
                .collect()
        };
        // A pool of its own keeps the batch to a limit below the current one
        let results = match batch_config.max_parallel {
            Some(limit) if limit < rayon::current_num_threads() => rayon::ThreadPoolBuilder::new()
                .num_threads(limit.max(1))
                .build()
                .map_err(|e| {
                    FluxError::config(format!("Cannot start {limit} parallel workers: {e}"))
                })?
                .install(process_all),
            _ => process_all(),
        };
        Self::summarize(file_pairs, results, batch_config.continue_on_error)
    }

    /// Add up the results, or return the first error unless the batch continues. Files
    /// without a result were not started, because another one failed.
    #[cfg(feature = "parallel")]
    fn summarize(
        file_pairs: &[(PathBuf, PathBuf)],
        results: Vec<Option<Result<u64>>>,
        continue_on_error: bool,
    ) -> BatchOperationResult {
        let mut processed_count = 0;
        let mut total_bytes = 0;
        let mut failed_files = Vec::new();
        for ((input_path, output_path), result) in file_pairs.iter().zip(results) {
            match result {
                None => {}
                Some(Ok(bytes)) => {
                    processed_count += 1;
                    total_bytes += bytes;
                }
                Some(Err(e)) if continue_on_error => {
                    failed_files.push((input_path.clone(), e.to_string()));
                }
                Some(Err(e)) => return Err(name_failed_file(e, input_path, output_path)),
            }
        }
        Ok((processed_count, total_bytes, failed_files))
    }

    /// Encrypt files parallel implementation
    #[cfg(feature = "parallel")]
    fn encrypt_files_parallel(
        &self,
        file_pairs: &[(PathBuf, PathBuf)],
        public_key: &PublicKey,
        batch_config: &BatchConfig,
        progress: Option<ProgressCallback>,
    ) -> BatchOperationResult {
        Self::process_parallel(
            file_pairs,
            batch_config,
            progress,
            "encrypt",
            |input, output| self.cipher.encrypt_file(input, output, public_key, None),
        )
    }

    /// Encrypt files sequential implementation (fallback when parallel feature is disabled)
    #[cfg(not(feature = "parallel"))]
    fn encrypt_files_parallel(
        &self,
        file_pairs: &[(PathBuf, PathBuf)],
        public_key: &PublicKey,
        batch_config: &BatchConfig,
        progress: Option<ProgressCallback>,
    ) -> BatchOperationResult {
        self.encrypt_files_sequential(file_pairs, public_key, batch_config, progress)
    }

    /// Encrypt files sequentially
    fn encrypt_files_sequential(
        &self,
        file_pairs: &[(PathBuf, PathBuf)],
        public_key: &PublicKey,
        batch_config: &BatchConfig,
        progress: Option<ProgressCallback>,
    ) -> BatchOperationResult {
        let mut processed_count = 0;
        let mut total_bytes = 0u64;
        let mut failed_files = Vec::new();

        for (i, (input_path, output_path)) in file_pairs.iter().enumerate() {
            match self
                .cipher
                .encrypt_file(input_path, output_path, public_key, None)
            {
                Ok(bytes) => {
                    processed_count += 1;
                    total_bytes += bytes;
                }
                Err(e) => {
                    if !batch_config.continue_on_error {
                        return Err(name_failed_file(e, input_path, output_path));
                    }
                    failed_files.push((input_path.clone(), e.to_string()));
                    log::warn!("Failed to encrypt {}: {}", input_path.display(), e);
                }
            }

            // Call progress callback if provided
            if let Some(ref callback) = progress {
                callback((i + 1) as u64, file_pairs.len() as u64);
            }
        }

        Ok((processed_count, total_bytes, failed_files))
    }

    /// Decrypt files (parallel and sequential implementations similar to encrypt)
    #[cfg(feature = "parallel")]
    fn decrypt_files_parallel(
        &self,
        file_pairs: &[(PathBuf, PathBuf)],
        private_key: &PrivateKey,
        batch_config: &BatchConfig,
        progress: Option<ProgressCallback>,
    ) -> BatchOperationResult {
        Self::process_parallel(
            file_pairs,
            batch_config,
            progress,
            "decrypt",
            |input, output| self.cipher.decrypt_file(input, output, private_key, None),
        )
    }

    #[cfg(not(feature = "parallel"))]
    fn decrypt_files_parallel(
        &self,
        file_pairs: &[(PathBuf, PathBuf)],
        private_key: &PrivateKey,
        batch_config: &BatchConfig,
        progress: Option<ProgressCallback>,
    ) -> BatchOperationResult {
        self.decrypt_files_sequential(file_pairs, private_key, batch_config, progress)
    }

    fn decrypt_files_sequential(
        &self,
        file_pairs: &[(PathBuf, PathBuf)],
        private_key: &PrivateKey,
        batch_config: &BatchConfig,
        progress: Option<ProgressCallback>,
    ) -> BatchOperationResult {
        let mut processed_count = 0;
        let mut total_bytes = 0u64;
        let mut failed_files = Vec::new();

        for (i, (input_path, output_path)) in file_pairs.iter().enumerate() {
            match self
                .cipher
                .decrypt_file(input_path, output_path, private_key, None)
            {
                Ok(bytes) => {
                    processed_count += 1;
                    total_bytes += bytes;
                }
                Err(e) => {
                    if !batch_config.continue_on_error {
                        return Err(name_failed_file(e, input_path, output_path));
                    }
                    failed_files.push((input_path.clone(), e.to_string()));
                    log::warn!("Failed to decrypt {}: {}", input_path.display(), e);
                }
            }

            // Call progress callback if provided
            if let Some(ref callback) = progress {
                callback((i + 1) as u64, file_pairs.len() as u64);
            }
        }

        Ok((processed_count, total_bytes, failed_files))
    }

    /// Check that no output of a batch would replace an input, one of
    /// `other_files` or another output
    ///
    /// [`encrypt_files`](Self::encrypt_files) and
    /// [`decrypt_files`](Self::decrypt_files) do this for the files they are given.
    /// Call it first if the batch leaves out `other_files` that have to survive.
    ///
    /// # Errors
    /// Returns an error that names the first output that overlaps another file, or
    /// whose path uses a link to a file or folder that does not exist.
    pub fn check_outputs<P: AsRef<Path>>(
        &self,
        input_files: &[P],
        other_files: &[P],
        output_dir: P,
        batch_config: &BatchConfig,
    ) -> Result<()> {
        self.plan_file_pairs(input_files, other_files, output_dir.as_ref(), batch_config)
            .map(drop)
    }

    /// Pair each input with its output, refusing a batch in which one file would
    /// replace another or one of `other_files`.
    fn plan_file_pairs<P: AsRef<Path>>(
        &self,
        input_files: &[P],
        other_files: &[P],
        output_dir: &Path,
        batch_config: &BatchConfig,
    ) -> Result<Vec<(PathBuf, PathBuf)>> {
        let sources = input_files
            .iter()
            .chain(other_files)
            .map(|source| Ok(resolve_file(source.as_ref())?.path))
            .collect::<std::io::Result<Vec<_>>>()?;
        let mut used: HashSet<_> = sources.iter().map(|source| path_key(source)).collect();
        let mut identities: HashSet<_> = sources
            .iter()
            .filter_map(|source| file_identity(source))
            .collect();
        let mut file_pairs = Vec::with_capacity(input_files.len());
        for input in input_files {
            let input_path = input.as_ref();
            let output_path = self.build_output_path(input_path, output_dir, batch_config);
            let resolved = resolve_file(&output_path)?;
            if resolved.dangling_link {
                return Err(FluxError::invalid_input(format!(
                    "Output path uses a link to a file or folder that does not exist: {}",
                    output_path.display()
                )));
            }
            let is_new_path = used.insert(path_key(&resolved.path));
            let is_new_file =
                file_identity(&resolved.path).is_none_or(|identity| identities.insert(identity));
            if !(is_new_path && is_new_file) {
                return Err(FluxError::invalid_input(format!(
                    "Output path overlaps an input or another output: {}",
                    output_path.display()
                )));
            }
            file_pairs.push((input_path.to_path_buf(), output_path));
        }
        Ok(file_pairs)
    }

    /// Build output path for a file
    fn build_output_path(
        &self,
        input_path: &Path,
        output_dir: &Path,
        batch_config: &BatchConfig,
    ) -> PathBuf {
        let file_name = input_path.file_name().unwrap().to_string_lossy();

        let output_name = if let Some(pattern) = &batch_config.output_pattern {
            pattern.replace("{name}", &file_name)
        } else {
            format!("{}.enc", file_name)
        };

        if batch_config.preserve_structure {
            if let Some(parent) = input_path.parent() {
                let safe_parent: PathBuf = parent
                    .components()
                    .filter_map(|component| match component {
                        Component::Normal(part) => Some(part),
                        _ => None,
                    })
                    .collect();

                output_dir.join(safe_parent).join(output_name)
            } else {
                output_dir.join(output_name)
            }
        } else {
            output_dir.join(output_name)
        }
    }

    /// Recursive file finding implementation
    fn find_files_recursive(
        directory: &Path,
        pattern: Option<&str>,
        recursive: bool,
        files: &mut Vec<PathBuf>,
    ) -> Result<()> {
        for entry in std::fs::read_dir(directory)? {
            let entry = entry?;
            let path = entry.path();

            Self::process_directory_entry(&path, pattern, recursive, files)?;
        }

        Ok(())
    }

    /// Process a single directory entry
    fn process_directory_entry(
        path: &Path,
        pattern: Option<&str>,
        recursive: bool,
        files: &mut Vec<PathBuf>,
    ) -> Result<()> {
        if path.is_file() {
            Self::process_file_entry(path, pattern, files);
        } else if path.is_dir() && recursive {
            Self::find_files_recursive(path, pattern, recursive, files)?;
        }
        Ok(())
    }

    /// Process a file entry and add to results if it matches pattern
    fn process_file_entry(path: &Path, pattern: Option<&str>, files: &mut Vec<PathBuf>) {
        if Self::file_matches_pattern(path, pattern) {
            files.push(path.to_path_buf());
        }
    }

    /// Check if a file matches the given pattern
    fn file_matches_pattern(path: &Path, pattern: Option<&str>) -> bool {
        match pattern {
            Some(pattern) => path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.contains(pattern)),
            None => true,
        }
    }
}

impl Default for BatchProcessor {
    fn default() -> Self {
        Self::new(Config::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_batch_processor_creation() {
        let processor = BatchProcessor::default();
        assert!(processor.parallel);

        let processor = BatchProcessor::sequential(Config::default());
        assert!(!processor.parallel);
    }

    #[test]
    fn test_a_batch_that_stops_names_the_failed_file() {
        let directory = tempdir().unwrap();
        let missing = directory.path().join("missing.txt");
        let keys = crate::keys::KeyPair::generate(2048).unwrap();
        let config = BatchConfig {
            continue_on_error: false,
            ..BatchConfig::default()
        };

        for processor in [
            BatchProcessor::sequential(Config::default()),
            BatchProcessor::default(),
        ] {
            let files = vec![missing.clone()];
            let output = directory.path().join("out");
            let errors = [
                processor.encrypt_files(&files, output.clone(), keys.public_key(), &config, None),
                processor.decrypt_files(&files, output, keys.private_key(), &config, None),
            ];
            for error in errors {
                let error = error.unwrap_err().to_string();
                assert!(error.contains("missing.txt"), "{error}");
            }
        }
    }

    #[test]
    fn test_a_corrupt_file_is_named_in_the_error() {
        let directory = tempdir().unwrap();
        let corrupt = directory.path().join("corrupt.enc");
        std::fs::write(&corrupt, [0; 64]).unwrap();
        let keys = crate::keys::KeyPair::generate(2048).unwrap();
        let config = BatchConfig {
            continue_on_error: false,
            ..BatchConfig::default()
        };
        let output = directory.path().join("out");
        let error = BatchProcessor::default()
            .decrypt_files(&[corrupt], output, keys.private_key(), &config, None)
            .unwrap_err();
        assert!(!matches!(error, FluxError::IoError { .. }), "{error}");
        assert!(error.to_string().contains("corrupt.enc"), "{error}");
    }

    /// Assert that both directions refuse the batch and leave `untouched` alone.
    fn assert_batch_refused(
        files: &[PathBuf],
        output: &Path,
        config: &BatchConfig,
        untouched: &Path,
    ) {
        let keys = crate::keys::KeyPair::generate(2048).unwrap();
        for processor in [
            BatchProcessor::sequential(Config::default()),
            BatchProcessor::default(),
        ] {
            let output = output.to_path_buf();
            let results = [
                processor.encrypt_files(files, output.clone(), keys.public_key(), config, None),
                processor.decrypt_files(files, output, keys.private_key(), config, None),
            ];
            for result in results {
                let error = result.unwrap_err().to_string();
                assert!(error.contains("report"), "{error}");
                assert_eq!(std::fs::read(untouched).unwrap(), b"first");
            }
        }
    }

    #[test]
    fn test_colliding_outputs_are_refused_before_anything_is_written() {
        let directory = tempdir().unwrap();
        let output = directory.path().join("out");
        let mut files = Vec::new();
        for (parent, content) in [("a", "first"), ("b", "second")] {
            std::fs::create_dir(directory.path().join(parent)).unwrap();
            files.push(directory.path().join(parent).join("report"));
            std::fs::write(files.last().unwrap(), content).unwrap();
        }
        let config = BatchConfig {
            preserve_structure: false,
            ..BatchConfig::default()
        };

        assert_batch_refused(&files, &output, &config, &files[0]);
        assert!(!output.exists());
    }

    #[test]
    fn test_outputs_that_replace_an_input_are_refused() {
        let directory = tempdir().unwrap();
        let input = directory.path().join("report");
        std::fs::write(&input, b"first").unwrap();
        let config = BatchConfig {
            output_pattern: Some("{name}".to_string()),
            preserve_structure: false,
            ..BatchConfig::default()
        };

        let files = [input.clone()];
        let new_folder = directory.path().join("new");
        for output in [directory.path().to_path_buf(), new_folder.join("..")] {
            assert_batch_refused(&files, &output, &config, &input);
        }
        std::fs::create_dir(&new_folder).unwrap();
        assert_batch_refused(&files, &new_folder.join(".."), &config, &input);

        #[cfg(unix)]
        {
            let alias = new_folder.join("alias");
            std::os::unix::fs::symlink(directory.path(), &alias).unwrap();
            assert_batch_refused(&files, &alias, &config, &input);
            // `..` leaves the folder that the link names, not the one that holds it.
            let nested = directory.path().join("nested");
            std::fs::create_dir(&nested).unwrap();
            let nested_alias = new_folder.join("nested");
            std::os::unix::fs::symlink(&nested, &nested_alias).unwrap();
            assert_batch_refused(&files, &nested_alias.join(".."), &config, &input);
        }

        // A hard link is the same file under a name of its own.
        let links = directory.path().join("links");
        std::fs::create_dir(&links).unwrap();
        std::fs::hard_link(&input, links.join("report")).unwrap();
        assert_batch_refused(&files, &links, &config, &input);
        // Creating the output folder makes this way to the link valid.
        let created = directory.path().join("created");
        assert_batch_refused(&files, &created.join("../links"), &config, &input);
        assert!(!created.exists());
        let input = [created.join("../report")];
        assert_batch_refused(&input, &links, &config, &files[0]);
    }

    /// Run a batch in a pool of six workers and return how many files it processed at
    /// the same time. The callback runs in the worker of its file, so it can tell.
    #[cfg(feature = "parallel")]
    fn most_at_once(
        run: impl FnOnce(Option<ProgressCallback>) -> Result<BatchResult> + Send,
    ) -> usize {
        use std::sync::{Arc, Mutex};

        let counts = Arc::new(Mutex::new((0, 0)));
        let shared = Arc::clone(&counts);
        let callback: ProgressCallback = Box::new(move |_, _| {
            {
                let (running, most) = &mut *shared.lock().unwrap();
                *running += 1;
                *most = (*most).max(*running);
            }
            std::thread::sleep(std::time::Duration::from_millis(30));
            shared.lock().unwrap().0 -= 1;
        });
        let workers = rayon::ThreadPoolBuilder::new().num_threads(6).build();
        let result = workers.unwrap().install(|| run(Some(callback))).unwrap();
        assert_eq!(result.processed_count, 12);
        counts.lock().unwrap().1
    }

    #[cfg(feature = "parallel")]
    #[test]
    fn test_parallel_batches_keep_to_the_limit() {
        let directory = tempdir().unwrap();
        let [plain, encrypted, decrypted] =
            ["plain", "encrypted", "decrypted"].map(|name| directory.path().join(name));
        std::fs::create_dir(&plain).unwrap();
        for number in 0..12 {
            std::fs::write(plain.join(number.to_string()), b"message").unwrap();
        }
        let files_in =
            |folder: &Path| -> Vec<_> { (0..12).map(|n| folder.join(n.to_string())).collect() };
        let keys = crate::keys::KeyPair::generate(2048).unwrap();
        let batch = BatchProcessor::default();

        for limit in [1, 2, 4] {
            let config = BatchConfig {
                max_parallel: Some(limit),
                output_pattern: Some("{name}".to_string()),
                preserve_structure: false,
                ..BatchConfig::default()
            };
            let most = most_at_once(|progress| {
                let (files, output) = (files_in(&plain), encrypted.clone());
                batch.encrypt_files(&files, output, keys.public_key(), &config, progress)
            });
            assert!(most <= limit, "encrypted {most} files at once, not {limit}");
            let most = most_at_once(|progress| {
                let (files, output) = (files_in(&encrypted), decrypted.clone());
                batch.decrypt_files(&files, output, keys.private_key(), &config, progress)
            });
            assert!(most <= limit, "decrypted {most} files at once, not {limit}");
        }
    }

    #[cfg(feature = "parallel")]
    #[test]
    fn test_parallel_batch_starts_no_file_after_a_failure() {
        let directory = tempdir().unwrap();
        let files = ["missing", "b", "c", "d"].map(|name| directory.path().join(name));
        for file in &files[1..] {
            std::fs::write(file, b"message").unwrap();
        }
        let output = directory.path().join("out");
        let keys = crate::keys::KeyPair::generate(2048).unwrap();
        let batch = BatchProcessor::default();
        for continue_on_error in [false, true] {
            let config = BatchConfig {
                continue_on_error,
                max_parallel: Some(1),
                preserve_structure: false,
                ..BatchConfig::default()
            };
            let result =
                batch.encrypt_files(&files, output.clone(), keys.public_key(), &config, None);
            if continue_on_error {
                assert_eq!(result.unwrap().processed_count, 3);
            } else {
                let error = result.unwrap_err().to_string();
                assert!(error.contains("missing"), "{error}");
                assert!(!output.join("b.enc").exists());
                assert!(!output.join("d.enc").exists());
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_folder_link_that_the_batch_makes_valid_is_refused() {
        use std::os::unix::fs::symlink;

        let directory = tempdir().unwrap();
        let input_dir = directory.path().join("in");
        std::fs::create_dir(&input_dir).unwrap();
        let file = input_dir.join("report");
        std::fs::write(&file, b"first").unwrap();
        // Both lead to the input folder once the batch has created `new`.
        let created = directory.path().join("new");
        let alias = directory.path().join("alias");
        symlink("new/../in", &alias).unwrap();
        let second_alias = directory.path().join("second-alias");
        symlink("alias", &second_alias).unwrap();
        let config = BatchConfig {
            output_pattern: Some("{name}".to_string()),
            preserve_structure: false,
            ..BatchConfig::default()
        };
        let files = [file.clone()];
        for link in ["alias", "second-alias", "alias/deeper/.."] {
            assert_batch_refused(&files, &created.join("..").join(link), &config, &file);
            assert!(!created.exists());
        }
        for link in [&alias, &second_alias] {
            let files = [link.join("report")];
            assert_batch_refused(&files, &created.join("../in"), &config, &file);
            assert!(!created.exists());
        }

        // A link that leads back to itself has no target at all.
        let endless = directory.path().join("endless");
        symlink("endless", &endless).unwrap();
        assert_batch_refused(&files, &endless, &config, &file);
    }

    #[cfg(unix)]
    #[test]
    fn test_output_link_to_a_new_file_is_refused() {
        let directory = tempdir().unwrap();
        let files = ["a", "b"].map(|name| directory.path().join(name));
        for file in &files {
            std::fs::write(file, b"message").unwrap();
        }
        let output = directory.path().join("out");
        std::fs::create_dir(&output).unwrap();
        // Both outputs are b.enc, which the paths do not show before it exists.
        std::os::unix::fs::symlink("b.enc", output.join("a.enc")).unwrap();
        // This way to the folder is valid once the batch has created `new`.
        let detour = output.join("new/..");
        let config = BatchConfig {
            preserve_structure: false,
            ..BatchConfig::default()
        };
        let keys = crate::keys::KeyPair::generate(2048).unwrap();
        for output_dir in [output.clone(), detour] {
            let error = BatchProcessor::default()
                .encrypt_files(&files, output_dir, keys.public_key(), &config, None)
                .unwrap_err()
                .to_string();
            assert!(error.contains("a.enc"), "{error}");
            assert!(!output.join("b.enc").exists());
        }
    }

    #[test]
    fn test_other_files_are_protected_but_get_no_output() {
        let directory = tempdir().unwrap();
        let [file, other] = ["one", "two"].map(|folder| {
            let folder = directory.path().join(folder);
            std::fs::create_dir(&folder).unwrap();
            let file = folder.join("report");
            std::fs::write(&file, folder.to_string_lossy().as_bytes()).unwrap();
            file
        });
        let config = BatchConfig {
            output_pattern: Some("{name}".to_string()),
            preserve_structure: false,
            ..BatchConfig::default()
        };
        let check = |output: &str, others: &[PathBuf]| {
            BatchProcessor::default().check_outputs(
                std::slice::from_ref(&file),
                others,
                directory.path().join(output),
                &config,
            )
        };
        // The other file has the same name, and needs no output of its own.
        check("out", std::slice::from_ref(&other)).unwrap();
        check("two", &[]).unwrap();
        check("two", std::slice::from_ref(&other)).unwrap_err();
    }

    #[test]
    fn test_batch_config_default() {
        let config = BatchConfig::default();
        assert!(config.continue_on_error);
        assert!(config.preserve_structure);
        assert!(config.max_parallel.is_none());
        assert!(config.output_pattern.is_none());
    }

    #[test]
    fn test_find_files_empty_directory() {
        let processor = BatchProcessor::default();
        let temp_dir = tempdir().unwrap();

        let files = processor.find_files(temp_dir.path(), None, false).unwrap();
        assert!(files.is_empty());
    }

    #[test]
    fn test_output_path_building() {
        let processor = BatchProcessor::default();
        let config = BatchConfig::default();

        let input = Path::new("/path/to/file.txt");
        let output_dir = Path::new("/output");

        let output_path = processor.build_output_path(input, output_dir, &config);

        // Should preserve structure and add .enc extension
        assert!(output_path.to_string_lossy().contains("file.txt.enc"));
    }

    #[test]
    fn test_output_path_strips_absolute_parent() {
        let processor = BatchProcessor::default();
        let config = BatchConfig::default();

        let input = Path::new("/etc/passwd");
        let output_dir = Path::new("/safe/output");

        let output_path = processor.build_output_path(input, output_dir, &config);

        assert_eq!(output_path, Path::new("/safe/output/etc/passwd.enc"));
    }

    #[test]
    fn test_output_path_strips_traversal_segments() {
        let processor = BatchProcessor::default();
        let config = BatchConfig::default();

        let input = Path::new("../secrets/../../passwd");
        let output_dir = Path::new("/safe/output");

        let output_path = processor.build_output_path(input, output_dir, &config);

        assert_eq!(output_path, Path::new("/safe/output/secrets/passwd.enc"));
    }
}
