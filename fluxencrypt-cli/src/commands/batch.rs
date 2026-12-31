//! Batch command implementations.

use crate::commands::{
    CommandResult,
    config::Settings,
    v2::{PrivateKeyInput, PublicKeyInput},
};

// Type alias for complex progress callback type
type ProgressCallback = Box<dyn Fn(u64, u64) + Send + Sync>;
use clap::Args;
use colored::*;
use fluxencrypt::{
    RecipientPrivateKey, RecipientPublicKey, V2Cipher,
    config::Config,
    keys::parsing::KeyParser,
    stream::batch::{BatchConfig, BatchProcessor, BatchResult},
};
use glob::glob;
use indicatif::{MultiProgress, ProgressBar, ProgressStyle};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Args)]
pub struct BatchEncryptCommand {
    /// Input directory or glob pattern for files to encrypt
    #[arg(short, long)]
    input_dir: String,

    /// Output directory for encrypted files (default: default_output_dir setting)
    #[arg(short, long)]
    output_dir: Option<String>,

    /// Public key file path (default: FLUXENCRYPT_PUBLIC_KEY env var, then default_public_key setting)
    #[arg(short, long)]
    key: Option<String>,

    /// Additional v2 public recipient key; may be repeated
    #[arg(long = "recipient")]
    recipients: Vec<String>,

    /// Text that file names must contain, e.g. ".txt" (default: default_pattern setting, then all files)
    #[arg(short, long)]
    pattern: Option<String>,

    /// Process directories recursively
    #[arg(short, long)]
    recursive: bool,

    /// Continue processing on error (default: continue_on_error setting, then false); a failed file
    /// gives exit code 1, but 0 in a legacy RSA batch with this flag
    #[arg(long, value_name = "BOOL", num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    continue_on_error: Option<bool>,

    /// Maximum number of parallel operations; above 1, overrides the use_parallel setting. A v2
    /// batch runs in parallel only if it continues on error, and otherwise one file at a time
    #[arg(long)]
    max_parallel: Option<usize>,

    /// Output file pattern (use {name} for original filename)
    #[arg(long)]
    output_pattern: Option<String>,

    /// Don't preserve directory structure in output (default: opposite of the preserve_structure setting)
    #[arg(long, value_name = "BOOL", num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    flatten: Option<bool>,
}

#[derive(Args)]
pub struct BatchDecryptCommand {
    /// Input directory or glob pattern for files to decrypt
    #[arg(short, long)]
    input_dir: String,

    /// Output directory for decrypted files (default: default_output_dir setting)
    #[arg(short, long)]
    output_dir: Option<String>,

    /// Private key file path (default: FLUXENCRYPT_PRIVATE_KEY env var, then default_private_key setting)
    #[arg(short, long)]
    key: Option<String>,

    /// Text that file names must contain, e.g. ".enc" (default: default_pattern setting, then all files)
    #[arg(short, long)]
    pattern: Option<String>,

    /// Process directories recursively
    #[arg(short, long)]
    recursive: bool,

    /// Continue processing on error (default: continue_on_error setting, then false); a failed file
    /// gives exit code 1, but 0 in a legacy RSA batch with this flag
    #[arg(long, value_name = "BOOL", num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    continue_on_error: Option<bool>,

    /// Maximum number of parallel operations; above 1, overrides the use_parallel setting. A v2
    /// batch runs in parallel only if it continues on error, and otherwise one file at a time
    #[arg(long)]
    max_parallel: Option<usize>,

    /// Output file pattern (use {name} for original filename)
    #[arg(long)]
    output_pattern: Option<String>,

    /// Don't preserve directory structure in output (default: opposite of the preserve_structure setting)
    #[arg(long, value_name = "BOOL", num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    flatten: Option<bool>,
}

/// Batch arguments after stored settings filled in what the flags left out.
struct BatchOptions {
    input_dir: String,
    output_dir: String,
    pattern: Option<String>,
    recursive: bool,
    continue_on_error: bool,
    /// Whether only the stored setting, not the flag, asked to continue.
    continue_is_stored: bool,
    parallel: bool,
    max_parallel: Option<usize>,
    output_pattern: Option<String>,
    flatten: bool,
    /// Keys and the configuration file, which no output may replace.
    files_in_use: Vec<PathBuf>,
}

/// Define `options` for a batch command, which both carry the same arguments.
macro_rules! batch_options {
    ($command:ty) => {
        impl $command {
            fn options(&self, settings: &Settings) -> anyhow::Result<BatchOptions> {
                Ok(BatchOptions {
                    input_dir: self.input_dir.clone(),
                    output_dir: settings.required_output_dir(self.output_dir.clone())?,
                    pattern: self.pattern.clone().or_else(|| settings.pattern()),
                    recursive: self.recursive,
                    continue_on_error: self
                        .continue_on_error
                        .unwrap_or_else(|| settings.continue_on_error()),
                    continue_is_stored: self.continue_on_error.is_none(),
                    parallel: self.max_parallel.is_some_and(|limit| limit > 1)
                        || settings.use_parallel(),
                    max_parallel: self.max_parallel,
                    output_pattern: self.output_pattern.clone(),
                    flatten: self
                        .flatten
                        .unwrap_or_else(|| !settings.preserve_structure()),
                    files_in_use: settings.files_in_use(&self.key),
                })
            }
        }
    };
}

batch_options!(BatchEncryptCommand);
batch_options!(BatchDecryptCommand);

pub fn execute_encrypt(cmd: BatchEncryptCommand, settings: &Settings) -> CommandResult {
    let key = settings.required_public_key(cmd.key.clone())?;
    let options = cmd.options(settings)?;
    match key {
        PublicKeyInput::V2(key) => execute_v2_encrypt(&options, key, &cmd.recipients),
        PublicKeyInput::Legacy(_) if !cmd.recipients.is_empty() => Err(anyhow::anyhow!(
            "Additional recipients require a v2 primary public key"
        )),
        PublicKeyInput::Legacy(key_data) => execute_legacy_encrypt(&options, &key_data),
    }
}

fn execute_legacy_encrypt(options: &BatchOptions, key_data: &[u8]) -> CommandResult {
    println!("{} Starting batch encryption...", "⚡".yellow().bold());
    let start_time = Instant::now();

    // Load key and find files
    let public_key = load_public_key(key_data)
        .map_err(|e| anyhow::anyhow!("Failed to load public key: {}", e))?;
    let input_files = prepare_input_files(
        &options.input_dir,
        options.pattern.as_deref(),
        options.recursive,
    )?;

    // Create processor and configuration
    let (processor, batch_config) = create_batch_processor_and_config(options);
    check_legacy_outputs(&processor, &input_files, &[], options, &batch_config)?;

    // Setup progress tracking
    let (main_pb, progress_callback) =
        setup_progress_bar(&input_files, "Encrypting files".to_string())?;

    // Process files
    let result = processor.encrypt_files(
        &input_files,
        options.output_dir.as_str().into(),
        &public_key,
        &batch_config,
        Some(progress_callback),
    )?;

    main_pb.finish_with_message("Encryption completed");
    display_batch_results("Encryption", &result, start_time.elapsed());
    check_stored_continue(options, &result)
}

pub fn execute_decrypt(cmd: BatchDecryptCommand, settings: &Settings) -> CommandResult {
    let key = settings.required_private_key(cmd.key.clone())?;
    let options = cmd.options(settings)?;
    match key {
        PrivateKeyInput::V2(key) => execute_v2_decrypt(&options, key),
        PrivateKeyInput::Legacy(key_data) => execute_legacy_decrypt(&options, &key_data),
    }
}

fn execute_legacy_decrypt(options: &BatchOptions, key_data: &[u8]) -> CommandResult {
    println!("{} Starting batch decryption...", "⚡".yellow().bold());
    let start_time = Instant::now();

    // Load key and find files
    let private_key = load_private_key(key_data)
        .map_err(|e| anyhow::anyhow!("Failed to load private key: {}", e))?;
    let input_files = prepare_decrypt_input_files(
        &options.input_dir,
        options.pattern.as_deref(),
        options.recursive,
    )?;

    // Create processor and configuration
    let (processor, batch_config) = create_batch_processor_and_config(options);

    let (eligible_files, rejected_files) =
        split_legacy_inputs(input_files, options.continue_on_error)?;

    // No output may replace a rejected file, which the processor never sees
    let rejected_paths: Vec<_> = rejected_files
        .iter()
        .map(|(path, _)| path.clone())
        .collect();
    check_legacy_outputs(
        &processor,
        &eligible_files,
        &rejected_paths,
        options,
        &batch_config,
    )?;

    // Setup progress tracking
    let (main_pb, progress_callback) =
        setup_progress_bar(&eligible_files, "Decrypting files".to_string())?;

    // Process files
    let mut result = processor.decrypt_files(
        &eligible_files,
        options.output_dir.as_str().into(),
        &private_key,
        &batch_config,
        Some(progress_callback),
    )?;
    result.failed_files.extend(rejected_files);

    main_pb.finish_with_message("Decryption completed");
    display_batch_results("Decryption", &result, start_time.elapsed());
    check_stored_continue(options, &result)
}

/// Refuse a batch in which an output would replace an input, a file that the batch
/// skips, another output, a key or the configuration file. V2 batches need no such
/// check, because they never replace a file.
fn check_legacy_outputs(
    processor: &BatchProcessor,
    inputs: &[PathBuf],
    skipped: &[PathBuf],
    options: &BatchOptions,
    batch_config: &BatchConfig,
) -> CommandResult {
    let output_dir = PathBuf::from(&options.output_dir);
    processor.check_outputs(inputs, skipped, output_dir.clone(), batch_config)?;
    processor
        .check_outputs(inputs, &options.files_in_use, output_dir, batch_config)
        .map_err(|e| anyhow::anyhow!("The batch would replace a key or configuration file. {e}"))
}

/// Files that failed, with the reason.
type FailedFiles = Vec<(PathBuf, String)>;

/// Separate the files that a legacy key cannot open, or fail on the first one.
fn split_legacy_inputs(
    input_files: Vec<PathBuf>,
    continue_on_error: bool,
) -> anyhow::Result<(Vec<PathBuf>, FailedFiles)> {
    let mut eligible_files = Vec::with_capacity(input_files.len());
    let mut rejected_files = Vec::new();
    for path in input_files {
        match crate::commands::v2::reject_v2_file(&path) {
            Ok(()) => eligible_files.push(path),
            Err(error) if continue_on_error => rejected_files.push((path, error.to_string())),
            Err(error) => return Err(error),
        }
    }
    Ok((eligible_files, rejected_files))
}

fn execute_v2_encrypt(
    options: &BatchOptions,
    key: RecipientPublicKey,
    additional: &[String],
) -> CommandResult {
    let start = Instant::now();
    let recipients = crate::commands::encrypt::v2_recipients(key, additional)?;
    let files = prepare_input_files(
        &options.input_dir,
        options.pattern.as_deref(),
        options.recursive,
    )?;
    let paths = v2_paths(
        &files,
        &options.input_dir,
        &options.output_dir,
        options.output_pattern.as_deref(),
        options.flatten,
        true,
    )?;
    let results = v2_process(&paths, options, |input, output| {
        Ok(V2Cipher::default().encrypt_file(&recipients, input, output)?)
    })?;
    finish_v2_batch("Encryption", results, start.elapsed())
}

fn execute_v2_decrypt(options: &BatchOptions, key: RecipientPrivateKey) -> CommandResult {
    let start = Instant::now();
    let files = prepare_decrypt_input_files(
        &options.input_dir,
        options.pattern.as_deref(),
        options.recursive,
    )?;
    let paths = v2_paths(
        &files,
        &options.input_dir,
        &options.output_dir,
        options.output_pattern.as_deref(),
        options.flatten,
        false,
    )?;
    let results = v2_process(&paths, options, |input, output| {
        Ok(V2Cipher::default().decrypt_file(&key, input, output)?)
    })?;
    finish_v2_batch("Decryption", results, start.elapsed())
}

type V2FileResult = (PathBuf, anyhow::Result<u64>);

fn v2_process<F>(
    paths: &[(PathBuf, PathBuf)],
    options: &BatchOptions,
    run: F,
) -> anyhow::Result<Vec<V2FileResult>>
where
    F: Fn(&Path, &Path) -> anyhow::Result<u64> + Sync + Send,
{
    let BatchOptions {
        continue_on_error,
        max_parallel,
        ..
    } = *options;
    if max_parallel == Some(0) {
        return Err(anyhow::anyhow!("--max-parallel must be greater than zero"));
    }
    #[cfg(feature = "parallel")]
    if options.parallel && continue_on_error && paths.len() > 1 {
        use rayon::prelude::*;
        let process = || {
            paths
                .par_iter()
                .map(|(input, output)| v2_run_one(input, output, &run))
                .collect::<Vec<_>>()
        };
        return Ok(if let Some(limit) = max_parallel {
            rayon::ThreadPoolBuilder::new()
                .num_threads(limit)
                .build()?
                .install(process)
        } else {
            process()
        });
    }
    #[cfg(not(feature = "parallel"))]
    let _ = max_parallel;
    let mut results = Vec::with_capacity(paths.len());
    for (input, output) in paths {
        let (input, result) = v2_run_one(input, output, &run);
        if !continue_on_error {
            result
                .as_ref()
                .map_err(|error| anyhow::anyhow!("{}: {error}", input.display()))?;
        }
        results.push((input, result));
    }
    Ok(results)
}

fn v2_run_one<F>(input: &Path, output: &Path, run: &F) -> V2FileResult
where
    F: Fn(&Path, &Path) -> anyhow::Result<u64>,
{
    let result = (|| {
        if let Some(parent) = output.parent() {
            fs::create_dir_all(parent)?;
        }
        run(input, output)
    })();
    (input.to_path_buf(), result)
}

fn finish_v2_batch(
    operation: &str,
    results: Vec<V2FileResult>,
    elapsed: std::time::Duration,
) -> CommandResult {
    let mut total_bytes = 0;
    let mut processed_count = 0;
    let mut failed_files = Vec::new();
    for (input, result) in results {
        match result {
            Ok(bytes) => {
                processed_count += 1;
                total_bytes += bytes;
            }
            Err(error) => failed_files.push((input, error.to_string())),
        }
    }
    let failure_count = failed_files.len();
    let summary = BatchResult {
        processed_count,
        total_bytes,
        failed_files,
        duration: elapsed,
    };
    display_batch_results(operation, &summary, elapsed);
    if failure_count > 0 {
        return Err(anyhow::anyhow!("{failure_count} v2 batch files failed"));
    }
    Ok(())
}

fn v2_input_root(input_dir: &str) -> PathBuf {
    let path = Path::new(input_dir);
    if path.is_dir() {
        return path.to_path_buf();
    }
    if path.is_file() {
        return path.parent().unwrap_or(Path::new("")).to_path_buf();
    }

    // A glob's static directory prefix is the root for preserved paths.
    // For example, "documents/**/*.txt" preserves everything below "documents".
    let mut root = PathBuf::new();
    for component in path.components() {
        let name = component.as_os_str().to_string_lossy();
        if name.contains(['*', '?', '[']) {
            break;
        }
        root.push(component.as_os_str());
    }
    root
}

fn v2_relative_parent(input: &Path, root: &Path, flatten: bool) -> anyhow::Result<PathBuf> {
    if flatten {
        return Ok(PathBuf::new());
    }
    // glob may omit the leading "./" from matches even when the pattern has it.
    let input = input.strip_prefix(".").unwrap_or(input);
    let root = root.strip_prefix(".").unwrap_or(root);
    let relative = if root.as_os_str().is_empty() {
        input
    } else {
        input.strip_prefix(root).map_err(|_| {
            anyhow::anyhow!(
                "Input path {} is outside batch root {}",
                input.display(),
                root.display()
            )
        })?
    };
    let mut parent = PathBuf::new();
    for component in relative.parent().unwrap_or(Path::new("")).components() {
        match component {
            std::path::Component::Normal(part) => parent.push(part),
            std::path::Component::CurDir => {}
            _ => return Err(anyhow::anyhow!("Input path has an unsafe parent component")),
        }
    }
    Ok(parent)
}

fn v2_paths(
    files: &[PathBuf],
    input_dir: &str,
    output_dir: &str,
    pattern: Option<&str>,
    flatten: bool,
    encrypt: bool,
) -> anyhow::Result<Vec<(PathBuf, PathBuf)>> {
    let input_root = v2_input_root(input_dir);
    let output_root = Path::new(output_dir);
    let mut used = HashSet::new();
    let input_paths: HashSet<&PathBuf> = files.iter().collect();
    let mut paths = Vec::with_capacity(files.len());
    for input in files {
        let name = input
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("Input has no filename"))?
            .to_string_lossy();
        let default_name = if encrypt {
            format!("{name}.enc")
        } else if let Some(stripped) = name.strip_suffix(".enc") {
            stripped.to_owned()
        } else {
            format!("{name}.dec")
        };
        let output_name = pattern
            .map(|value| value.replace("{name}", &name))
            .unwrap_or(default_name);
        if Path::new(&output_name).components().count() != 1
            || output_name == "."
            || output_name == ".."
        {
            return Err(anyhow::anyhow!(
                "Output pattern must produce a single filename"
            ));
        }
        let relative_parent = v2_relative_parent(input, &input_root, flatten)?;
        let output = output_root.join(relative_parent).join(output_name);
        if input_paths.contains(&output) || !used.insert(output.clone()) {
            return Err(anyhow::anyhow!(
                "Output path overlaps an input or another output: {}",
                output.display()
            ));
        }
        paths.push((input.clone(), output));
    }
    Ok(paths)
}

fn load_public_key(key_data: &[u8]) -> anyhow::Result<fluxencrypt::keys::PublicKey> {
    let parser = KeyParser::new();

    // Try to detect the format
    let format = parser
        .detect_format(key_data)
        .ok_or_else(|| anyhow::anyhow!("Could not detect key format"))?;

    parser
        .parse_public_key(key_data, format)
        .map_err(|e| anyhow::anyhow!("Failed to parse public key: {}", e))
}

fn load_private_key(key_data: &[u8]) -> anyhow::Result<fluxencrypt::keys::PrivateKey> {
    let parser = KeyParser::new();

    // Try to detect the format
    let format = parser
        .detect_format(key_data)
        .ok_or_else(|| anyhow::anyhow!("Could not detect key format"))?;

    parser
        .parse_private_key(key_data, format)
        .map_err(|e| anyhow::anyhow!("Failed to parse private key: {}", e))
}

fn find_input_files(
    input_path: &str,
    pattern: Option<&str>,
    recursive: bool,
) -> anyhow::Result<Vec<PathBuf>> {
    let path = Path::new(input_path);

    if path.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }

    if path.is_dir() {
        return find_files_in_directory(path, pattern, recursive);
    }

    // Treat as glob pattern
    find_files_with_glob(input_path, pattern)
}

/// Find files in a directory using batch processor
fn find_files_in_directory(
    path: &Path,
    pattern: Option<&str>,
    recursive: bool,
) -> anyhow::Result<Vec<PathBuf>> {
    let config = Config::default();
    let processor = BatchProcessor::new(config);
    processor
        .find_files(path, pattern, recursive)
        .map_err(|e| anyhow::anyhow!("Failed to find files: {}", e))
}

/// Find files using glob pattern
fn find_files_with_glob(input_path: &str, pattern: Option<&str>) -> anyhow::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in glob(input_path)? {
        if let Ok(path) = entry {
            if path.is_file() && matches_pattern(&path, pattern) {
                files.push(path);
            }
        } else if let Err(e) = entry {
            eprintln!(
                "{} Warning: Failed to process glob entry: {}",
                "⚠".yellow(),
                e
            );
        }
    }
    Ok(files)
}

/// Check if file matches the given pattern
fn matches_pattern(path: &Path, pattern: Option<&str>) -> bool {
    match pattern {
        Some(pattern) => path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| name.contains(pattern)),
        None => true,
    }
}

fn display_batch_results(operation: &str, result: &BatchResult, elapsed: std::time::Duration) {
    display_summary_stats(operation, result, elapsed);
    display_throughput_if_applicable(result, elapsed);
    display_failed_files_if_any(&result.failed_files);
    if result.failed_files.is_empty() {
        display_completion_message_if_successful(operation, result.processed_count);
    }
}

/// Display summary statistics for batch operation
fn display_summary_stats(operation: &str, result: &BatchResult, elapsed: std::time::Duration) {
    println!("\n{} {} Results:", "📊".blue().bold(), operation);
    println!(
        "  {} Files processed: {}",
        "✓".green(),
        result.processed_count.to_string().cyan()
    );
    println!(
        "  {} Total bytes: {}",
        "📦".blue(),
        format_bytes(result.total_bytes).cyan()
    );
    println!(
        "  {} Duration: {:.2}s",
        "⏱".yellow(),
        elapsed.as_secs_f64().to_string().cyan()
    );
}

/// Display throughput information if data was processed
fn display_throughput_if_applicable(result: &BatchResult, elapsed: std::time::Duration) {
    if result.total_bytes > 0 && elapsed.as_secs_f64() > 0.0 {
        let throughput = result.total_bytes as f64 / elapsed.as_secs_f64();
        println!(
            "  {} Throughput: {}/s",
            "🚀".magenta(),
            format_bytes(throughput as u64).cyan()
        );
    }
}

/// Display failed files if any failures occurred
fn display_failed_files_if_any(failed_files: &[(PathBuf, String)]) {
    if !failed_files.is_empty() {
        println!(
            "\n{} Failed files ({}):",
            "❌".red().bold(),
            failed_files.len()
        );
        for (path, error) in failed_files {
            println!(
                "  {} {}: {}",
                "•".red(),
                path.display().to_string().yellow(),
                error.red()
            );
        }
    }
}

/// Display completion message if operation was successful
fn display_completion_message_if_successful(operation: &str, processed_count: usize) {
    if processed_count > 0 {
        println!(
            "\n{} {} completed successfully!",
            "🎉".green().bold(),
            operation
        );
    }
}

/// Prepare input files with validation and early return for empty results
fn prepare_input_files(
    input_dir: &str,
    pattern: Option<&str>,
    recursive: bool,
) -> anyhow::Result<Vec<PathBuf>> {
    let input_files = find_input_files(input_dir, pattern, recursive)?;

    if input_files.is_empty() {
        println!("{} No files found matching criteria", "⚠".yellow());
        return Ok(vec![]);
    }

    println!(
        "{} Found {} files to encrypt",
        "📁".blue(),
        input_files.len().to_string().cyan()
    );

    Ok(input_files)
}

/// Prepare input files for decryption with validation
fn prepare_decrypt_input_files(
    input_dir: &str,
    pattern: Option<&str>,
    recursive: bool,
) -> anyhow::Result<Vec<PathBuf>> {
    let input_files = find_input_files(input_dir, pattern, recursive)?;

    if input_files.is_empty() {
        println!("{} No files found matching criteria", "⚠".yellow());
        return Ok(vec![]);
    }

    println!(
        "{} Found {} files to decrypt",
        "📁".blue(),
        input_files.len().to_string().cyan()
    );

    Ok(input_files)
}

/// Create batch processor and configuration from the batch options
fn create_batch_processor_and_config(options: &BatchOptions) -> (BatchProcessor, BatchConfig) {
    let config = Config::default();
    let processor = if cfg!(feature = "parallel") && options.parallel {
        BatchProcessor::new(config)
    } else {
        BatchProcessor::sequential(config)
    };

    let batch_config = BatchConfig {
        continue_on_error: options.continue_on_error,
        max_parallel: options.max_parallel,
        output_pattern: options.output_pattern.clone(),
        preserve_structure: !options.flatten,
    };

    (processor, batch_config)
}

/// A stored continue_on_error must not hide failures from a caller that never
/// asked for it. With the flag, legacy batches keep reporting success.
fn check_stored_continue(options: &BatchOptions, result: &BatchResult) -> CommandResult {
    let failures = result.failed_files.len();
    if options.continue_is_stored && failures > 0 {
        return Err(anyhow::anyhow!("{failures} batch files failed"));
    }
    Ok(())
}

/// Setup progress bar and callback for file processing
fn setup_progress_bar(
    input_files: &[PathBuf],
    message: String,
) -> anyhow::Result<(ProgressBar, ProgressCallback)> {
    let multi_progress = MultiProgress::new();
    let main_pb = multi_progress.add(ProgressBar::new(input_files.len() as u64));

    main_pb.set_style(
        ProgressStyle::default_bar()
            .template("{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} files ({eta})")
            .unwrap()
            .progress_chars("#>-"),
    );
    main_pb.set_message(message);

    let pb_clone = main_pb.clone();
    let progress_callback: Box<dyn Fn(u64, u64) + Send + Sync> =
        Box::new(move |current: u64, _total: u64| {
            pb_clone.set_position(current);
        });

    Ok((main_pb, progress_callback))
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    let mut size = bytes as f64;
    let mut unit_index = 0;

    while size >= 1024.0 && unit_index < UNITS.len() - 1 {
        size /= 1024.0;
        unit_index += 1;
    }

    if unit_index == 0 {
        format!("{} {}", bytes, UNITS[unit_index])
    } else {
        format!("{:.1} {}", size, UNITS[unit_index])
    }
}
