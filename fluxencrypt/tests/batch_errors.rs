//! A legacy batch that stops at a file returns the original error and logs the paths.

use fluxencrypt::FluxError;
use fluxencrypt::config::{Config, RsaKeySize};
use fluxencrypt::keys::KeyPair;
use fluxencrypt::stream::BatchProcessor;
use fluxencrypt::stream::batch::BatchConfig;
use std::path::Path;
use std::sync::Mutex;

static MESSAGES: Mutex<Vec<String>> = Mutex::new(Vec::new());

struct Messages;

impl log::Log for Messages {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }

    fn log(&self, record: &log::Record) {
        if record.level() == log::Level::Error {
            MESSAGES.lock().unwrap().push(record.args().to_string());
        }
    }

    fn flush(&self) {}
}

fn assert_original_error(error: &FluxError, expected: &std::io::Error, input: &Path) {
    let FluxError::IoError { source } = error else {
        panic!("not an I/O error: {error}");
    };
    assert!(expected.raw_os_error().is_some());
    assert_eq!(source.raw_os_error(), expected.raw_os_error());
    assert_eq!(source.kind(), expected.kind());
    let messages = std::mem::take(&mut *MESSAGES.lock().unwrap());
    assert_eq!(messages.len(), 1, "{messages:?}");
    assert!(messages[0].contains(&input.display().to_string()));
}

#[test]
fn a_batch_that_stops_keeps_the_error_of_the_system() {
    log::set_logger(&Messages).unwrap();
    log::set_max_level(log::LevelFilter::Error);
    let directory = tempfile::tempdir().unwrap();
    let keypair = KeyPair::generate(RsaKeySize::Rsa2048.into()).unwrap();
    // A folder exists, but nothing can be read from it as from a file
    let folder = directory.path().join("folder.enc");
    std::fs::create_dir(&folder).unwrap();
    let expected = std::fs::read(&folder).unwrap_err();
    let output = directory.path().join("out");
    let batch_config = BatchConfig {
        continue_on_error: false,
        preserve_structure: false,
        ..BatchConfig::default()
    };
    for processor in [
        BatchProcessor::new(Config::default()),
        BatchProcessor::sequential(Config::default()),
    ] {
        let inputs = [&folder];
        let error = processor
            .encrypt_files(&inputs, &output, keypair.public_key(), &batch_config, None)
            .unwrap_err();
        assert_original_error(&error, &expected, &folder);
        let error = processor
            .decrypt_files(&inputs, &output, keypair.private_key(), &batch_config, None)
            .unwrap_err();
        assert_original_error(&error, &expected, &folder);
    }
}
