//! End-to-end keypair publication regressions.

use fluxencrypt::{RecipientPrivateKey, RecipientPublicKey};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Barrier};

fn assert_matching_pair(directory: &Path, name: &str) {
    let public_path =
        fluxencrypt::publication_path(&directory.join(format!("{name}.pub"))).unwrap();
    let private_path =
        fluxencrypt::publication_path(&directory.join(format!("{name}.fek"))).unwrap();
    let public = RecipientPublicKey::from_bytes(&std::fs::read(public_path).unwrap()).unwrap();
    let private = RecipientPrivateKey::from_bytes(&std::fs::read(private_path).unwrap()).unwrap();
    assert_eq!(public.to_bytes(), private.public_key().to_bytes());
}

#[test]
fn simultaneous_nonforce_keygen_keeps_a_matching_pair() {
    for round in 0..8 {
        let directory = tempfile::tempdir().unwrap();
        let start = Arc::new(Barrier::new(3));
        let workers: Vec<_> = (0..2)
            .map(|_| {
                let start = Arc::clone(&start);
                let output_dir = directory.path().to_path_buf();
                std::thread::spawn(move || {
                    start.wait();
                    Command::new(env!("CARGO_BIN_EXE_fluxencrypt-cli"))
                        .args(["keygen", "--suite", "p256", "--name", "recipient"])
                        .arg("--output-dir")
                        .arg(output_dir)
                        .stdin(Stdio::null())
                        .output()
                        .unwrap()
                })
            })
            .collect();
        start.wait();
        let outputs: Vec<_> = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect();
        let successful = outputs
            .iter()
            .filter(|output| output.status.success())
            .count();
        assert_eq!(successful, 1, "round {round}: {outputs:?}");
        assert_matching_pair(directory.path(), "recipient");
    }
}

#[test]
fn simultaneous_forced_rotations_keep_a_matching_pair() {
    for round in 0..8 {
        let directory = tempfile::tempdir().unwrap();
        let initial = Command::new(env!("CARGO_BIN_EXE_fluxencrypt-cli"))
            .args(["keygen", "--suite", "p256", "--name", "recipient"])
            .arg("--output-dir")
            .arg(directory.path())
            .output()
            .unwrap();
        assert!(initial.status.success(), "{initial:?}");

        let start = Arc::new(Barrier::new(3));
        let workers: Vec<_> = (0..2)
            .map(|_| {
                let start = Arc::clone(&start);
                let output_dir = directory.path().to_path_buf();
                std::thread::spawn(move || {
                    start.wait();
                    Command::new(env!("CARGO_BIN_EXE_fluxencrypt-cli"))
                        .args([
                            "keygen",
                            "--suite",
                            "p256",
                            "--name",
                            "recipient",
                            "--force",
                        ])
                        .arg("--output-dir")
                        .arg(output_dir)
                        .output()
                        .unwrap()
                })
            })
            .collect();
        start.wait();
        for worker in workers {
            let output = worker.join().unwrap();
            assert!(output.status.success(), "round {round}: {output:?}");
        }
        assert_matching_pair(directory.path(), "recipient");
    }
}

#[cfg(windows)]
#[test]
fn publishes_private_and_public_keys_beyond_max_path() {
    let root = tempfile::tempdir().unwrap();
    let mut directory = root.path().to_path_buf();
    while directory.to_string_lossy().len() < 245 {
        let remaining = 245 - directory.to_string_lossy().len();
        directory.push("a".repeat((remaining - 1).min(30)));
    }
    std::fs::create_dir_all(&directory).unwrap();
    let name = "recipient_for_long_path_publication";
    assert!(
        directory
            .join(format!("{name}.fek"))
            .to_string_lossy()
            .len()
            > 260
    );

    let output = Command::new(env!("CARGO_BIN_EXE_fluxencrypt-cli"))
        .args(["keygen", "--suite", "p256", "--name", name])
        .arg("--output-dir")
        .arg(&directory)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let public = fluxencrypt::publication_path(&directory.join(format!("{name}.pub"))).unwrap();
    let private = fluxencrypt::publication_path(&directory.join(format!("{name}.fek"))).unwrap();
    assert!(public.is_file());
    assert!(private.is_file());
    assert_matching_pair(&directory, name);
}
