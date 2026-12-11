use super::*;

#[test]
fn different_basenames_have_independent_locks() {
    let directory = tempfile::tempdir().unwrap();
    let first_path = directory.path().join("first.pub");
    let second_path = directory.path().join("second.pub");
    let first = lock_keygen_basename(&first_path).unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        sender
            .send(lock_keygen_basename(&second_path).is_ok())
            .unwrap();
    });
    assert!(
        receiver
            .recv_timeout(std::time::Duration::from_secs(3))
            .unwrap_or(false)
    );
    drop(first);
    worker.join().unwrap();
}
