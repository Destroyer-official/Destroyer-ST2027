use std::{fs, process::Command};

#[test]
fn client_keys_require_new_files_and_never_reach_console() {
    let dir = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_secure-transmit-tor"))
            .current_dir(dir.path())
            .args(["--mode", "client-auth-keygen"])
            .args(args)
            .output()
            .unwrap()
    };
    for args in [
        &[][..],
        &["--out-pk", "identity.pk"],
        &["--out-sk", "identity.sk"],
    ] {
        let output = run(args);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }
    let args = ["--out-pk", "identity.pk", "--out-sk", "identity.sk"];
    let output = run(&args);
    assert!(output.status.success());
    assert!(output.stdout.is_empty() && output.stderr.is_empty());
    let path = dir.path().join("identity.sk");
    let original = fs::read(&path).unwrap();
    assert_eq!(original.len(), 65);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
    }
    fs::remove_file(dir.path().join("identity.pk")).unwrap();
    let repeated = run(&args);
    assert!(!repeated.status.success());
    assert!(repeated.stdout.is_empty());
    assert!(fs::read(path).unwrap() == original);
    assert!(!dir.path().join("identity.pk").exists());
}
