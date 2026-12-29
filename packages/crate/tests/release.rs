use std::process::Command;

#[test]
fn installed_cli_identifies_its_manifest_version() {
    let output = Command::new(env!("CARGO_BIN_EXE_aksir"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        concat!("aksir ", env!("CARGO_PKG_VERSION"))
    );
}
