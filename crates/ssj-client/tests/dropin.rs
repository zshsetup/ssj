//! The link of `ssjs dropin`, made and removed in directories of the test.

use std::ffi::OsString;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use ssj_client::dropin::{disable, enable};

/// A directory of its own for each test, with `ssj` (the program), `real/ssh`, and `bin`.
struct Place {
    root: PathBuf,
    me: PathBuf,
    real: PathBuf,
    bin: PathBuf,
}

fn place(name: &str) -> Place {
    let root = std::env::temp_dir().join(format!("ssjt-dropin-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("real")).unwrap();
    // the program compares resolved paths, and the temporary directory of macOS is a link.
    let root = root.canonicalize().unwrap();
    let me = root.join("ssj");
    let real = root.join("real");
    for file in [&me, &real.join("ssh")] {
        std::fs::write(file, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let bin = root.join("bin");
    Place {
        root,
        me,
        real,
        bin,
    }
}

fn path(dirs: &[&Path]) -> OsString {
    std::env::join_paths(dirs).unwrap()
}

#[test]
fn enable_links_ssh_to_ssj_and_disable_removes_only_that() {
    let at = place("both");
    let said = enable(&at.bin, &at.me, &path(&[&at.bin, &at.real])).unwrap();
    let link = at.bin.join("ssh");
    assert_eq!(std::fs::read_link(&link).unwrap(), at.me);
    // the real ssh is named, and no note follows when the link comes first.
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].contains(&at.real.join("ssh").display().to_string()));
    // again: nothing changes.
    let again = enable(&at.bin, &at.me, &path(&[&at.bin, &at.real])).unwrap();
    assert!(again[0].contains("already"), "{again:?}");

    disable(&at.bin, &at.me).unwrap();
    assert!(link.symlink_metadata().is_err());
    // nothing left to remove is no error.
    assert!(disable(&at.bin, &at.me).unwrap().contains("nothing to do"));
    let _ = std::fs::remove_dir_all(&at.root);
}

#[test]
fn enable_says_when_the_link_cannot_take_effect() {
    let at = place("order");
    let behind = enable(&at.bin, &at.me, &path(&[&at.real, &at.bin])).unwrap();
    assert!(
        behind.last().unwrap().contains("comes before"),
        "{behind:?}"
    );
    std::fs::remove_file(at.bin.join("ssh")).unwrap();
    let missing = enable(&at.bin, &at.me, &path(&[&at.real])).unwrap();
    assert!(
        missing.last().unwrap().contains("not in PATH"),
        "{missing:?}"
    );
    let _ = std::fs::remove_dir_all(&at.root);
}

#[test]
fn a_file_that_is_not_ssj_is_never_touched() {
    let at = place("foreign");
    std::fs::create_dir_all(&at.bin).unwrap();
    let link = at.bin.join("ssh");
    // a link to the real ssh, as a package manager makes it.
    std::os::unix::fs::symlink(at.real.join("ssh"), &link).unwrap();
    assert!(enable(&at.bin, &at.me, &path(&[&at.bin, &at.real])).is_err());
    assert!(disable(&at.bin, &at.me).is_err());
    assert_eq!(std::fs::read_link(&link).unwrap(), at.real.join("ssh"));
    let _ = std::fs::remove_dir_all(&at.root);
}

#[test]
fn enable_needs_another_ssh_and_disable_takes_another_ssj() {
    let at = place("needs");
    // only ssj itself in PATH: nothing would run the connections.
    std::fs::create_dir_all(&at.bin).unwrap();
    let alone = at.root.join("alone");
    std::fs::create_dir_all(&alone).unwrap();
    std::os::unix::fs::symlink(&at.me, alone.join("ssh")).unwrap();
    assert!(enable(&at.bin, &at.me, &path(&[&alone])).is_err());
    assert!(at.bin.join("ssh").symlink_metadata().is_err());

    // a link to another build of ssj, such as the one before an upgrade, is removed as well.
    let old = at.root.join("old");
    std::fs::create_dir_all(&old).unwrap();
    std::fs::copy(&at.me, old.join("ssj")).unwrap();
    std::os::unix::fs::symlink(old.join("ssj"), at.bin.join("ssh")).unwrap();
    disable(&at.bin, &at.me).unwrap();
    assert!(at.bin.join("ssh").symlink_metadata().is_err());
    let _ = std::fs::remove_dir_all(&at.root);
}
