mod common;

use std::path::Path;

use common::runtime_dir;
use ssj_server::sshd_config::subsystem as find;

fn write(dir: &Path, name: &str, text: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    path
}

#[test]
fn the_first_subsystem_line_of_a_name_is_what_sshd_runs() {
    let dir = runtime_dir();
    let config = write(
        &dir,
        "sshd_config",
        concat!(
            "# a comment\n",
            "Port 22\n",
            "subsystem\tsftp   /opt/sftp-server -l INFO -f AUTHPRIV\n",
            "Subsystem sftp /second\n",
            "Subsystem=backup /usr/local/bin/backup --serve\n",
        ),
    );
    let found = find("sftp", &config);
    assert_eq!(
        found.as_deref(),
        Some("/opt/sftp-server -l INFO -f AUTHPRIV")
    );
    let found = find("backup", &config);
    assert_eq!(found.as_deref(), Some("/usr/local/bin/backup --serve"));
    // a config that is read and has no such subsystem: sshd would refuse it.
    assert_eq!(find("nosuch", &config), None);
}

#[test]
fn included_files_count_in_their_order_and_match_blocks_do_not() {
    let dir = runtime_dir();
    let parts = dir.join("sshd_config.d");
    std::fs::create_dir(&parts).unwrap();
    write(&parts, "20-later.conf", "Subsystem sftp /later\n");
    write(&parts, "10-first.conf", "Subsystem sftp /first\n");
    write(&parts, "10-first.conf.bak", "Subsystem sftp /backup\n");
    let config = write(
        &dir,
        "sshd_config",
        &format!(
            "Include {}/*.conf\nMatch User other\n    Subsystem extra /only-for-other\n",
            parts.display()
        ),
    );
    assert_eq!(find("sftp", &config).as_deref(), Some("/first"));
    assert_eq!(find("extra", &config), None);
}

#[test]
fn a_config_that_cannot_be_read_still_has_sftp_where_the_system_has_it() {
    let dir = runtime_dir();
    let missing = dir.join("missing");
    assert_eq!(find("backup", &missing), None);
    let known = [
        "/usr/lib/openssh/sftp-server",
        "/usr/libexec/openssh/sftp-server",
        "/usr/libexec/sftp-server",
        "/usr/lib/ssh/sftp-server",
    ];
    let installed = known.iter().find(|path| Path::new(path).exists());
    assert_eq!(find("sftp", &missing).as_deref(), installed.copied());
    // `internal-sftp` is the same code as `sftp-server`, with the same arguments.
    let config = write(&dir, "sshd_config", "Subsystem sftp internal-sftp -u 022\n");
    let wanted = installed.map(|path| format!("{path} -u 022"));
    assert_eq!(find("sftp", &config), wanted);
}

#[test]
fn accept_env_adds_up_over_includes_and_skips_match_blocks() {
    use ssj_server::sshd_config::accept_env;
    let dir = runtime_dir();
    let part = write(&dir, "part.conf", "AcceptEnv EDITOR\n");
    let config = write(
        &dir,
        "sshd_config",
        &format!(
            "AcceptEnv LANG LC_*\nInclude {}\nMatch User other\n    AcceptEnv SECRET\n",
            part.display()
        ),
    );
    let patterns = accept_env(&config).unwrap();
    assert_eq!(patterns, ["LANG", "LC_*", "EDITOR"]);
    // a config that cannot be read says nothing about the variables.
    assert_eq!(accept_env(&dir.join("missing")), None);
}

// a `Match` block may override the subsystem of the main config for a user, which only sshd
// knows, so it is not found here and sshd is asked.
#[test]
fn a_subsystem_that_a_match_block_names_is_left_to_sshd() {
    let dir = runtime_dir();
    let config = write(
        &dir,
        "sshd_config",
        concat!(
            "Subsystem xxx /bin/sh -c \"exit 23\"\n",
            "Subsystem other /bin/true\n",
            "Match user *\n",
            "    Subsystem xxx /bin/sh -c \"exit 18\"\n",
        ),
    );
    assert_eq!(find("xxx", &config), None);
    assert_eq!(find("other", &config).as_deref(), Some("/bin/true"));
}
