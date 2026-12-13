mod common;

use std::path::Path;

use common::runtime_dir;
use ssj_server::sshd_config::{Login, SshdConfig, subsystem};

/// The login that the tests check `Match` lines against.
fn login() -> Login {
    Login {
        user: Some("me".to_owned()),
        groups: vec!["staff".to_owned()],
        address: Some("192.0.2.5".to_owned()),
        local_address: Some("192.0.2.1".to_owned()),
        local_port: Some("22".to_owned()),
    }
}

fn read(config: &Path) -> SshdConfig {
    SshdConfig::read(config, &login())
}

fn find(name: &str, config: &Path) -> Option<String> {
    subsystem(name, &read(config))
}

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
fn accept_env_adds_up_over_includes_and_the_match_blocks_that_apply() {
    use ssj_server::sshd_config::accept_env;
    let dir = runtime_dir();
    let part = write(&dir, "part.conf", "AcceptEnv EDITOR\n");
    let config = write(
        &dir,
        "sshd_config",
        &format!(
            concat!(
                "AcceptEnv LANG LC_*\nInclude {}\n",
                "Match User other\n    AcceptEnv SECRET\n",
                "Match Group staff Address 192.0.2.0/24\n    AcceptEnv MINE\n",
                "Match Host *.example.com\n    AcceptEnv UNSURE\n",
            ),
            part.display()
        ),
    );
    let patterns = accept_env(&read(&config)).unwrap();
    // a block for another user does not count, nor one that only sshd can check (`Host`).
    assert_eq!(patterns, ["LANG", "LC_*", "EDITOR", "MINE"]);
    // a config that cannot be read says nothing about the variables.
    assert_eq!(accept_env(&read(&dir.join("missing"))), None);
}

// a `Match` block that applies overrides the subsystem of the main config, and one that only sshd
// can check leaves it to sshd.
#[test]
fn a_match_block_overrides_the_subsystem_when_it_applies() {
    let dir = runtime_dir();
    let config = write(
        &dir,
        "sshd_config",
        concat!(
            "Subsystem xxx /bin/sh -c \"exit 23\"\n",
            "Subsystem other /bin/true\n",
            "Match user m*,!root\n",
            "    Subsystem xxx /bin/sh -c \"exit 18\"\n",
            "Match LocalPort 2222\n",
            "    Subsystem other /bin/false\n",
            "Match Host gateway\n",
            "    Subsystem third /bin/false\n",
        ),
    );
    assert_eq!(
        find("xxx", &config).as_deref(),
        Some("/bin/sh -c \"exit 18\"")
    );
    assert_eq!(find("other", &config).as_deref(), Some("/bin/true"));
    assert_eq!(find("third", &config), None);
}
