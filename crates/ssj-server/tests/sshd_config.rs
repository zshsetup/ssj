mod common;

use std::path::Path;

use common::runtime_dir;
use ssj_server::sshd_config::{Login, SshdConfig, subsystem};

/// Returns the login for the `Match` tests.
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
    // sshd would refuse an unknown subsystem.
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
    // `internal-sftp` runs as `sftp-server` with the same arguments.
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
    // neither a block for another user nor a `Host` block counts.
    assert_eq!(patterns, ["LANG", "LC_*", "EDITOR", "MINE"]);
    // an unreadable config gives no patterns.
    assert_eq!(accept_env(&read(&dir.join("missing"))), None);
}

// an applying `Match` block overrides the main config, and an unknown one leaves it to sshd.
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

#[test]
fn the_forwards_follow_allow_tcp_forwarding_permit_open_and_permit_listen() {
    use ssj_proto::stream::{ListenAt, Target};
    use ssj_server::sshd_config::forwarding;
    let tcp = |host: &str, port| Target::Tcp {
        host: host.to_owned(),
        port,
    };
    let at = |host: Option<&str>, port| ListenAt::Tcp {
        host: host.map(str::to_owned),
        port,
    };
    let rules = |text: &str| {
        let dir = runtime_dir();
        forwarding(&read(&write(&dir, "sshd_config", text)))
    };

    // without a line, sshd allows all.
    let all = rules("Port 22\n");
    assert!(all.may_open(&tcp("db", 5432)).is_ok() && all.may_listen(&at(None, 0)).is_ok());

    let local = rules("AllowTcpForwarding local\n");
    assert!(local.may_open(&tcp("db", 5432)).is_ok());
    assert_eq!(
        local.may_listen(&at(None, 8080)),
        Err("administratively prohibited")
    );
    assert!(
        rules("DisableForwarding yes\n")
            .may_open(&Target::Unix("/s".to_owned()))
            .is_err()
    );

    let permit = rules("PermitOpen db:5432 [::1]:22 *:80\nPermitListen 8080 localhost:9000\n");
    assert!(permit.may_open(&tcp("db", 5432)).is_ok());
    assert!(permit.may_open(&tcp("::1", 22)).is_ok());
    assert!(permit.may_open(&tcp("anyhost", 80)).is_ok());
    assert!(permit.may_open(&tcp("db", 5433)).is_err());
    assert!(permit.may_listen(&at(None, 8080)).is_ok());
    assert!(permit.may_listen(&at(Some("localhost"), 9000)).is_ok());
    assert!(permit.may_listen(&at(Some("127.0.0.1"), 9000)).is_err());
    // port 0 needs `*`.
    assert!(permit.may_listen(&at(None, 0)).is_err());
    assert!(rules("PermitListen *\n").may_listen(&at(None, 0)).is_ok());
    assert!(rules("PermitOpen none\n").may_open(&tcp("db", 1)).is_err());

    // `PermitOpen` compares hosts exactly, and sshd refuses a bare port or port 0.
    let exact = rules("PermitOpen db*:5432\n");
    assert!(exact.may_open(&tcp("db*", 5432)).is_ok());
    assert!(exact.may_open(&tcp("dbx", 5432)).is_err());
    assert!(rules("PermitOpen db:1\n").may_open(&tcp("DB", 1)).is_err());
    assert!(
        rules("PermitOpen 5432\n")
            .may_open(&tcp("db", 5432))
            .is_err()
    );
    assert!(rules("PermitOpen db:0\n").may_open(&tcp("db", 0)).is_err());

    // `PermitListen` takes patterns, lowercases the asked host, and reads `*` as no address.
    let pattern = rules("PermitListen 127.0.0.*:9000 *:9001 localhost:9002\n");
    assert!(pattern.may_listen(&at(Some("127.0.0.1"), 9000)).is_ok());
    assert!(pattern.may_listen(&at(Some("*"), 9001)).is_ok());
    assert!(pattern.may_listen(&at(Some("*"), 9002)).is_err());
    assert!(pattern.may_listen(&at(Some("LOCALHOST"), 9002)).is_ok());

    // an applying block overrides the main config, and an unknown one counts as its strictest.
    let matched = rules("PermitOpen db:1\nMatch User me\n    PermitOpen db:2\n");
    assert!(matched.may_open(&tcp("db", 2)).is_ok() && matched.may_open(&tcp("db", 1)).is_err());
    let other = rules("PermitOpen db:1\nMatch User you\n    PermitOpen db:2\n");
    assert!(other.may_open(&tcp("db", 1)).is_ok() && other.may_open(&tcp("db", 2)).is_err());
    let unsure = rules("Match Host gateway\n    AllowTcpForwarding remote\n    PermitOpen db:2\n");
    assert!(unsure.may_open(&tcp("db", 2)).is_err());
    assert!(unsure.may_listen(&at(None, 8080)).is_ok());
}
