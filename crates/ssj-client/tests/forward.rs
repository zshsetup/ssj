use std::path::PathBuf;

use ssj_client::forward::{Endpoint, Forward, parse_stdio_target};
use ssj_client::tunnel::parse_ssh_config;
use ssj_proto::stream::Target;

fn tcp(host: Option<&str>, port: u16) -> Endpoint {
    Endpoint::Tcp {
        host: host.map(str::to_owned),
        port,
    }
}

fn unix(path: &str) -> Endpoint {
    Endpoint::Unix(PathBuf::from(path))
}

#[test]
fn the_forwards_are_read_from_what_ssh_g_prints() {
    // what OpenSSH 10.5 prints for `-L 8080:db:5432 -L 127.0.0.1:9000:/tmp/s -L 7000:[::1]:70
    // -L /tmp/l.sock:db:1 -L *:8081:db:2 -R 2222:localhost:22 -R 1080 -R 0:x:1
    // -R /tmp/r.sock:/tmp/t.sock -D 1081 -D [::1]:1083`, in its order.
    let config = parse_ssh_config(
        "dynamicforward [127.0.0.1]:9000
dynamicforward 1081
dynamicforward [::1]:1083
localforward 8080 [db]:5432
localforward [127.0.0.1]:9000 /tmp/s
localforward 7000 [::1]:70
localforward /tmp/l.sock [db]:1
localforward [*]:8081 [db]:2
remoteforward 2222 [localhost]:22
remoteforward 1080 [socks]:0
remoteforward 0 [x]:1
remoteforward /tmp/r.sock /tmp/t.sock
",
    );
    assert_eq!(
        config.forwards,
        [
            // the -L to a socket shows up as a dynamic forward too, which is dropped.
            Forward::Dynamic {
                listen: tcp(None, 1081)
            },
            Forward::Dynamic {
                listen: tcp(Some("::1"), 1083)
            },
            Forward::Local {
                listen: tcp(None, 8080),
                target: tcp(Some("db"), 5432)
            },
            Forward::Local {
                listen: tcp(Some("127.0.0.1"), 9000),
                target: unix("/tmp/s")
            },
            Forward::Local {
                listen: tcp(None, 7000),
                target: tcp(Some("::1"), 70)
            },
            Forward::Local {
                listen: unix("/tmp/l.sock"),
                target: tcp(Some("db"), 1)
            },
            Forward::Local {
                listen: tcp(Some("*"), 8081),
                target: tcp(Some("db"), 2)
            },
            Forward::Remote {
                listen: tcp(None, 2222),
                target: Some(tcp(Some("localhost"), 22))
            },
            Forward::Remote {
                listen: tcp(None, 1080),
                target: None
            },
            Forward::Remote {
                listen: tcp(None, 0),
                target: Some(tcp(Some("x"), 1))
            },
            Forward::Remote {
                listen: unix("/tmp/r.sock"),
                target: Some(unix("/tmp/t.sock"))
            },
        ]
    );
}

#[test]
fn a_broken_forward_line_is_left_out() {
    for line in [
        "localforward 8080\n",
        "localforward 99999 [db]:1\n",
        "localforward []:80 [db]:1\n",
        "localforward [db:80 [db]:1\n",
        "dynamicforward 1080 [x]:1\n",
        "remoteforward x [h]:1\n",
    ] {
        assert_eq!(parse_ssh_config(line).forwards, [], "{line:?}");
    }
}

#[test]
fn the_target_of_stdio_forwarding_is_a_host_and_port_or_a_socket() {
    let tcp = |host: &str, port| {
        Some(Target::Tcp {
            host: host.to_owned(),
            port,
        })
    };
    assert_eq!(parse_stdio_target("db:5432"), tcp("db", 5432));
    assert_eq!(parse_stdio_target("[::1]:22"), tcp("::1", 22));
    assert_eq!(
        parse_stdio_target("/run/db.sock"),
        Some(Target::Unix("/run/db.sock".to_owned()))
    );
    for bad in [
        "db", ":22", "db:", "db:0", "db:70000", "::1:22", "[]:22", "[::1]22",
    ] {
        assert_eq!(parse_stdio_target(bad), None, "{bad:?}");
    }
}
