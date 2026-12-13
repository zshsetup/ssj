//! The start of a connection: the server on the host, the environment, and the transports.

use std::ffi::OsString;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use ssj_net::Identity;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use ssj_net::relay::{RelayKeys, random_secret};
use ssj_proto::bootstrap::{CHOICE_EXIT_CODE, Connect, Launch, Prestart, Program};
use ssj_proto::control::{SessionInfo, SessionState};
use ssj_proto::{Env, EnvFilter};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;

use super::client::run_session;
use super::sessions::{Picked, pick_session, session_infos};
use super::{
    ATTEMPT_TIMEOUT, Announce, FIRST_ATTEMPT_TIMEOUT, Finished, Io, Params, STREAM_DEAD_AFTER,
    Tier, hangup_signals, notice, say,
};
use crate::bootstrap::{Remote, Spawned, StartError, run_remote, spawn_server, start_server};
use crate::cli::{Args, LocalEcho, Relay, Transport};
use crate::config::Config;
use crate::install::{Decision, confirm, decide, install, interactive};
use crate::relay::{self, Failure, Hop};
use crate::status::{LineStatus, Status, TitleStatus};
use crate::terminal::{RawMode, window_size};
use crate::tunnel::{Held, Kind, SshConfig, login_overrides, ssh_config_of, with_held};
use crate::vlog;

/// Returns the agent socket to forward, or `None` if the user did not ask for it or there is no
/// usable agent.
fn agent_socket(forward: bool, socket: Option<OsString>) -> Option<PathBuf> {
    socket
        .map(PathBuf::from)
        .filter(|path| forward && path.is_absolute())
}

/// Returns whether the agent is forwarded, and the socket that `ForwardAgent` names.
fn agent_wanted(ssh: Option<&SshConfig>) -> (bool, Option<OsString>) {
    let from_ssh = ssh.filter(|config| config.forward_agent);
    let socket = match from_ssh.and_then(|config| config.agent_socket.as_deref()) {
        Some(named) => crate::tunnel::named_agent_socket(named, |name| std::env::var_os(name)),
        None => std::env::var_os("SSH_AUTH_SOCK"),
    };
    (from_ssh.is_some(), socket)
}

/// Selected variables of the local environment, see [`send_patterns`].
fn local_env(ssh: Option<&SshConfig>) -> Env {
    // a real answer has the host name; without one there are no patterns of ssh, which is not the
    // same as an answer without `SendEnv` lines.
    let from_ssh = ssh
        .filter(|config| config.hostname.is_some())
        .map(|config| config.send_env.clone());
    vlog!(2, "SendEnv of ssh: {from_ssh:?}");
    let filter = send_patterns(from_ssh);
    let vars = std::env::vars_os()
        .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)));
    let (env, left_out) = selected_env(vars, &filter);
    if !left_out.is_empty() {
        vlog!(
            1,
            "not sent, beyond what a session takes: {}",
            left_out.join(", ")
        );
    }
    env
}

/// Returns the `SendEnv` patterns of `ssh -G`, or `TERM`, `LANG`, and `LC_*` without a usable
/// answer.
fn send_patterns(from_ssh: Option<Vec<String>>) -> EnvFilter {
    from_ssh
        .and_then(|patterns| EnvFilter::new(patterns).ok())
        .unwrap_or_else(EnvFilter::default_patterns)
}

/// Returns the variables that `filter` selects, always with `TERM`, and the names left out.
///
/// `ssh` sends `TERM` with the terminal request. Invalid variables and those beyond the limits are
/// left out, as sshd does. `TERM` comes first, then exact names, then the others.
fn selected_env(
    vars: impl IntoIterator<Item = (String, String)>,
    filter: &EnvFilter,
) -> (Env, Vec<String>) {
    let named = |name: &str| filter.patterns().iter().any(|pattern| pattern == name);
    let mut vars: Vec<(String, String)> = vars
        .into_iter()
        .filter(|(name, _)| name == "TERM" || filter.matches(name))
        .collect();
    vars.sort_by(|(a, _), (b, _)| {
        let rank = |name: &str| (name != "TERM", !named(name));
        rank(a).cmp(&rank(b)).then_with(|| a.cmp(b))
    });
    let (mut kept, mut left_out, mut total) = (Vec::new(), Vec::new(), 0);
    for (name, value) in vars {
        let size = name.len() + value.len();
        let fits = kept.len() < Env::MAX_VARS && total + size <= Env::MAX_TOTAL;
        if fits && Env::new(vec![(name.clone(), value.clone())]).is_ok() {
            total += size;
            kept.push((name, value));
        } else {
            left_out.push(name);
        }
    }
    let env = Env::new(kept).expect("each variable is valid and the whole is within the limits");
    (env, left_out)
}

async fn resolve(host: &str, port: u16) -> Result<SocketAddr, String> {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("cannot resolve {host}: {e}"))?
        .next()
        .ok_or_else(|| format!("{host} has no address"))
}

/// The arguments of the first start of the server, and whether `--reuse` is among them.
fn first_arguments(args: &Args, extra: &[String]) -> (Vec<String>, bool) {
    // with several sessions to join and a person at the terminal, the server hands the choice back.
    let mut extra = extra.to_vec();
    // `--reuse` may start a session, and a bare `--attach` cannot name one.
    let reuse = extra.iter().any(|word| word == "--reuse");
    let choosing = (reuse || extra == ["--attach"]) && interactive() && !args.batch;
    if choosing {
        extra.push("--choose".to_owned());
    }
    (extra, reuse)
}

/// Starts the server. If it is missing, installs it when the policy and the user agree. `spawned`
/// is the `ssh` of the first start, which was begun before its input was known.
async fn start_or_install(
    args: &Args,
    config: &Config,
    fingerprint: &[u8; 32],
    extra: &[String],
    prestart: Option<&Prestart>,
    spawned: Option<Spawned>,
) -> Result<(Connect, Option<Held>), String> {
    vlog!(
        1,
        "starting the server on {} through {}",
        args.destination,
        args.ssh_command[0]
    );
    let (extra, reuse) = first_arguments(args, extra);
    let extra = &extra[..];
    match start_server(args, fingerprint, extra, prestart, spawned).await {
        Ok(connect) => Ok(connect),
        Err(StartError::Failed(message)) => Err(message),
        Err(StartError::NoSubsystem) => Err(ask_sshd(args)),
        Err(StartError::Choose(sessions)) => {
            choose_and_start(args, fingerprint, prestart, sessions, reuse).await
        }
        // only `ssjs attach` needs a session; `--name` and `--auto-attach` may start one.
        Err(StartError::Missing) if extra.first().is_some_and(|word| word == "--attach") => {
            Err(format!(
                "ssj-server is not installed on {}, so no session runs there",
                args.destination
            ))
        }
        Err(StartError::Missing) => {
            vlog!(1, "the server is not installed on the host");
            let policy = args.auto_install.unwrap_or(config.auto_install);
            match decide(policy, &args.destination, interactive(), confirm) {
                Decision::Skip(message) => Err(message),
                Decision::Install => {
                    let path = install(args).await?;
                    eprintln!("ssj: installed {path}");
                    match start_server(args, fingerprint, extra, prestart, None).await {
                        Ok(connect) => Ok(connect),
                        Err(StartError::Missing) => {
                            Err("the server is still missing after the installation".to_owned())
                        }
                        Err(StartError::Failed(message)) => Err(message),
                        Err(StartError::NoSubsystem) => Err(ask_sshd(args)),
                        Err(StartError::Choose(_)) => {
                            Err("the host has no session to choose from".to_owned())
                        }
                    }
                }
            }
        }
    }
}

/// Asks which of the sessions to join, or whether to start another, and starts the server for
/// that answer.
async fn choose_and_start(
    args: &Args,
    fingerprint: &[u8; 32],
    prestart: Option<&Prestart>,
    sessions: Vec<SessionInfo>,
    allow_new: bool,
) -> Result<(Connect, Option<Held>), String> {
    let title = format!(
        "ssj: {} sessions on {} {}. Which one?",
        sessions.len(),
        args.destination,
        if allow_new {
            "have no client"
        } else {
            "are running"
        }
    );
    let extra = match pick_session(title, sessions, allow_new).await {
        Picked::Cancelled => return Err("cancelled".to_owned()),
        Picked::Session(id) => {
            vlog!(1, "joining the session {id}");
            vec!["--attach".to_owned(), id]
        }
        Picked::New => {
            vlog!(1, "starting a new session");
            Vec::new()
        }
    };
    match start_server(args, fingerprint, &extra, prestart, None).await {
        Ok(connect) => Ok(connect),
        Err(StartError::Failed(message)) => Err(message),
        Err(StartError::NoSubsystem) => Err(ask_sshd(args)),
        Err(StartError::Missing | StartError::Choose(_)) => {
            Err("the session is gone; run the command again".to_owned())
        }
    }
}

/// Runs the real `ssh` for a subsystem that sshd may know, and returns only the error.
fn ask_sshd(args: &Args) -> String {
    vlog!(
        1,
        "the server has no such subsystem: running ssh, which asks sshd"
    );
    crate::real_ssh::exec(&args.ssh_command, &args.ssh_words)
}

/// Runs `--kill` or `--detach` on the host. Without an id, and with a person at the terminal,
/// several sessions are offered in a menu.
pub(super) async fn run_choosing(
    args: &Args,
    flag: &str,
    id: Option<String>,
    question: &str,
) -> Result<Remote, String> {
    let mut extra = vec![flag.to_owned()];
    extra.extend(id.clone());
    // a person is asked when there is no id, and when the id or name fits several sessions
    let choosing = interactive() && !args.batch;
    if choosing {
        extra.push("--choose".to_owned());
    }
    let mut remote = run_remote(args, &extra, "").await?;
    if choosing && remote.status.code() == Some(i32::from(CHOICE_EXIT_CODE)) {
        let mut sessions = session_infos(&remote.stdout);
        if flag == "--detach" {
            // only a session with a client can be detached.
            sessions.retain(|s| s.state == SessionState::Connected);
        }
        let id = match sessions.len() {
            0 => return Err("no client is connected".to_owned()),
            1 => sessions[0].id.as_str().to_owned(),
            n => {
                let title = format!("ssj: {n} sessions on {}. {question}", args.destination);
                match pick_session(title, sessions, false).await {
                    Picked::Session(id) => id,
                    _ => return Err("cancelled".to_owned()),
                }
            }
        };
        remote = run_remote(args, &[flag.to_owned(), id], "").await?;
    }
    Ok(remote)
}

/// Looks up the address that UDP will use, while the `ssh` of the bootstrap is still busy, so that
/// the start does not wait for it afterwards.
async fn udp_address(args: &Args, config: Option<&SshConfig>) -> Option<IpAddr> {
    if !udp_tried(args.transport, config) {
        return None;
    }
    let host = udp_host(args, config);
    let address = resolve(&host, 0).await.ok().map(|addr| addr.ip());
    vlog!(2, "the address of {host} for UDP: {address:?}");
    address
}

/// Whether UDP to the server is among the tiers, as far as `ssh -G` tells before the start: not
/// behind a jump host or a `ProxyCommand` (unless asked for), whose host may have no address here.
fn udp_tried(choice: Transport, config: Option<&SshConfig>) -> bool {
    let jump = config.is_some_and(|c| c.jump);
    crate::tunnel::tier_order(choice, jump, true).contains(&Kind::Udp)
}

/// The address of the server: the one given, else the `HostName` of the `ssh` configuration (the
/// destination may be an alias), else the destination itself.
fn udp_host(args: &Args, config: Option<&SshConfig>) -> String {
    args.udp_host
        .clone()
        .or_else(|| config.and_then(|c| c.hostname.clone()))
        .unwrap_or_else(|| args.host().to_owned())
}

async fn build_tiers(
    args: &Args,
    connect: &Connect,
    config: Option<&SshConfig>,
    address: Option<IpAddr>,
    relay: Option<(SocketAddr, RelayKeys)>,
    linked: &Arc<AtomicBool>,
) -> Result<Vec<Tier>, String> {
    let choice = args.transport;
    // UDP does not travel through a jump host, so it is not even tried there.
    let udp_possible = matches!(choice, Transport::Auto | Transport::Udp) && connect.udp.is_some();
    let config = config.filter(|_| udp_possible);
    let jump = choice == Transport::Auto && config.is_some_and(|c| c.jump);
    let order = crate::tunnel::tier_order(choice, jump, connect.udp.is_some());
    let mut tiers = Vec::new();
    let mut notes = Vec::new();
    // UDP to the jump host comes first, and the `ssh` channel is behind it as always
    if let Some((addr, keys)) = relay {
        tiers.push(Tier::Relay { addr, keys });
    }
    for kind in order {
        match kind {
            Kind::Udp => {
                let port = connect.udp.expect("offered");
                // the address of the server: the one given, else the `HostName` of the `ssh`
                // configuration (the destination may be an alias), else the destination itself.
                let host = udp_host(args, config);
                let found = match address {
                    Some(ip) => Ok(SocketAddr::new(ip, port)),
                    None => resolve(&host, port).await,
                };
                match found {
                    Ok(addr) => tiers.push(Tier::Udp {
                        addr,
                        resolver: Some(Box::new(move || {
                            let host = host.clone();
                            Box::pin(async move { resolve(&host, port).await })
                        })),
                    }),
                    Err(message) => notes.push(message),
                }
            }
            Kind::Stdio => tiers.push(crate::tunnel::stdio_tier(
                args,
                &connect.id,
                ATTEMPT_TIMEOUT,
                linked.clone(),
            )),
        }
    }
    if tiers.is_empty() {
        match choice {
            Transport::Udp if connect.udp.is_none() => {
                notes.push("the server offers no UDP port".to_owned())
            }
            _ => {}
        }
        return Err(notes.join("; "));
    }
    Ok(tiers)
}

/// Replaces the dial of each stream tier with an error, since a new `ssh` would run the
/// `ProxyCommand` again.
fn without_new_logins(tiers: Vec<Tier>) -> Vec<Tier> {
    tiers
        .into_iter()
        .map(|tier| match tier {
            Tier::Stream { name, .. } => Tier::Stream {
                name,
                dial: Box::new(|| {
                    Box::pin(async { Err("a new ssh would run the ProxyCommand again".to_owned()) })
                }),
            },
            tier => tier,
        })
        .collect()
}

fn with_first_stream_held(mut tiers: Vec<Tier>, held: Option<Held>) -> Vec<Tier> {
    let Some(held) = held else {
        return tiers;
    };
    if let Some(at) = tiers.iter().position(|t| matches!(t, Tier::Stream { .. })) {
        let tier = tiers.remove(at);
        tiers.insert(at, with_held(tier, held, ATTEMPT_TIMEOUT));
    }
    tiers
}

/// What is needed to run a relay on the first jump host.
struct RelayPlan {
    hop: Hop,
    /// The jump hosts after the first, as `ssh -J` takes them.
    rest: Vec<String>,
    hop_config: SshConfig,
    secret: [u8; 32],
    /// The agent of this machine is offered to the jump host, for the login from there.
    agent: bool,
}

/// Longest chain of jump hosts that is followed through the configuration of `ssh`.
const MAX_CHAIN: usize = 6;

/// A jump host as it is written for `-J` on a host that does not have the aliases of this
/// machine: `user@host:port` from what `ssh -G` says.
fn resolved_hop(spec: &str, config: &SshConfig) -> Option<String> {
    let hop = Hop::parse(spec)?;
    let host = config.hostname.as_deref().unwrap_or_else(|| hop.host());
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let user = config.user.clone().or_else(|| {
        hop.destination
            .split_once('@')
            .map(|(user, _)| user.to_owned())
    });
    let port = config.port.or(hop.port);
    Some(format!(
        "{}{host}{}",
        user.map_or_else(String::new, |user| format!("{user}@")),
        port.map_or_else(String::new, |port| format!(":{port}"))
    ))
}

/// Decides whether a relay is used, and for which jump host.
///
/// The first jump host is the first one that `ssh` would connect to: a jump host whose own
/// configuration has a `ProxyJump` stands behind that one, and so on. The hosts after it are
/// written out (`user@host:port`), since the aliases of this machine mean nothing there.
async fn relay_plan(args: &Args, target: Option<&SshConfig>) -> Option<RelayPlan> {
    let target = target?;
    if args.relay == Relay::None
        || !matches!(args.transport, Transport::Auto | Transport::Udp)
        || target.proxy_command
    {
        return None;
    }
    let mut chain = target.proxy_jump.clone();
    let mut depth = 0;
    let (hop, hop_config) = loop {
        let first = chain.first()?.clone();
        let Some(hop) = Hop::parse(&first) else {
            vlog!(
                1,
                "the jump host {first:?} is not one that the relay can use"
            );
            return None;
        };
        let config = ssh_config_of(args, &hop.destination, &hop.port_args())
            .await
            .unwrap_or_default();
        if config.proxy_command {
            vlog!(1, "{first} is reached by a proxy command: no relay");
            return None;
        }
        // a jump host that names itself (`-J` in `ssh_command` reaches every host) is the first
        let behind = config.proxy_jump.first().is_some_and(|next| next != &first);
        if behind && depth < MAX_CHAIN {
            depth += 1;
            chain.splice(0..1, config.proxy_jump.iter().cloned().chain([first]));
            continue;
        }
        break (hop, config);
    };
    let mut rest = Vec::new();
    for spec in &chain[1..] {
        let hop = Hop::parse(spec)?;
        let config = ssh_config_of(args, &hop.destination, &hop.port_args())
            .await
            .unwrap_or_default();
        rest.push(resolved_hop(spec, &config)?);
    }
    vlog!(
        1,
        "relay: first jump host {}, then {:?}",
        hop.destination,
        rest
    );
    let secret = random_secret().ok()?;
    Some(RelayPlan {
        agent: hop_config.forward_agent || target.forward_agent,
        rest,
        hop,
        hop_config,
        secret,
    })
}

/// Variable that selects the [`ProxyPolicy`].
const PROXY_COMMAND_VAR: &str = "SSJ_PROXY_COMMAND";

/// Policy for a host behind a `ProxyCommand`, which every new `ssh` runs again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProxyPolicy {
    /// The session runs on the login `ssh` without reconnects (the default).
    Once,
    /// The connection is refused.
    Refuse,
    /// Reconnects run the command again, for tests.
    Allow,
}

impl ProxyPolicy {
    fn parse(value: Option<&std::ffi::OsStr>) -> Result<Self, String> {
        match value.map(|value| value.to_str()) {
            None => Ok(Self::Once),
            Some(Some("" | "once")) => Ok(Self::Once),
            Some(Some("refuse")) => Ok(Self::Refuse),
            Some(Some("allow")) => Ok(Self::Allow),
            Some(_) => Err(format!(
                "{PROXY_COMMAND_VAR} must be \"once\", \"refuse\", or \"allow\""
            )),
        }
    }
}

/// Returns the host whose `ProxyCommand` runs on the way: the destination or the first jump host.
///
/// Later jump hosts do not count, since `-J` overrides their `ProxyCommand`.
async fn proxied_by(args: &Args, target: &SshConfig) -> Option<String> {
    if target.proxy_command {
        return Some(args.destination.clone());
    }
    let mut first = target.proxy_jump.first()?.clone();
    for _ in 0..=MAX_CHAIN {
        let hop = Hop::parse(&first)?;
        let config = ssh_config_of(args, &hop.destination, &hop.port_args()).await?;
        if config.proxy_command {
            return Some(format!("the jump host {first} of {}", args.destination));
        }
        match config.proxy_jump.first() {
            Some(next) if next != &first => first = next.clone(),
            _ => return None,
        }
    }
    None
}

/// Applies the [`ProxyPolicy`], and returns `Ok(true)` when the session must not reconnect.
///
/// # Errors
///
/// Returns `Err` for an unknown policy, and for a `ProxyCommand` with the policy `refuse`.
async fn check_proxy_command(args: &Args, ssh: Option<&SshConfig>) -> Result<bool, String> {
    let policy = ProxyPolicy::parse(std::env::var_os(PROXY_COMMAND_VAR).as_deref())?;
    if policy == ProxyPolicy::Allow {
        return Ok(false);
    }
    let Some(ssh) = ssh else {
        return Ok(false);
    };
    let Some(host) = proxied_by(args, ssh).await else {
        return Ok(false);
    };
    if policy == ProxyPolicy::Refuse {
        return Err(format!(
            "{host} is reached by a ProxyCommand, which every reconnect would run again; use \
             ProxyJump in place of `ssh -W %h:%p jump`, or ssh ({PROXY_COMMAND_VAR}=once runs \
             the session without reconnects, allow with them)"
        ));
    }
    vlog!(
        1,
        "{host} is reached by a ProxyCommand: the session stays on this ssh and does not reconnect"
    );
    Ok(true)
}

/// The command `install`: puts the server on the destination, and on the first jump host as well
/// when a relay would run there. Returns what was installed, and where.
pub(super) async fn install_everywhere(args: &Args) -> Result<Vec<String>, String> {
    let mut done = vec![format!("{}: {}", args.destination, install(args).await?)];
    let ssh = crate::tunnel::ssh_config(args).await;
    if let Some(plan) = relay_plan(args, ssh.as_ref()).await {
        let mut jump = args.clone();
        jump.destination.clone_from(&plan.hop.destination);
        jump.ssh_port = plan.hop.port;
        let path = install(&jump).await.map_err(|e| {
            format!(
                "{} was installed, but {}: {e}",
                done[0], plan.hop.destination
            )
        })?;
        done.push(format!("{}: {path}", plan.hop.destination));
    }
    Ok(done)
}

/// Completes the relay once the session is known: installs the server on the jump host if that is
/// the policy, tells the relay how to reach the destination, and returns the UDP address and keys
/// for the tier. `None` leaves the session to the `ssh` channel.
async fn finish_relay(
    args: &Args,
    config: &Config,
    plan: Option<RelayPlan>,
    started: Option<Result<relay::Started, Failure>>,
    target: Option<&SshConfig>,
    connect: &Connect,
) -> Option<(SocketAddr, RelayKeys, Arc<Notify>)> {
    let (plan, mut started, target) = (plan?, started?, target?);
    let asks = args.relay == Relay::First;
    if matches!(started, Err(Failure::Missing)) && asks {
        let policy = args.auto_install.unwrap_or(config.auto_install);
        match decide(policy, &plan.hop.destination, interactive(), confirm) {
            Decision::Install => {
                let mut jump = args.clone();
                jump.destination.clone_from(&plan.hop.destination);
                jump.ssh_port = plan.hop.port;
                match install(&jump).await {
                    Ok(path) => {
                        eprintln!("ssj: installed {path}");
                        started = relay::begin(
                            args,
                            &plan.hop,
                            &plan.secret,
                            plan.agent,
                            &login_overrides(&plan.hop_config),
                        )
                        .await;
                    }
                    Err(message) => say(args, &format!("ssj: {message}")),
                }
            }
            Decision::Skip(message) => {
                say(
                    args,
                    &format!("ssj: {message}; using ssh through the jump host"),
                );
            }
        }
    }
    let started = match started {
        Ok(started) => started,
        Err(failure) => {
            let text = match failure {
                Failure::Missing => "ssj-server is not installed there".to_owned(),
                Failure::Failed(text) => text,
            };
            vlog!(1, "no relay on {}: {text}", plan.hop.destination);
            return None;
        }
    };
    let host = plan
        .hop_config
        .hostname
        .clone()
        .unwrap_or_else(|| plan.hop.host().to_owned());
    let addr = match resolve(&host, started.port).await {
        Ok(addr) => addr,
        Err(message) => {
            vlog!(1, "no relay: {message}");
            return None;
        }
    };
    let command = relay::leg_command(
        args,
        target,
        &udp_host(args, Some(target)),
        &plan.rest,
        &connect.id,
        plan.agent,
    );
    let (loud, quiet, hop) = (asks, args.quiet, plan.hop.destination.clone());
    let ready = Arc::new(Notify::new());
    let tell = ready.clone();
    tokio::spawn(async move {
        // the tier is tried at once, and the relay answers when the leg is up: packets that come
        // earlier wait in the socket. A session that began on the `ssh` channel meanwhile moves
        // to the relay when the leg is up.
        match started.finish(&command).await {
            Ok(()) => {
                vlog!(1, "the relay on {hop} is up");
                tell.notify_one();
            }
            Err(text) => {
                vlog!(1, "the relay on {hop} did not come up: {text}");
                if loud && !quiet {
                    eprintln!("ssj: no relay through {hop}: {text}");
                }
            }
        }
    });
    Some((addr, RelayKeys::client(&plan.secret), ready))
}

/// Container for the forwards of a connection.
struct Forwards {
    /// Accepted connections, also of the master listeners.
    accepted: mpsc::Receiver<crate::forward::Accepted>,
    sender: mpsc::Sender<crate::forward::Accepted>,
    rules: crate::forward::ListenRules,
    /// Listener tasks, which `-O exit` aborts.
    listeners: Vec<tokio::task::JoinHandle<()>>,
    remote: crate::forward::Remote,
}

/// Starts the local listeners and collects the remote forwards.
///
/// # Errors
///
/// Returns `Err` for a failed forward with `ExitOnForwardFailure`.
fn listen_for_forwards(
    args: &Args,
    ssh: Option<&crate::tunnel::SshConfig>,
) -> Result<Forwards, String> {
    let (sender, accepted) = crate::forward::accepted_channel();
    let Some(ssh) = ssh else {
        return Ok(Forwards {
            accepted,
            sender,
            rules: crate::forward::ListenRules::default(),
            listeners: Vec::new(),
            remote: crate::forward::Remote::default(),
        });
    };
    let (listeners, mut failures) = crate::forward::listen(&ssh.forwards, ssh.listen, &sender);
    let (forwards, remote_failures) = crate::forward::remote(&ssh.forwards);
    failures.extend(remote_failures);
    if ssh.exit_on_forward_failure && !failures.is_empty() {
        return Err(failures.join("; "));
    }
    for failure in failures {
        say(args, &format!("ssj: warning: {failure}"));
    }
    let remote = crate::forward::Remote {
        forwards,
        exit_on_failure: ssh.exit_on_forward_failure,
        quiet: args.quiet,
    };
    Ok(Forwards {
        accepted,
        sender,
        rules: ssh.listen,
        listeners,
        remote,
    })
}

/// Moves `-S` to `ssh -G` with `-M`, and keeps the logins off the socket of the master.
fn as_master(args: &mut Args) {
    let mut asked = vec!["-M".to_owned()];
    let mut words = args.ssh_options.iter();
    while let Some(word) = words.next() {
        if word == "-S" {
            asked.push(word.clone());
            asked.extend(words.next().cloned());
        }
    }
    args.forward_options.extend(asked);
    let mut options = crate::tunnel::NOT_A_MASTER.map(str::to_owned).to_vec();
    options.extend(crate::tunnel::login_options(args, true).into_iter().skip(2));
    args.ssh_options = options;
}

/// Returns `args` with the login overrides that the ssh config needs, if it needs any.
fn with_login_overrides(args: &Args, ssh: Option<&SshConfig>) -> Option<Args> {
    let mut config = ssh?.clone();
    // with `-M`, the logins have them already.
    config.control_master &= !args.master;
    let overrides = login_overrides(&config);
    if overrides.is_empty() {
        return None;
    }
    vlog!(
        1,
        "the ssh config changes what a login runs: {overrides:?} for the logins"
    );
    let mut with = args.clone();
    with.ssh_options.splice(0..0, overrides);
    Some(with)
}

/// Returns why the real `ssh` runs a new session in place of `ssj`, if it does.
fn real_ssh_reason(args: &Args, ssh: Option<&SshConfig>) -> Option<String> {
    let ssh = ssh?;
    if let Some(path) = ssh.control_path.as_deref()
        && !args.master
        && !ssh.control_master
        && crate::master::is_ssj_master(path)
    {
        return Some(format!("{} is an ssj master", path.display()));
    }
    let fork = (ssh.fork && !args.fork).then_some("ForkAfterAuthentication");
    let setting = ssh.for_real_ssh.or(fork)?;
    Some(format!(
        "the ssh config sets {setting}, which ssj does not take"
    ))
}

/// Decides what a new session runs, and prints the warning of `ssh`, if any.
fn decide_launch(args: &Args, ssh: Option<&SshConfig>) -> Result<Launch, String> {
    let input_terminal = !args.null_input && std::io::IsTerminal::is_terminal(&std::io::stdin());
    let (launch, warning) = crate::launch::decide(args, ssh, input_terminal)?;
    if args.fork && launch.program == Program::Shell {
        return Err("Cannot fork into background without a command to execute.".into());
    }
    if let Some(warning) = warning {
        say(args, warning);
    }
    Ok(launch)
}

/// Returns the agent socket to forward, with a warning when the agent is missing.
fn forwarded_agent(args: &Args, ssh: Option<&SshConfig>) -> Option<PathBuf> {
    let (forward, socket) = agent_wanted(ssh);
    let agent = agent_socket(forward, socket);
    if forward && agent.is_none() {
        say(
            args,
            "ssj: warning: no agent running (SSH_AUTH_SOCK is not set), so the agent is not \
             forwarded",
        );
    }
    agent
}

/// Exit code and message of a connection that did not start.
type Failed = (u8, String);

/// Container for what the session needs once the server runs.
struct Prepared {
    connect: Connect,
    env: Env,
    tiers: Vec<Tier>,
    /// Whether the first stream tier runs over the login.
    held_stream: bool,
    agent: Option<PathBuf>,
    relay_ready: Option<Arc<Notify>>,
    /// Whether a `ProxyCommand` rules out new logins.
    proxied: bool,
    forwards: Forwards,
    launch: Option<Launch>,
    /// `ControlPath` of the master to start.
    master: Option<PathBuf>,
    compress: bool,
}

/// Starts the server, the forwards, and the relay, and builds the transports.
async fn prepare(
    args: &Args,
    config: &Config,
    extra: &[String],
    fresh: bool,
    identity: &Identity,
    linked: &Arc<AtomicBool>,
) -> Result<Prepared, Failed> {
    // the login takes longer than `ssh -G`, and the server reads its input only after it, so
    // the login starts first and the input follows.
    let mut spawned = spawn_server(args, &first_arguments(args, extra).0).ok();
    let ssh = crate::tunnel::ssh_config(args).await;
    let fixed = with_login_overrides(args, ssh.as_ref());
    if fixed.is_some() {
        // the early login lacks the overrides.
        drop(spawned.take());
    }
    let args = fixed.as_ref().unwrap_or(args);
    if fresh && let Some(reason) = real_ssh_reason(args, ssh.as_ref()) {
        drop(spawned);
        vlog!(1, "{reason}: running ssh");
        return Err((1, crate::real_ssh::exec(&args.ssh_command, &args.ssh_words)));
    }
    let launch = fresh
        .then(|| decide_launch(args, ssh.as_ref()))
        .transpose()
        .map_err(|message| (255, message))?;
    // the login ran the `ProxyCommand` once, so the session stays on it.
    let proxied = check_proxy_command(args, ssh.as_ref())
        .await
        .map_err(|message| (1, message))?;
    vlog!(
        2,
        "ssh -G: HostName {:?}, jump host or proxy: {}",
        ssh.as_ref().and_then(|c| c.hostname.as_deref()),
        ssh.as_ref().is_some_and(|c| c.jump)
    );
    let env = local_env(ssh.as_ref());
    // listening before the session lets `ExitOnForwardFailure` end `ssj` early.
    let forwards = listen_for_forwards(args, ssh.as_ref()).map_err(|message| (255, message))?;
    let agent = forwarded_agent(args, ssh.as_ref());
    let prestart = launch.clone().map(|launch| Prestart {
        size: window_size(),
        env: env.clone(),
        agent: agent.is_some(),
        launch,
    });
    let plan = relay_plan(args, ssh.as_ref()).await;
    let beginning = async {
        let plan = plan.as_ref()?;
        let overrides = login_overrides(&plan.hop_config);
        Some(relay::begin(args, &plan.hop, &plan.secret, plan.agent, &overrides).await)
    };
    let fingerprint = identity.fingerprint();
    let (connect, address, started) = tokio::join!(
        start_or_install(
            args,
            config,
            &fingerprint,
            extra,
            prestart.as_ref(),
            spawned
        ),
        udp_address(args, ssh.as_ref()),
        beginning
    );
    let (connect, held) = connect.map_err(|message| (1, message))?;
    let (relayed, relay_ready) =
        match finish_relay(args, config, plan, started, ssh.as_ref(), &connect).await {
            Some((addr, keys, ready)) => (Some((addr, keys)), Some(ready)),
            None => (None, None),
        };
    vlog!(
        1,
        "the server runs: session {}, udp {:?}",
        connect.id.as_str(),
        connect.udp
    );
    let mut tiers = build_tiers(args, &connect, ssh.as_ref(), address, relayed, linked)
        .await
        .map_err(|message| (1, message))?;
    if proxied {
        tiers = without_new_logins(tiers);
    }
    let held_stream = held.is_some() && tiers.iter().any(|t| matches!(t, Tier::Stream { .. }));
    let tiers = with_first_stream_held(tiers, held);
    vlog!(
        1,
        "transports in order: {}",
        tiers.iter().map(Tier::name).collect::<Vec<_>>().join(", ")
    );
    let master = ssh
        .as_ref()
        .filter(|c| args.master || c.control_master)
        .and_then(|c| c.control_path.clone());
    Ok(Prepared {
        connect,
        env,
        tiers,
        held_stream,
        agent,
        relay_ready,
        proxied,
        forwards,
        launch,
        master,
        compress: ssh.as_ref().is_some_and(|c| c.compression),
    })
}

/// Starts the master of `-M` at `path`, and returns its task and the requests of its clients.
fn start_master(
    path: &Path,
    args: &Args,
    tiers: &[Tier],
    identity: &Identity,
    forwards: &mut Forwards,
) -> Option<(JoinHandle<()>, mpsc::Receiver<crate::master::Command>)> {
    let socket = match crate::master::bind(path) {
        Ok(socket) => socket,
        Err(crate::master::BindError::Exists) => {
            // as `ssh` does, which goes on without the master.
            let shown = path.display();
            say(
                args,
                &format!("ControlSocket {shown} already exists, disabling multiplexing"),
            );
            return None;
        }
        Err(crate::master::BindError::Failed(err)) => {
            say(
                args,
                &format!("ssj: cannot listen on {}: {err}", path.display()),
            );
            return None;
        }
    };
    vlog!(1, "master: listening on {}", path.display());
    let (session, control) = mpsc::channel(8);
    // client sessions run over UDP with the identity of this one.
    let host = tiers.iter().find_map(|tier| match tier {
        Tier::Udp { addr, .. } => Some(addr.ip()),
        _ => None,
    });
    let sessions_of = host.map(|host| crate::master::SessionsOf {
        identity: Arc::new(identity.duplicate()),
        host,
    });
    // an `-N` master without forwards ends with its last client after `-O stop`.
    let carries = !forwards.listeners.is_empty()
        || !forwards.remote.forwards.is_empty()
        || args.stdio_forward.is_some();
    let idle = if args.no_command && !carries {
        crate::master::Idle::Ends
    } else {
        crate::master::Idle::Stays
    };
    let serve = crate::master::serve(
        socket,
        forwards.sender.clone(),
        forwards.rules,
        session,
        sessions_of,
        std::mem::take(&mut forwards.listeners),
        idle,
    );
    Some((tokio::spawn(serve), control))
}

/// Returns the local side of the session: stdio, the window size, and the signals.
fn local_io(
    args: &Args,
    status: Box<dyn Status>,
    forwards: mpsc::Receiver<crate::forward::Accepted>,
    control: Option<mpsc::Receiver<crate::master::Command>>,
) -> Io {
    let (size_tx, resizes) = mpsc::unbounded_channel();
    if let Ok(mut winch) = signal(SignalKind::window_change()) {
        tokio::spawn(async move {
            while winch.recv().await.is_some() {
                if size_tx.send(window_size()).is_err() {
                    break;
                }
            }
        });
    }
    let watch = crate::netwatch::start();
    vlog!(2, "network change sources: {:?}", watch.active);
    Io {
        input: if args.null_input {
            Box::new(tokio::io::empty())
        } else {
            Box::new(tokio::io::stdin())
        },
        output: Box::new(tokio::io::stdout()),
        errors: Box::new(tokio::io::stderr()),
        size: window_size(),
        resizes,
        status,
        hangups: hangup_signals(args.raw),
        net: watch.events,
        forwards,
        stdio: args.stdio_forward.clone().map(crate::forward::stdio),
        background: args.foreground_pid.map(crate::background::Background::new),
        control,
    }
}

/// Reports how the session finished, and returns the exit code.
fn exit_code(result: Result<Finished, String>, args: &Args, rejoin: &str) -> u8 {
    let port = args.ssh_port.map(|p| format!(":{p}")).unwrap_or_default();
    let destination = &args.destination;
    match result {
        Ok(Finished::Exited(code)) => {
            if !args.raw {
                notice(args, &format!("[disconnected from {destination}]"));
            }
            code
        }
        Ok(Finished::HungUp) => 129,
        // as a program that `SIGPIPE` ends.
        Ok(Finished::OutputClosed) => 141,
        Ok(Finished::Detached) => {
            say(
                args,
                &format!(
                    "[detached from session; it keeps running: ssjs attach {destination}{port}]"
                ),
            );
            0
        }
        Ok(Finished::Lost) if args.raw => {
            // only this client could resume a session on pipes.
            say(
                args,
                "[connection lost; the command keeps running on the host, but without a terminal \
                 nothing can join it again]",
            );
            255
        }
        Ok(Finished::Lost) => {
            // as `ssh` ends, but the session keeps running.
            say(
                args,
                &format!(
                    "[connection lost; the session keeps running, and the ProxyCommand runs again \
                     with: ssjs attach {destination}{port} {rejoin}]"
                ),
            );
            255
        }
        Ok(Finished::Forwarded) => 0,
        Ok(Finished::ForwardFailed(message)) => {
            say(args, &format!("ssj: {message}"));
            255
        }
        Err(message) => {
            eprintln!("ssj: {message}");
            1
        }
    }
}

/// With `fresh` the server may start the shell of a new session at once (see `Prestart`).
pub(super) async fn connect_session(
    mut args: Args,
    config: &Config,
    extra: &[String],
    attach: bool,
    fresh: bool,
) -> u8 {
    let identity = Identity::generate();
    // set once the session ran, for the stream logins.
    let linked = Arc::new(AtomicBool::new(false));
    if args.master {
        as_master(&mut args);
    }
    let prepared = match prepare(&args, config, extra, fresh, &identity, &linked).await {
        Ok(prepared) => prepared,
        Err((code, message)) => {
            eprintln!("ssj: {message}");
            return code;
        }
    };
    let Prepared {
        connect,
        env,
        tiers,
        held_stream,
        agent,
        relay_ready,
        proxied,
        mut forwards,
        launch,
        master,
        compress,
    } = prepared;
    // the client follows the launch of a new session.
    if let Some(launch) = &launch {
        args.raw = !launch.terminal;
        args.null_input |= launch.program == Program::Nothing;
    }
    // the name comes from the server, since `ssjs attach` may join a session by id.
    let session_name = connect.name.as_ref().map(|name| name.as_str().to_owned());
    // the command that joins the session again without reconnects.
    let rejoin = session_name
        .clone()
        .unwrap_or_else(|| connect.id.as_str().to_owned());
    // without a terminal on the host, the local one stays as it is.
    let raw = match RawMode::enable() {
        _ if args.raw => {
            crate::terminal::hang_up_on_interrupt();
            None
        }
        Ok(raw) => raw,
        Err(err) => {
            eprintln!("ssj: cannot set up the terminal: {err}");
            return 1;
        }
    };
    // with stdout in a pipe or a file, the status goes to stderr, without local echo.
    let terminal_out = raw.is_some() && std::io::IsTerminal::is_terminal(&std::io::stdout());
    let status: Box<dyn Status> = if terminal_out {
        Box::new(TitleStatus::default())
    } else {
        Box::new(LineStatus { raw: raw.is_some() })
    };
    let (master, control) = master
        .and_then(|path| start_master(&path, &args, &tiers, &identity, &mut forwards))
        .unzip();
    let io = local_io(&args, status, forwards.accepted, control);
    let started = connect.new;
    let result = run_session(
        Params {
            identity,
            connect,
            tiers,
            held_stream,
            relay_ready,
            attempt_timeout: ATTEMPT_TIMEOUT,
            first_attempt_timeout: FIRST_ATTEMPT_TIMEOUT,
            stream_dead_after: STREAM_DEAD_AFTER,
            env,
            // input on pipes is data, in which any byte may occur.
            detach_key: args.detach_key.filter(|_| !args.raw),
            hangup_detaches: !args.raw && std::env::var_os("SSH_TTY").is_some(),
            attach,
            local_echo: terminal_out && args.local_echo == LocalEcho::Auto,
            compress,
            agent,
            announce: (raw.is_some() && !args.quiet).then(|| Announce {
                destination: args.destination.clone(),
                started,
                name: session_name,
            }),
            reconnect: !proxied,
            raw: args.raw,
            remote: forwards.remote,
            linked,
        },
        io,
    )
    .await;
    drop(raw);
    // the master stays while client sessions run, as with `ssh`.
    if let Some(master) = master {
        let _ = master.await;
    }
    exit_code(result, &args, &rejoin)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_proxy_command_variable_takes_three_words_and_defaults_to_once() {
        let parse = |value: Option<&str>| ProxyPolicy::parse(value.map(std::ffi::OsStr::new));
        assert_eq!(parse(None), Ok(ProxyPolicy::Once));
        assert_eq!(parse(Some("")), Ok(ProxyPolicy::Once));
        assert_eq!(parse(Some("once")), Ok(ProxyPolicy::Once));
        assert_eq!(parse(Some("refuse")), Ok(ProxyPolicy::Refuse));
        assert_eq!(parse(Some("allow")), Ok(ProxyPolicy::Allow));
        assert!(parse(Some("ssh")).is_err());
        assert!(parse(Some("Allow")).is_err());
    }

    #[test]
    fn no_address_is_looked_up_for_udp_behind_a_proxy_unless_udp_is_asked_for() {
        let direct = SshConfig::default();
        let proxied = SshConfig {
            jump: true,
            proxy_command: true,
            ..SshConfig::default()
        };
        assert!(udp_tried(Transport::Auto, Some(&direct)));
        assert!(udp_tried(Transport::Auto, None));
        assert!(!udp_tried(Transport::Auto, Some(&proxied)));
        assert!(udp_tried(Transport::Udp, Some(&proxied)));
        assert!(!udp_tried(Transport::Stdio, Some(&direct)));
    }

    fn socket(path: &str) -> Option<OsString> {
        Some(OsString::from(path))
    }

    #[test]
    fn an_agent_is_forwarded_only_when_asked_for_and_present() {
        let path = PathBuf::from("/run/agent.sock");
        assert_eq!(agent_socket(true, socket("/run/agent.sock")), Some(path));
        assert_eq!(agent_socket(false, socket("/run/agent.sock")), None);
        assert_eq!(agent_socket(true, None), None);
        // a relative path cannot be the socket of an agent
        assert_eq!(agent_socket(true, socket("agent.sock")), None);
    }

    fn vars() -> Vec<(String, String)> {
        [
            ("TERM", "xterm-ghostty"),
            ("LC_THEME", "dark"),
            ("HOME", "/h"),
        ]
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .to_vec()
    }

    fn names(filter: Vec<String>) -> Vec<String> {
        let (env, _) = selected_env(vars(), &EnvFilter::new(filter).unwrap());
        env.iter().map(|(name, _)| name.to_owned()).collect()
    }

    #[test]
    fn term_is_sent_even_when_the_user_names_other_variables() {
        assert_eq!(names(vec!["LC_THEME".to_owned()]), ["TERM", "LC_THEME"]);
        assert_eq!(names(vec![]), ["TERM"]);
    }

    fn texts(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn what_ssh_sends_is_sent_and_without_an_answer_the_default_is() {
        let ssh = send_patterns(Some(texts(&["LC_THEME", "A"])));
        assert!(ssh.matches("LC_THEME") && ssh.matches("A"));
        // ssh sends no locale here, and neither does ssj.
        assert!(!ssh.matches("LANG") && !ssh.matches("LC_ALL"));
        let nothing = send_patterns(Some(Vec::new()));
        assert!(!nothing.matches("LANG"));
        let fallback = send_patterns(None);
        assert!(fallback.matches("LANG") && fallback.matches("LC_ALL"));
    }

    #[test]
    fn the_default_selection_does_not_send_a_variable_twice() {
        let (env, _) = selected_env(vars(), &EnvFilter::default_patterns());
        assert_eq!(env.len(), 2);
    }

    #[test]
    fn send_env_of_all_sends_what_fits_and_the_named_variables_first() {
        let mut many: Vec<(String, String)> = (0..100)
            .map(|n| (format!("V{n:03}"), "x".to_owned()))
            .collect();
        many.push(("Z_NAMED".to_owned(), "1".to_owned()));
        many.push(("BAD-NAME".to_owned(), "1".to_owned()));
        many.push(("TERM".to_owned(), "xterm".to_owned()));
        let filter = EnvFilter::new(texts(&["*", "Z_NAMED"])).unwrap();
        let (env, left_out) = selected_env(many, &filter);
        let kept: Vec<&str> = env.iter().map(|(name, _)| name).collect();
        assert_eq!(kept.len(), Env::MAX_VARS);
        assert_eq!(&kept[..3], ["TERM", "Z_NAMED", "V000"]);
        assert!(left_out.contains(&"BAD-NAME".to_owned()) && left_out.contains(&"V099".to_owned()));
    }
}
