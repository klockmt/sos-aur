use std::os::unix::fs::PermissionsExt;

use super::*;
use crate::private_dir::PrivateDir;
use crate::test_fakes::FakeRunner;

/// Stand-ins for the programs, and a host resolv.conf with a local stub.
struct Fixture {
    root: PrivateDir,
}

impl Fixture {
    fn new(programs: &[&str]) -> Self {
        let root = PrivateDir::create(&std::env::temp_dir()).expect("dir");
        for name in programs {
            let file = root.path().join(name);
            fs::write(&file, "").expect("program");
            fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        fs::write(root.path().join("host.conf"), "nameserver 127.0.0.53\n").expect("conf");
        Self { root }
    }

    fn prepare(&self) -> io::Result<Network> {
        self.prepare_with(false)
    }

    fn prepare_with(&self, no_ipv6: bool) -> io::Result<Network> {
        let runner = FakeRunner::replying([
            FakeRunner::says("local 10.0.0.2 dev eth0"),
            FakeRunner::says("local ::1 dev lo"),
        ]);
        let resolv_conf = self.root.path().join("host.conf");
        let host = HostNetwork {
            search_path: self.root.path().as_os_str(),
            resolv_conf: &resolv_conf,
            no_ipv6,
        };
        Network::prepare(self.root.path(), &host, &runner)
    }
}

fn line(network: &Network) -> String {
    let command = network.around(&["bwrap".into(), "--unshare-all".into()]);
    let program = command.get_program().to_string_lossy().into_owned();
    let args = command.get_args().map(|arg| arg.to_string_lossy());
    format!("{program} {}", args.collect::<Vec<_>>().join(" "))
}

#[test]
fn pasta_dies_with_us_and_opens_no_way_to_this_machine() {
    let fixture = Fixture::new(&["pasta", "setpriv"]);
    let line = line(&fixture.prepare().expect("prepare"));
    let dir = fixture.root.path().display().to_string();
    let started = format!("{dir}/setpriv --pdeathsig KILL -- {dir}/pasta --config-net");
    assert!(line.starts_with(&started), "{line}");
    for wanted in [
        "--tcp-ports none --udp-ports none --tcp-ns none --udp-ns none",
        "--map-host-loopback none --map-guest-addr none --no-map-gw --no-splice",
        "--dns-forward 169.254.1.53 --dns-host 127.0.0.53",
        "--log-file",
        "169.254.1.53 bwrap --unshare-all",
    ] {
        assert!(line.contains(wanted), "{wanted}: {line}");
    }
    assert!(!line.contains("--no-ndp"), "{line}");
}

#[test]
fn without_ipv6_nothing_of_it_is_set_up() {
    let fixture = Fixture::new(&["pasta", "setpriv"]);
    let host = "nameserver ::1\nnameserver 127.0.0.1\nsearch a.example\n";
    fs::write(fixture.root.path().join("host.conf"), host).expect("conf");
    let network = fixture.prepare_with(true).expect("prepare");
    let conf = fs::read_to_string(&network.resolv_conf).expect("conf");
    assert_eq!(conf, "nameserver 169.254.1.53\nsearch a.example\n");
    let line = line(&network);
    assert!(line.contains(" --ipv4-only "), "{line}");
    assert!(!line.contains("fd00:"), "{line}");
    let network = fixture.prepare().expect("prepare");
    assert!(!self::line(&network).contains("--ipv4-only"));
}

#[test]
fn the_filter_and_resolv_conf_are_written() {
    let fixture = Fixture::new(&["pasta", "setpriv"]);
    let network = fixture.prepare().expect("prepare");
    let rules = fs::read_to_string(fixture.root.path().join("rules.nft")).expect("rules");
    assert!(rules.contains("10.0.0.2/32"), "{rules}");
    let conf = fs::read_to_string(&network.resolv_conf).expect("conf");
    assert_eq!(conf, "nameserver 169.254.1.53\n");
}

#[test]
fn a_missing_program_names_its_package() {
    for (present, package) in [(["setpriv"], "passt"), (["pasta"], "util-linux")] {
        let error = Fixture::new(&present).prepare().expect_err("refused");
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        let why = error.to_string();
        assert!(why.contains(&format!("the {package} package")), "{why}");
    }
}

#[test]
fn the_setup_stops_when_the_filter_does_not_load() {
    let load = SETUP.find("nft -f \"$1\" || exit 125").expect("load");
    assert!(load < SETUP.find("exec \"$@\"").expect("exec"));
}
