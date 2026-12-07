//! Integration tests for every task playbook.
//!
//! Each test runs the real playbook from `ansible/playbooks` through the
//! backend's ansible runner against localhost (`ansible_connection=local`),
//! validates the JSON output with the same typed structs the backend uses
//! when storing results and checks the values for plausibility.
//!
//! Requires `ansible-playbook` in PATH; tests are skipped otherwise.

use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::{path::PathBuf, process::Command, time::Duration};
use symoi::{
    ansible::{Outcome, Runner, Target},
    kinds::*,
};

/// The tests against the shared test target (SYMO_TEST_TARGET) change it
/// (upgrade, autoremove, cleanup): run them one after another.
static TARGET_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn ansible_available() -> bool {
    let ok = Command::new("ansible-playbook").arg("--version").output().is_ok_and(|o| o.status.success());
    if !ok {
        eprintln!("ansible-playbook not found – skipping playbook test");
    }
    ok
}

fn runner() -> Runner {
    Runner {
        bin: "ansible-playbook".into(),
        playbook_dir: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../ansible/playbooks"),
        timeout: Duration::from_secs(600),
        host_key_checking: false,
        custom_playbooks: true,
    }
}

async fn run_kind(kind: TaskKind, params: Value) -> (Outcome, Value) {
    let params = kind.sanitize_params(&params).expect("valid params");
    let outcome = runner().run(&kind.playbook(), &Target::local(), &params).await.expect("runner error");
    assert!(outcome.success, "{} playbook failed: {:?}\n{}", kind, outcome.error, outcome.output);
    let normalized = kind
        .normalize_output(outcome.result.clone().unwrap())
        .unwrap_or_else(|e| panic!("{kind}: {e}\n{:?}", outcome.result));
    (outcome, normalized)
}

async fn run_typed<T: DeserializeOwned>(kind: TaskKind, params: Value) -> T {
    let (_, v) = run_kind(kind, params).await;
    serde_json::from_value(v).unwrap()
}

#[tokio::test]
async fn ping_playbook() {
    if !ansible_available() {
        return;
    }
    let o = runner().run("ping.yml", &Target::local(), &json!({})).await.unwrap();
    assert!(o.success, "{}", o.output);
    assert_eq!(o.result.unwrap(), json!({"pong": true}));
}

#[tokio::test]
async fn cpu_playbook() {
    if !ansible_available() {
        return;
    }
    let d: CpuData = run_typed(TaskKind::Cpu, json!({})).await;
    assert!(d.cpu_count >= 1);
    assert!(d.load1 >= 0.0 && d.load5 >= 0.0 && d.load15 >= 0.0);
    assert!(d.total_procs >= d.running_procs && d.total_procs > 0);
}

#[tokio::test]
async fn memory_playbook() {
    if !ansible_available() {
        return;
    }
    let d: MemoryData = run_typed(TaskKind::Memory, json!({})).await;
    assert!(d.mem_total_kb > 0);
    assert!(d.mem_available_kb <= d.mem_total_kb);
    assert!((0.0..=100.0).contains(&d.mem_used_percent));
    assert!((0.0..=100.0).contains(&d.swap_used_percent));
}

#[tokio::test]
async fn io_pressure_playbook() {
    if !ansible_available() {
        return;
    }
    let d: IoPressureData = run_typed(TaskKind::IoPressure, json!({})).await;
    let psi = std::path::Path::new("/proc/pressure/io").exists();
    if psi {
        assert_eq!(d.method, "psi", "{d:?}");
        assert!(d.available);
        let some = d.some.as_ref().expect("some line");
        assert!((0.0..=100.0).contains(&some.avg60));
        // fast path: no fallback sampling next to PSI
        assert!(d.iowait_pct.is_none() && d.devices.is_empty(), "{d:?}");
    } else {
        assert!(d.some.is_none() && d.full.is_none());
        assert_io_fallback(&d);
    }
}

/// Mirrors the playbook's device filter: top-level /sys/block entries
/// without loop/ram/zram/cdrom noise (empty when /sys is unavailable).
fn whole_disks() -> Vec<String> {
    let Ok(rd) = std::fs::read_dir("/sys/block") else { return Vec::new() };
    let noise = |n: &str| {
        ["loop", "ram", "zram", "sr", "fd"].iter().any(|p| {
            n.strip_prefix(p)
                .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
        })
    };
    let mut names: Vec<String> = rd
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| !noise(n))
        .collect();
    names.sort();
    names
}

/// Check the fallback result against the interfaces this machine exposes.
fn assert_io_fallback(d: &IoPressureData) {
    if std::fs::read_to_string("/proc/stat").is_ok() {
        assert_eq!(d.method, "iowait", "{d:?}");
        let pct = d.iowait_pct.expect("iowait_pct sampled");
        assert!((0.0..=100.0).contains(&pct), "{pct}");
    } else {
        assert_ne!(d.method, "iowait");
        assert!(d.iowait_pct.is_none());
    }
    let disks = whole_disks();
    if disks.is_empty() {
        // no /sys/block: the playbook cannot tell partitions from disks
        assert!(d.devices.iter().all(|dev| (0.0..=100.0).contains(&dev.util_pct)), "{d:?}");
    } else {
        assert!(!d.devices.is_empty(), "expected whole disks {disks:?}, got {:?}", d.devices);
        for dev in &d.devices {
            assert!(disks.contains(&dev.name), "device {} is not a whole disk", dev.name);
            assert!((0.0..=100.0).contains(&dev.util_pct));
        }
        // sorted busiest first
        let utils: Vec<f64> = d.devices.iter().map(|x| x.util_pct).collect();
        assert!(utils.windows(2).all(|w| w[0] >= w[1]));
    }
    assert_eq!(d.available, d.method != "none");
}

/// Force the fallback chain even on kernels with PSI, like
/// `symo_force_cli` for packages.yml: `symo_force_fallback` is a test-only
/// switch that bypasses sanitize_params on purpose.
#[tokio::test]
async fn io_pressure_playbook_fallback_chain() {
    if !ansible_available() {
        return;
    }
    let o = runner().run("io_pressure.yml", &Target::local(), &json!({"symo_force_fallback": true})).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    let d: IoPressureData =
        serde_json::from_value(TaskKind::IoPressure.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    assert!(d.some.is_none() && d.full.is_none(), "no PSI data in fallback mode: {d:?}");
    assert_io_fallback(&d);
}

#[tokio::test]
async fn disk_playbook() {
    if !ansible_available() {
        return;
    }
    let d: DiskData = run_typed(TaskKind::Disk, json!({})).await;
    assert!(!d.filesystems.is_empty());
    let root = d.filesystems.iter().find(|f| f.mount == "/").expect("root filesystem present");
    assert!(root.size_kb > 0);
    assert!((0.0..=100.0).contains(&root.used_percent));
    assert!(d.filesystems.iter().all(|f| f.fstype != "tmpfs"));
}

#[tokio::test]
async fn network_playbook_reachable() {
    if !ansible_available() {
        return;
    }
    let d: NetworkData = run_typed(TaskKind::Network, json!({"target_host": "127.0.0.1", "ping_count": 2})).await;
    assert_eq!(d.target, "127.0.0.1");
    assert!(d.reachable, "{d:?}");
    assert_eq!(d.transmitted, 2);
    assert_eq!(d.received, 2);
    assert_eq!(d.packet_loss_percent, 0.0);
    assert!(d.rtt_avg_ms.is_some());
    assert_eq!(d.port, None);
}

#[tokio::test]
async fn network_playbook_unreachable_and_closed_port() {
    if !ansible_available() {
        return;
    }
    // TEST-NET-1 (RFC 5737) is never routed; port 9 on it is closed/unreachable.
    let d: NetworkData =
        run_typed(TaskKind::Network, json!({"target_host": "192.0.2.1", "ping_count": 1, "check_port": 9})).await;
    assert!(!d.reachable, "{d:?}");
    assert_eq!(d.received, 0);
    assert_eq!(d.packet_loss_percent, 100.0);
    assert_eq!(d.port, Some(9));
    assert_eq!(d.port_open, Some(false));
}

#[tokio::test]
async fn os_info_playbook() {
    if !ansible_available() {
        return;
    }
    let d: OsInfoData = run_typed(TaskKind::OsInfo, json!({})).await;
    assert!(!d.distribution.is_empty() && d.distribution != "unknown");
    let uname = Command::new("uname").arg("-r").output().unwrap();
    assert_eq!(d.kernel, String::from_utf8_lossy(&uname.stdout).trim());
    assert!(d.uptime_seconds > 0);
    assert!(!d.architecture.is_empty());
}

#[tokio::test]
async fn packages_playbook() {
    if !ansible_available() {
        return;
    }
    let d: PackagesData = run_typed(TaskKind::Packages, json!({})).await;
    assert!(d.count > 10, "expected installed packages, got {}", d.count);
    assert_eq!(d.count, d.packages.len());
    assert!(d.packages.iter().all(|p| !p.name.is_empty() && !p.version.is_empty()));
    // every Linux distribution has some flavour of bash or coreutils installed
    assert!(d.packages.iter().any(|p| p.name == "bash" || p.name.starts_with("coreutils")));
}

#[tokio::test]
async fn packages_playbook_cli_fallback_matches_package_facts() {
    if !ansible_available() {
        return;
    }
    // Hosts without python3-apt / rpm bindings use dpkg-query / rpm instead.
    // Bypasses sanitize_params on purpose: `symo_force_cli` is a test-only switch.
    let o = runner().run("packages.yml", &Target::local(), &json!({"symo_force_cli": true})).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    let cli: PackagesData =
        serde_json::from_value(TaskKind::Packages.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    let facts: PackagesData = run_typed(TaskKind::Packages, json!({})).await;
    assert!(cli.count > 10);
    assert!(cli.packages.iter().all(|p| !p.name.is_empty() && !p.version.is_empty() && !p.version.contains('\t')));
    // both methods must see (nearly) the same package set
    let diff = (cli.count as i64 - facts.count as i64).abs();
    assert!(diff <= 5, "cli {} vs package_facts {}", cli.count, facts.count);
    let bash_cli = cli.packages.iter().find(|p| p.name == "bash");
    let bash_facts = facts.packages.iter().find(|p| p.name == "bash");
    assert_eq!(bash_cli, bash_facts);
}

#[tokio::test]
async fn updates_playbook() {
    if !ansible_available() {
        return;
    }
    let d: UpdatesData = run_typed(TaskKind::Updates, json!({})).await;
    assert!(["apt", "dnf", "dnf5", "yum", "zypper"].contains(&d.pkg_mgr.as_str()), "{}", d.pkg_mgr);
    for u in &d.upgradable {
        assert!(!u.name.is_empty() && !u.version.is_empty(), "{u:?}");
        assert!(!u.name.contains(' '));
    }
    assert!(d.removable.iter().all(|n| !n.is_empty() && !n.contains(' ')));
}

#[tokio::test]
async fn logs_playbook_transfers_and_flags_missing_files() {
    if !ansible_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let small = dir.path().join("app.log");
    std::fs::write(&small, "started\nERROR: db connection lost\nwarning: retrying\nok\n").unwrap();
    let big = dir.path().join("big.log");
    std::fs::write(&big, format!("{}\nTAIL error marker\n", "x".repeat(5000))).unwrap();

    let params = json!({
        "paths": [small, big, "/nonexistent/symo.log"],
        "max_bytes": 1024,
        "journal": false,
    });
    let (outcome, v) = run_kind(TaskKind::Logs, params).await;
    let d: LogsPlaybookOutput = serde_json::from_value(v).unwrap();
    assert_eq!(d.files.len(), 3, "journal disabled => only the requested files");

    let f0 = &d.files[0];
    assert!(f0.exists && !f0.truncated && f0.error.is_none());
    let content = std::fs::read_to_string(outcome.output_dir().join(f0.local_file.as_ref().unwrap())).unwrap();
    assert!(content.contains("ERROR: db connection lost"));
    let a = symoi::logs::analyze(&content);
    assert_eq!((a.error_count, a.warning_count), (1, 1));

    let f1 = &d.files[1];
    assert!(f1.truncated, "file larger than max_bytes must be truncated");
    let tail = std::fs::read(outcome.output_dir().join(f1.local_file.as_ref().unwrap())).unwrap();
    assert_eq!(tail.len(), 1024);
    assert!(String::from_utf8_lossy(&tail).ends_with("TAIL error marker\n"));

    let f2 = &d.files[2];
    assert!(!f2.exists);
    assert!(f2.local_file.is_none());
    assert_eq!(f2.error.as_deref(), Some("not found"));
}

#[tokio::test]
async fn logs_playbook_with_journal() {
    if !ansible_available() {
        return;
    }
    let (_, v) = run_kind(TaskKind::Logs, json!({"paths": [], "journal": true, "journal_lines": 50})).await;
    let d: LogsPlaybookOutput = serde_json::from_value(v).unwrap();
    assert_eq!(d.files.len(), 1);
    assert_eq!(d.files[0].path, "journalctl");
}

#[tokio::test]
async fn failing_playbook_reports_error() {
    if !ansible_available() {
        return;
    }
    // unreachable SSH target: nothing listens on port 1
    let target = Target {
        host: "127.0.0.1".into(),
        port: 1,
        user: "nobody".into(),
        password: None,
        private_key: None,
        use_become: false,
        become_password: None,
        connection: None,
        snmp: None,
    };
    let o = runner().run("cpu.yml", &target, &json!({})).await.unwrap();
    assert!(!o.success);
    assert!(o.unreachable, "{}", o.output);
    assert!(o.error.unwrap().starts_with("unreachable:"));
}

#[tokio::test]
async fn upgrade_playbook_refuses_without_privileges() {
    if !ansible_available() {
        return;
    }
    // Safety: never run the server update for real on the machine running the tests.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("running as root – skipping (would really update this machine)");
        return;
    }
    let params = TaskKind::Upgrade.sanitize_params(&Value::Null).unwrap();
    let o = runner().run(&TaskKind::Upgrade.playbook(), &Target::local(), &params).await.unwrap();
    assert!(!o.success);
    assert!(o.error.as_deref().unwrap_or("").contains("needs root privileges"), "{:?}", o.error);
    // it stopped before listing or changing anything
    assert!(!o.output.contains("List upgradable"), "{}", o.output);
}

/// Real server update against a disposable SSH server. Set
/// SYMO_TEST_TARGET=host:port:user:password (sudo password = password), e.g.
/// the container from `make target` (127.0.0.1:2222:symo:symo).
#[tokio::test]
async fn upgrade_playbook_on_test_target() {
    let Ok(spec) = std::env::var("SYMO_TEST_TARGET") else {
        eprintln!("SYMO_TEST_TARGET not set – skipping real upgrade test");
        return;
    };
    let _serial = TARGET_LOCK.lock().await;
    if !ansible_available() {
        return;
    }
    let parts: Vec<&str> = spec.splitn(4, ':').collect();
    assert_eq!(parts.len(), 4, "SYMO_TEST_TARGET=host:port:user:password");
    let target = Target {
        host: parts[0].into(),
        port: parts[1].parse().unwrap(),
        user: parts[2].into(),
        password: Some(parts[3].into()),
        private_key: None,
        use_become: true,
        become_password: Some(parts[3].into()),
        connection: None,
        snmp: None,
    };
    let params = TaskKind::Upgrade.sanitize_params(&json!({"autoremove": true})).unwrap();
    let r = runner();
    let o = r.run_with_timeout("upgrade.yml", &target, &params, Duration::from_secs(1800)).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    let d: UpgradeData =
        serde_json::from_value(TaskKind::Upgrade.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    eprintln!("upgraded {} package(s), reboot required: {}", d.upgraded.len(), d.reboot_required);
    assert_eq!(d.remaining, 0, "all updates installed");
    assert!(!d.rebooted, "reboot_if_required is off");
    assert!(!d.boot_id.is_empty());

    // a second run has nothing left to do
    let o = r.run_with_timeout("upgrade.yml", &target, &params, Duration::from_secs(1800)).await.unwrap();
    assert!(o.success, "{:?}", o.error);
    let d2: UpgradeData = serde_json::from_value(o.result.unwrap()).unwrap();
    assert!(d2.upgraded.is_empty());
    assert_eq!(d2.boot_id, d.boot_id);
}

#[tokio::test]
async fn reboot_playbook_refuses_without_privileges() {
    if !ansible_available() {
        return;
    }
    // Safety: never reboot the machine running the tests.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("running as root – skipping (would really reboot this machine)");
        return;
    }
    let params = TaskKind::Reboot.sanitize_params(&Value::Null).unwrap();
    let o = runner().run(&TaskKind::Reboot.playbook(), &Target::local(), &params).await.unwrap();
    assert!(!o.success);
    assert!(o.error.as_deref().unwrap_or("").contains("needs root privileges"), "{:?}", o.error);
    assert!(!o.output.contains("Reboot and wait"), "stopped before rebooting: {}", o.output);
}

/// "Only if required" against a disposable SSH server (SYMO_TEST_TARGET, see
/// upgrade_playbook_on_test_target): containers never require a reboot, so
/// the playbook must succeed without rebooting.
#[tokio::test]
async fn reboot_playbook_only_if_required_on_test_target() {
    let Ok(spec) = std::env::var("SYMO_TEST_TARGET") else {
        eprintln!("SYMO_TEST_TARGET not set – skipping");
        return;
    };
    let _serial = TARGET_LOCK.lock().await;
    if !ansible_available() {
        return;
    }
    let parts: Vec<&str> = spec.splitn(4, ':').collect();
    let target = Target {
        host: parts[0].into(),
        port: parts[1].parse().unwrap(),
        user: parts[2].into(),
        password: Some(parts[3].into()),
        private_key: None,
        use_become: true,
        become_password: Some(parts[3].into()),
        connection: None,
        snmp: None,
    };
    let params = TaskKind::Reboot.sanitize_params(&json!({"only_if_required": true})).unwrap();
    let o = runner().run("reboot.yml", &target, &params).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    let d: RebootData = serde_json::from_value(TaskKind::Reboot.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    assert!(!d.reboot_required && !d.rebooted, "{d:?}");
    assert_eq!(d.boot_id_before, d.boot_id_after);
    assert!(!d.boot_id_before.is_empty());
}

#[tokio::test]
async fn autoremove_playbook_refuses_without_privileges() {
    if !ansible_available() {
        return;
    }
    // Safety: never remove packages on the machine running the tests.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("running as root – skipping (would really remove packages here)");
        return;
    }
    let params = TaskKind::Autoremove.sanitize_params(&Value::Null).unwrap();
    let o = runner().run(&TaskKind::Autoremove.playbook(), &Target::local(), &params).await.unwrap();
    assert!(!o.success);
    assert!(o.error.as_deref().unwrap_or("").contains("needs root privileges"), "{:?}", o.error);
    assert!(!o.output.contains("Remove unneeded packages (apt)"), "stopped before removing: {}", o.output);
}

/// Real removal against a disposable SSH server (SYMO_TEST_TARGET, see
/// upgrade_playbook_on_test_target). SYMO_TEST_EXPECT_REMOVED=pkg[,pkg]
/// additionally checks that these packages were removed (e.g. prepare with
/// `apt-get install -y cowsay && apt-mark auto cowsay` on the target).
#[tokio::test]
async fn autoremove_playbook_on_test_target() {
    let Ok(spec) = std::env::var("SYMO_TEST_TARGET") else {
        eprintln!("SYMO_TEST_TARGET not set – skipping");
        return;
    };
    let _serial = TARGET_LOCK.lock().await;
    if !ansible_available() {
        return;
    }
    let parts: Vec<&str> = spec.splitn(4, ':').collect();
    let target = Target {
        host: parts[0].into(),
        port: parts[1].parse().unwrap(),
        user: parts[2].into(),
        password: Some(parts[3].into()),
        private_key: None,
        use_become: true,
        become_password: Some(parts[3].into()),
        connection: None,
        snmp: None,
    };
    let params = TaskKind::Autoremove.sanitize_params(&Value::Null).unwrap();
    let r = runner();
    let o = r.run("autoremove.yml", &target, &params).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    let d: AutoremoveData =
        serde_json::from_value(TaskKind::Autoremove.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    eprintln!("removed: {:?}", d.removed);
    assert_eq!(d.remaining, 0, "nothing unneeded left");
    if let Ok(expected) = std::env::var("SYMO_TEST_EXPECT_REMOVED") {
        for p in expected.split(',').filter(|p| !p.is_empty()) {
            assert!(d.removed.iter().any(|r| r == p), "{p} not removed: {:?}", d.removed);
        }
    }
    // a second run has nothing to do
    let o = r.run("autoremove.yml", &target, &params).await.unwrap();
    assert!(o.success, "{:?}", o.error);
    let d2: AutoremoveData = serde_json::from_value(o.result.unwrap()).unwrap();
    assert!(d2.removed.is_empty(), "{:?}", d2.removed);
}

#[tokio::test]
async fn disk_io_playbook() {
    if !ansible_available() {
        return;
    }
    let d: DiskIoData = run_typed(TaskKind::DiskIo, json!({"sample_seconds": 1})).await;
    assert!((0.9..5.0).contains(&d.interval_seconds), "sample interval {}", d.interval_seconds);
    assert!(!d.devices.is_empty(), "at least one physical disk");
    for dev in &d.devices {
        assert!(!dev.name.starts_with("loop") && !dev.name.starts_with("zram") && !dev.name.starts_with("dm-") && !dev.name.starts_with("sr"), "{}", dev.name);
        assert!(!dev.name.chars().last().unwrap().is_ascii_digit() || dev.name.starts_with("nvme") || dev.name.starts_with("mmcblk"),
            "partition reported: {}", dev.name);
        assert!((0.0..=100.0).contains(&dev.utilization_percent));
        assert!(dev.read_bytes_per_sec >= 0.0 && dev.write_bytes_per_sec >= 0.0 && dev.read_iops >= 0.0 && dev.write_iops >= 0.0);
    }
}

#[tokio::test]
async fn net_io_playbook() {
    if !ansible_available() {
        return;
    }
    let d: NetIoData = run_typed(TaskKind::NetIo, json!({"sample_seconds": 1})).await;
    assert!((0.9..5.0).contains(&d.interval_seconds), "sample interval {}", d.interval_seconds);
    assert!(!d.interfaces.is_empty(), "at least one interface besides lo");
    for i in &d.interfaces {
        assert!(i.name != "lo" && !i.name.starts_with("veth"), "{}", i.name);
        assert!(i.rx_bytes_per_sec >= 0.0 && i.tx_bytes_per_sec >= 0.0);
        if let Some(u) = i.utilization_percent {
            assert!(i.speed_mbps.is_some() && u >= 0.0);
        }
    }
}

#[tokio::test]
async fn containers_playbook() {
    if !ansible_available() {
        return;
    }
    let d: ContainersData = run_typed(TaskKind::Containers, json!({})).await;
    let names: Vec<&str> = d.engines.iter().map(|e| e.engine.as_str()).collect();
    assert_eq!(names, vec!["docker", "podman"]);
    for e in &d.engines {
        let installed = Command::new("sh").arg("-c").arg(format!("command -v {}", e.engine)).output().unwrap().status.success();
        assert_eq!(e.available, installed, "{}", e.engine);
        for c in &e.containers {
            assert!(!c.name.is_empty() && !c.state.is_empty(), "{c:?}");
            if c.state != "running" {
                assert!(c.cpu_percent.is_none());
            }
        }
    }
}

#[tokio::test]
async fn libvirt_playbook_without_virsh() {
    if !ansible_available() {
        return;
    }
    let d: LibvirtData = run_typed(TaskKind::Libvirt, json!({})).await;
    let installed = Command::new("sh").arg("-c").arg("command -v virsh").output().unwrap().status.success();
    assert_eq!(d.available, installed);
    assert_eq!(d.uri, "qemu:///system");
    if !installed {
        assert!(d.domains.is_empty() && d.error.is_none());
    }
}

/// libvirt's mock driver (test:///default) on the disposable SSH server
/// (SYMO_TEST_TARGET); needs `virsh` there (apt-get install libvirt-clients).
#[tokio::test]
async fn libvirt_playbook_test_driver_on_test_target() {
    let Ok(spec) = std::env::var("SYMO_TEST_TARGET") else {
        eprintln!("SYMO_TEST_TARGET not set – skipping");
        return;
    };
    let _serial = TARGET_LOCK.lock().await;
    if !ansible_available() {
        return;
    }
    let parts: Vec<&str> = spec.splitn(4, ':').collect();
    let target = Target {
        host: parts[0].into(),
        port: parts[1].parse().unwrap(),
        user: parts[2].into(),
        password: Some(parts[3].into()),
        private_key: None,
        use_become: false,
        become_password: None,
        connection: None,
        snmp: None,
    };
    let params = TaskKind::Libvirt.sanitize_params(&json!({"libvirt_uri": "test:///default"})).unwrap();
    let o = runner().run("libvirt.yml", &target, &params).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    let d: LibvirtData = serde_json::from_value(TaskKind::Libvirt.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    if !d.available {
        eprintln!("virsh not installed on the test target – skipping");
        return;
    }
    assert!(d.error.is_none(), "{:?}", d.error);
    let vm = d.domains.iter().find(|x| x.name == "test").expect("mock VM 'test'");
    assert_eq!(vm.state, "running");
    assert!(vm.vcpus.unwrap_or(0) >= 1 && vm.max_memory_kb.unwrap_or(0) > 0);
    assert!(d.pools.iter().any(|p| p.state == "running" && p.capacity_bytes.unwrap_or(0) > 0));
    assert!(d.networks.iter().any(|n| n.name == "default" && n.active));
}

/// The BSD branches of cpu/memory/disk (pfSense, OPNsense, FreeBSD) against
/// stub commands with FreeBSD output (sysctl, swapinfo, mount -p); df and ps
/// are the real ones (same columns as on BSD).
#[tokio::test]
async fn bsd_branches_with_stub_commands() {
    if !ansible_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let stub = |name: &str, body: &str| {
        let p = dir.path().join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    };
    stub("sysctl", r#"case "$*" in
  "-n vm.loadavg hw.ncpu") printf '{ 0.52 0.41 0.30 }\n4\n' ;;
  -i*) printf 'hw.physmem: 8589934592\nhw.pagesize: 4096\nvm.stats.vm.v_free_count: 500000\nvm.stats.vm.v_inactive_count: 250000\n' ;;
  *) exit 1 ;;
esac"#);
    stub("swapinfo", "printf 'Device          1K-blocks     Used    Avail Capacity\\n/dev/ada0p3       2097152    51200  2045952     2%%\\n'");
    // root is UFS, /dev/shm (exists on Linux) is declared tmpfs and must be skipped
    stub("mount", "df -k -l | awk 'NR>1 {t = ($6 == \"/\") ? \"ufs\" : ($6 == \"/dev/shm\" ? \"tmpfs\" : \"zfs\"); print $1, $6, t, \"rw\", 0, 0}'");
    let path = format!("{}:{}", dir.path().display(), std::env::var("PATH").unwrap());
    let env = json!({"symo_os": "FreeBSD", "symo_env": {"PATH": path}});

    let o = runner().run("cpu.yml", &Target::local(), &env).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    let c: CpuData = serde_json::from_value(TaskKind::Cpu.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    assert_eq!((c.load1, c.load5, c.load15, c.cpu_count), (0.52, 0.41, 0.30, 4));
    assert!(c.total_procs > 0);

    let o = runner().run("memory.yml", &Target::local(), &env).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    let m: MemoryData = serde_json::from_value(TaskKind::Memory.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    assert_eq!((m.mem_total_kb, m.mem_available_kb), (8_388_608, 3_000_000));
    assert_eq!(m.mem_used_percent, 64.2);
    assert_eq!((m.swap_total_kb, m.swap_free_kb), (2_097_152, 2_045_952));

    let o = runner().run("disk.yml", &Target::local(), &env).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    let d: DiskData = serde_json::from_value(TaskKind::Disk.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    let root = d.filesystems.iter().find(|f| f.mount == "/").expect("root filesystem");
    assert_eq!(root.fstype, "ufs");
    assert!(d.filesystems.iter().all(|f| f.fstype != "tmpfs"), "pseudo filesystems skipped: {:?}", d.filesystems);
}

/// Directory with the stub commands of Proxmox VE, pfSense and OPNsense
/// (testenv/stubs), prepended to PATH through the playbooks' `symo_env` hook.
fn stub_env(extra: Value) -> Value {
    let stubs = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../testenv/stubs");
    let mut env = json!({"PATH": format!("{}:{}", stubs.display(), std::env::var("PATH").unwrap())});
    env.as_object_mut().unwrap().extend(extra.as_object().cloned().unwrap_or_default());
    json!({"symo_env": env})
}

fn test_target(use_become: bool) -> Option<Target> {
    let spec = std::env::var("SYMO_TEST_TARGET").ok()?;
    let parts: Vec<&str> = spec.splitn(4, ':').collect();
    Some(Target {
        host: parts[0].into(),
        port: parts[1].parse().unwrap(),
        user: parts[2].into(),
        password: Some(parts[3].into()),
        private_key: None,
        use_become,
        become_password: use_become.then(|| parts[3].into()),
        connection: None,
        snmp: None,
    })
}

#[tokio::test]
async fn proxmox_playbook_with_stub_pvesh() {
    if !ansible_available() {
        return;
    }
    let o = runner().run("proxmox.yml", &Target::local(), &stub_env(json!({}))).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    let d: ProxmoxData = serde_json::from_value(TaskKind::Proxmox.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    assert!(d.available && d.error.is_none(), "{:?}", d.error);
    assert_eq!((d.version.as_deref(), d.node.as_deref(), d.cluster_name.as_deref(), d.quorate), (Some("8.2.4"), Some("pve1"), Some("lab"), Some(true)));
    assert_eq!(d.nodes.len(), 2);
    assert!(d.nodes.iter().any(|n| n.name == "pve2" && !n.online));
    let web = d.guests.iter().find(|g| g.vmid == Some(100)).unwrap();
    assert_eq!((web.name.as_str(), web.kind.as_str(), web.status.as_str(), web.cpu_percent), ("web", "qemu", "running", Some(12.0)));
    assert!(d.guests.iter().any(|g| g.kind == "lxc" && g.status == "stopped"));
    let local = d.storages.iter().find(|s| s.name == "local").unwrap();
    assert_eq!((local.total_bytes, local.used_bytes, local.shared), (Some(100_000_000_000), Some(90_000_000_000), false));
    assert_eq!(d.backups[0].status, "job errors", "newest first");
    // backup configuration (for the backup coverage check)
    assert_eq!(d.pbs_storages.len(), 2);
    let pbs = &d.pbs_storages[0];
    assert_eq!((pbs.name.as_str(), pbs.server.as_str(), pbs.datastore.as_str(), pbs.namespace.as_str(), pbs.disabled),
        ("backup", "10.0.0.9", "backup", "", false));
    assert!(d.pbs_storages[1].disabled);
    let job = &d.backup_jobs[0];
    assert_eq!((job.enabled, job.storage.as_deref(), job.notes_template.as_deref(), job.guests.clone()),
        (true, Some("backup"), Some("{{guestname}}"), vec![100, 200]), "notes template kept literally");
    assert!(!d.backup_jobs[1].enabled && d.backup_jobs[1].error.as_deref().unwrap_or("").contains("permission"));
}

#[tokio::test]
async fn pbs_playbook_with_stub_api() {
    if !ansible_available() {
        return;
    }
    let mut env = stub_env(json!({}));
    env["ignore_groups"] = json!(["vm/999"]);
    let o = runner().run("pbs.yml", &Target::local(), &env).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    let d: PbsData = serde_json::from_value(TaskKind::Pbs.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    assert!(d.available && d.error.is_none(), "{:?}", d.error);
    assert_eq!((d.version.as_deref(), d.subscription.as_deref()), (Some("4.1"), Some("notfound")));
    assert!(d.fingerprint.as_deref().unwrap().starts_with("84:cc:8d"), "lowercase fingerprint");
    assert!(!d.addresses.is_empty() && !d.hostname.is_empty());
    let backup = d.datastores.iter().find(|s| s.name == "backup").unwrap();
    assert!(backup.full_soon && backup.estimated_full.is_some(), "estimated full date in the past");
    assert_eq!((backup.gc_state.as_deref(), backup.gc_too_old, backup.has_verify_job), (Some("OK"), false, false));
    assert_eq!((backup.snapshots, backup.unverified), (5, 5));
    let offsite = d.datastores.iter().find(|s| s.name == "offsite").unwrap();
    assert!(offsite.gc_state.as_deref().unwrap().contains("TASK ERROR"));
    assert!(offsite.has_verify_job && offsite.estimated_full.is_none() && !offsite.full_soon, "0 = no estimate");
    assert_eq!((offsite.snapshots, offsite.verify_failed), (2, 1), "namespaces are counted");
    let g = |store: &str, ns: &str, kind: &str, id: &str| {
        d.groups.iter().find(|g| g.store == store && g.ns == ns && g.kind == kind && g.id == id).unwrap_or_else(|| panic!("{store}/{ns}/{kind}/{id}: {:?}", d.groups))
    };
    let web = g("backup", "", "vm", "100");
    assert_eq!((web.count, web.comment.as_deref(), web.stale), (2, Some("web"), false));
    assert!(g("backup", "", "ct", "200").stale, "3 days old");
    assert!(g("backup", "", "vm", "999").ignored);
    assert_eq!(g("offsite", "prod", "vm", "100").verify_state.as_deref(), Some("failed"), "newest snapshot");
    let verify = d.jobs.iter().find(|j| j.kind == "verify").unwrap();
    assert!(verify.last_run_state.as_deref().unwrap().contains("verification failed"));
    assert!(d.jobs.iter().any(|j| j.kind == "prune" && j.disabled));
    // only backup related, failed, last 24 h: not aptupdate warnings, not the 50 h old backup
    assert_eq!(d.failed_tasks.len(), 1, "{:?}", d.failed_tasks);
    assert_eq!(d.failed_tasks[0].worker_id.as_deref(), Some("backup:vm/101"));
}

#[tokio::test]
async fn pfsense_playbook_with_stub_commands() {
    if !ansible_available() {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("etc")).unwrap();
    std::fs::write(root.path().join("etc/version"), "2.7.2-RELEASE\n").unwrap();
    std::fs::write(root.path().join("etc/version.patch"), "1\n").unwrap();
    let env = stub_env(json!({"SYMO_ROOT": root.path().display().to_string()}));
    let o = runner().run("pfsense.yml", &Target::local(), &env).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    let d: FirewallData = serde_json::from_value(TaskKind::Pfsense.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    assert!(d.available, "{:?}", d.errors);
    assert_eq!((d.flavor.as_str(), d.version.as_deref()), ("pfsense", Some("2.7.2-RELEASE-p1")));
    assert_eq!((d.pf_enabled, d.states_current, d.states_limit, d.rules), (Some(true), Some(850), Some(1000), Some(3)));
    assert_eq!(d.state_usage_percent(), Some(85.0));
    assert_eq!(d.carp.len(), 2);
    assert!(d.carp.iter().any(|c| c.interface == "em1" && c.vhid == 2 && c.state == "INIT"));
    let gws = d.gateways.expect("gateways");
    let wan = gws.iter().find(|g| g.name == "WAN_DHCP").unwrap();
    assert_eq!((wan.status.as_str(), wan.delay_ms, wan.loss_percent, wan.monitor.as_deref()), ("online", Some(1.234), Some(0.0), Some("8.8.8.8")));
    assert!(gws.iter().any(|g| g.name == "VPN_GW" && g.status == "down" && g.loss_percent == Some(100.0)));
    let svcs = d.services.expect("services");
    assert!(svcs.iter().any(|s| s.name == "openvpn" && !s.running));
    assert!(d.errors.is_empty(), "{:?}", d.errors);
}

#[tokio::test]
async fn opnsense_playbook_with_stub_commands() {
    if !ansible_available() {
        return;
    }
    let o = runner().run("opnsense.yml", &Target::local(), &stub_env(json!({}))).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    let d: FirewallData = serde_json::from_value(TaskKind::Opnsense.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    assert_eq!((d.flavor.as_str(), d.version.as_deref(), d.available), ("opnsense", Some("24.7.5"), true));
    assert_eq!(d.states_limit, Some(1000));
    let gws = d.gateways.expect("gateways");
    assert!(gws.iter().any(|g| g.name == "WAN_GW" && g.status == "online" && g.delay_ms == Some(2.1)));
    assert!(gws.iter().any(|g| g.name == "BACKUP_GW" && g.status == "delay" && g.delay_ms == Some(350.0) && g.monitor.as_deref() == Some("9.9.9.9")));
    assert!(d.services.is_none(), "no service list on OPNsense");
}

#[tokio::test]
async fn firewall_playbooks_on_a_non_firewall() {
    if !ansible_available() {
        return;
    }
    for (kind, file) in [(TaskKind::Pfsense, "pfsense.yml"), (TaskKind::Opnsense, "opnsense.yml")] {
        let o = runner().run(file, &Target::local(), &json!({})).await.unwrap();
        assert!(o.success, "{:?}\n{}", o.error, o.output);
        let d: FirewallData = serde_json::from_value(kind.normalize_output(o.result.unwrap()).unwrap()).unwrap();
        assert!(!d.available && d.pf_enabled.is_none(), "{d:?}");
    }
}

#[tokio::test]
async fn webserver_playbook() {
    if !ansible_available() {
        return;
    }
    let d: WebserverData = run_typed(TaskKind::Webserver, json!({})).await;
    for s in &d.servers {
        assert!(s.installed && matches!(s.software.as_str(), "apache" | "nginx"), "{s:?}");
        assert!(s.version.is_some(), "{s:?}");
    }
    eprintln!("web servers here: {:?}", d.servers.iter().map(|s| &s.software).collect::<Vec<_>>());
}

#[tokio::test]
async fn cleanup_playbook_refuses_without_privileges() {
    if !ansible_available() {
        return;
    }
    // Safety: never clear caches on the machine running the tests.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("running as root – skipping (would really delete files here)");
        return;
    }
    let params = TaskKind::Cleanup.sanitize_params(&Value::Null).unwrap();
    let o = runner().run("cleanup.yml", &Target::local(), &params).await.unwrap();
    assert!(!o.success);
    assert!(o.error.as_deref().unwrap_or("").contains("needs root privileges"), "{:?}", o.error);
}

/// Web server, cleanup and capability detection against the disposable test
/// target, prepared with testenv/prepare-test-target.sh (nginx with a TLS
/// certificate valid for 10 days, Apache on 8081, old temp files, a fake
/// package in the apt cache, Proxmox/pfSense/OPNsense stubs).
#[tokio::test]
async fn webserver_cleanup_and_detection_on_prepared_test_target() {
    let Some(target) = test_target(true) else {
        eprintln!("SYMO_TEST_TARGET not set – skipping");
        return;
    };
    let _serial = TARGET_LOCK.lock().await;
    if !ansible_available() || std::env::var("SYMO_TEST_TARGET_PREPARED").is_err() {
        eprintln!("SYMO_TEST_TARGET_PREPARED not set (run testenv/prepare-test-target.sh on the target) – skipping");
        return;
    }
    let r = runner();

    let o = r.run("os_info.yml", &target, &json!({})).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    let os: OsInfoData = serde_json::from_value(TaskKind::OsInfo.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    for c in ["linux", "nginx", "apache", "proxmox", "pfsense", "opnsense"] {
        assert!(os.capabilities.iter().any(|x| x == c), "{c} missing in {:?}", os.capabilities);
    }

    let o = r.run("webserver.yml", &target, &json!({})).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    let w: WebserverData = serde_json::from_value(TaskKind::Webserver.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    let nginx = w.servers.iter().find(|s| s.software == "nginx").expect("nginx");
    assert!(nginx.running && nginx.config_ok == Some(true), "{nginx:?}");
    assert!(nginx.listen.iter().any(|l| l.contains("8443")), "{:?}", nginx.listen);
    assert!(nginx.vhosts.iter().any(|v| v == "test.example"), "{:?}", nginx.vhosts);
    let cert = nginx.certificates.iter().find(|c| c.path == "/etc/ssl/symo/test.crt").expect("certificate");
    assert!(matches!(cert.days_left, Some(9..=10)), "{cert:?}");
    // real nginx access log (prepared with 50 requests, 5 of them 502)
    let u = nginx.usage.iter().find(|u| u.path == "/var/log/nginx/access.log").expect("nginx access log usage");
    assert!(u.requests >= 50 && u.status_classes.get("5xx").copied().unwrap_or(0) >= 5, "{u:?}");
    assert!(w.log_files.iter().any(|l| l.path == "/var/log/nginx/error.log" && l.local_file.is_some()), "{:?}", w.log_files);
    let apache = w.servers.iter().find(|s| s.software == "apache").expect("apache");
    assert!(apache.running && apache.config_ok == Some(true), "{apache:?}");
    assert!(apache.listen.iter().any(|l| l.contains("8081")), "{:?}", apache.listen);

    // dry run first: reports, deletes nothing
    let dry = TaskKind::Cleanup.sanitize_params(&json!({"dry_run": true})).unwrap();
    let o = r.run("cleanup.yml", &target, &dry).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    let d: CleanupData = serde_json::from_value(TaskKind::Cleanup.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    assert!(d.dry_run);
    // the fake package may already be gone (the upgrade test cleans the apt cache)
    let dry_pkg = d.steps.iter().find(|s| s.name == "package cache").unwrap().freed_bytes;
    let tmp = d.steps.iter().find(|s| s.name == "temp files").unwrap();
    assert!(tmp.freed_bytes >= 400_000, "{tmp:?}");
    let o = r.run("cleanup.yml", &target, &dry).await.unwrap();
    let d2: CleanupData = serde_json::from_value(o.result.unwrap()).unwrap();
    assert_eq!(d2.steps.iter().find(|s| s.name == "temp files").unwrap().freed_bytes, tmp.freed_bytes, "dry run changed nothing");

    let params = TaskKind::Cleanup.sanitize_params(&Value::Null).unwrap();
    let o = r.run("cleanup.yml", &target, &params).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    let d: CleanupData = serde_json::from_value(TaskKind::Cleanup.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    assert!(!d.dry_run);
    let pkg = d.steps.iter().find(|s| s.name == "package cache").unwrap();
    assert_eq!(pkg.detail, "apt-get clean", "{pkg:?}");
    assert!(pkg.freed_bytes + 64 * 1024 >= dry_pkg, "freed about what the dry run estimated ({dry_pkg}): {pkg:?}");
    let tmp = d.steps.iter().find(|s| s.name == "temp files").unwrap();
    assert!(tmp.freed_bytes >= 400_000, "{tmp:?}");
    assert_eq!(d.freed_bytes, d.steps.iter().map(|s| s.freed_bytes).sum::<u64>());
    // a second run finds nothing left in the cache and temp dirs
    let o = r.run("cleanup.yml", &target, &params).await.unwrap();
    let d: CleanupData = serde_json::from_value(o.result.unwrap()).unwrap();
    for name in ["package cache", "temp files"] {
        assert_eq!(d.steps.iter().find(|s| s.name == name).unwrap().freed_bytes, 0, "{name}: {d:?}");
    }
}

#[tokio::test]
async fn lvm_playbook_with_stub_commands() {
    if !ansible_available() {
        return;
    }
    let o = runner().run("lvm.yml", &Target::local(), &stub_env(json!({}))).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    let d: LvmData = serde_json::from_value(TaskKind::Lvm.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    assert!(d.available && d.error.is_none(), "{:?}", d.error);
    assert_eq!(d.version.as_deref(), Some("2.03.16(2)"));
    assert_eq!(d.vgs.len(), 2);
    let vg0 = d.vgs.iter().find(|v| v.name == "vg0").unwrap();
    assert_eq!((vg0.size_bytes, vg0.free_bytes, vg0.lv_count, vg0.partial), (Some(107_374_182_400), Some(10_737_418_240), 4, false));
    assert!(d.vgs.iter().any(|v| v.name == "vgdata" && v.partial));
    assert!(d.pvs.iter().any(|p| p.name == "[unknown]" && p.missing && p.vg == "vgdata"));
    let lv = |n: &str| d.lvs.iter().find(|l| l.name == n).unwrap_or_else(|| panic!("{n}"));
    assert_eq!((lv("root").kind.as_str(), lv("root").active), ("linear", true));
    let pool = lv("pool");
    assert_eq!((pool.kind.as_str(), pool.data_percent, pool.metadata_percent), ("thin-pool", Some(85.5), Some(12.3)));
    assert_eq!((lv("thinvol").kind.as_str(), lv("thinvol").pool.as_deref()), ("thin", Some("pool")));
    let snap = lv("snap");
    assert_eq!((snap.kind.as_str(), snap.state.as_str(), snap.origin.as_deref()), ("snapshot", "invalid snapshot", Some("root")));
    assert_eq!((lv("data").kind.as_str(), lv("data").health.as_deref()), ("raid", Some("partial")));
}

#[tokio::test]
async fn lxc_playbook_with_stub_commands() {
    if !ansible_available() {
        return;
    }
    let o = runner().run("lxc.yml", &Target::local(), &stub_env(json!({}))).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    let d: LxcData = serde_json::from_value(TaskKind::Lxc.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    let classic = d.managers.iter().find(|m| m.manager == "lxc").expect("classic LXC");
    assert!(classic.error.is_none(), "{:?}", classic.error);
    assert_eq!(classic.version.as_deref(), Some("5.0.2"));
    let web = classic.containers.iter().find(|c| c.name == "web").unwrap();
    assert_eq!((web.state.as_str(), web.autostart, web.ipv4.clone()), ("running", true, vec!["10.0.3.10".to_string(), "10.0.3.11".to_string()]));
    assert_eq!((web.memory_bytes, web.cpu_seconds, web.pid), (Some(104_857_600), Some(12.5), Some(4242)));
    assert!(classic.containers.iter().any(|c| c.name == "db" && c.state == "stopped" && c.autostart && c.ipv4.is_empty()));
    assert!(classic.containers.iter().any(|c| c.name == "build" && c.state == "frozen"));
    let incus = d.managers.iter().find(|m| m.manager == "incus").expect("Incus");
    assert_eq!(incus.version.as_deref(), Some("6.0.1"));
    let app = incus.containers.iter().find(|c| c.name == "app").unwrap();
    assert_eq!((app.kind.as_str(), app.ipv4.clone(), app.memory_bytes, app.cpu_seconds), ("container", vec!["10.10.10.5".to_string()], Some(52_428_800), Some(3.0)));
    assert!(incus.containers.iter().any(|c| c.name == "win" && c.kind == "vm" && c.state == "stopped" && c.autostart));
}

/// Capability detection (os_info.yml): LVM only when an active logical volume
/// exists (device-mapper uuid "LVM-…" in sysfs), LXC and libvirt with their
/// commands, pfSense / OPNsense / Proxmox with theirs.
#[tokio::test]
async fn detect_capabilities_with_stub_commands() {
    if !ansible_available() {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let detect = |root: String| async move {
        let o = runner().run("os_info.yml", &Target::local(), &stub_env(json!({"SYMO_ROOT": root}))).await.unwrap();
        assert!(o.success, "{:?}\n{}", o.error, o.output);
        let os: OsInfoData = serde_json::from_value(TaskKind::OsInfo.normalize_output(o.result.unwrap()).unwrap()).unwrap();
        os.capabilities
    };
    let root_s = root.path().display().to_string();
    // no device-mapper device with an LVM uuid: lvm2 installed but not in use
    std::fs::create_dir_all(root.path().join("sys/block/dm-0/dm")).unwrap();
    std::fs::write(root.path().join("sys/block/dm-0/dm/uuid"), "CRYPT-LUKS2-abc").unwrap();
    let caps = detect(root_s.clone()).await;
    for c in ["linux", "lxc", "libvirt", "proxmox", "pbs", "opnsense"] {
        assert!(caps.iter().any(|x| x == c), "{c} missing: {caps:?}");
    }
    assert!(!caps.iter().any(|x| x == "lvm"), "no active LV: {caps:?}");
    std::fs::create_dir_all(root.path().join("sys/block/dm-1/dm")).unwrap();
    std::fs::write(root.path().join("sys/block/dm-1/dm/uuid"), "LVM-abcdef").unwrap();
    assert!(detect(root_s).await.iter().any(|x| x == "lvm"));
}

/// The tasks are plain Ansible playbooks – no helper scripts copied to the
/// servers, no programs embedded in shell tasks.
#[test]
fn collectors_are_native_playbooks() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../ansible/playbooks");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).collect();
    files.extend(std::fs::read_dir(dir.join("includes")).unwrap().map(|e| e.unwrap().path()));
    for f in files.iter().filter(|p| p.extension().is_some_and(|e| e == "yml")) {
        let text = std::fs::read_to_string(f).unwrap();
        // no helper scripts and no embedded programs (heredocs, interpreters)
        for forbidden in ["ansible.builtin.script", "script:", "files/", "<<'", "<<\"", "<<EOF", "python3 -", "python -c", "perl -e"] {
            assert!(!text.contains(forbidden), "{} uses {forbidden}", f.display());
        }
    }
    assert!(!dir.join("files").exists(), "no helper script directory");
}

#[tokio::test]
async fn libvirt_playbook_with_stub_virsh() {
    if !ansible_available() {
        return;
    }
    let o = runner().run("libvirt.yml", &Target::local(), &stub_env(json!({}))).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    let d: LibvirtData = serde_json::from_value(TaskKind::Libvirt.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    assert!(d.available && d.error.is_none(), "{:?}", d.error);
    assert_eq!((d.uri.as_str(), d.version.as_deref()), ("qemu:///system", Some("9.0.0")));
    let web = d.domains.iter().find(|x| x.name == "web").unwrap();
    assert_eq!((web.state.as_str(), web.vcpus, web.max_memory_kb, web.used_memory_kb, web.autostart, web.persistent),
               ("running", Some(2), Some(2_097_152), Some(1_048_576), Some(true), Some(true)));
    assert!(d.domains.iter().any(|x| x.name == "broken" && x.state == "crashed" && x.autostart == Some(false)));
    let pool = &d.pools[0];
    assert_eq!((pool.name.as_str(), pool.capacity_bytes, pool.allocation_bytes, pool.autostart), ("default", Some(107_374_182_400), Some(96_636_764_160), Some(true)));
    assert!(d.networks.iter().any(|n| n.name == "default" && n.active && n.bridge.as_deref() == Some("virbr0")));
    assert!(d.networks.iter().any(|n| n.name == "isolated" && !n.active && n.autostart));
}

/// Log discovery, log transfer and usage statistics against a stub nginx
/// whose configuration points to a generated access log.
#[tokio::test]
async fn webserver_logs_and_usage_with_stub_nginx() {
    if !ansible_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let access = dir.path().join("access.log");
    let error = dir.path().join("error.log");
    let mut log = String::new();
    for i in 0..120 {
        let (status, path) = match i % 12 {
            0 => (503, "/api/slow?x=1"),
            1 | 2 => (404, "/missing"),
            _ => (200, if i % 2 == 0 { "/" } else { "/index.html" }),
        };
        let ip = format!("10.0.0.{}", i % 7);
        log += &format!("{ip} - - [09/Nov/2026:10:{:02}:00 +0000] \"GET {path} HTTP/1.1\" {status} 1000 \"-\" \"curl/8\"\n", i / 2);
    }
    log += "this line is not in the log format\n";
    std::fs::write(&access, log).unwrap();
    std::fs::write(&error, "2026/11/09 10:00:00 [error] 12#12: *1 upstream timed out\n").unwrap();
    let bin = tempfile::tempdir().unwrap();
    let conf = format!("server {{\n  listen 80;\n  server_name example.org www.example.org;\n  access_log {} combined;\n  error_log {} warn;\n}}\n",
                       access.display(), error.display());
    std::fs::write(bin.path().join("nginx"), format!(
        "#!/bin/sh\ncase \"$1\" in\n  -v) echo 'nginx version: nginx/1.25.3' >&2 ;;\n  -t) echo 'nginx: configuration file test is successful' >&2 ;;\n  -T) cat <<'CONF'\n{conf}CONF\n ;;\nesac\n")).unwrap();
    std::fs::set_permissions(bin.path().join("nginx"), std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", bin.path().display(), std::env::var("PATH").unwrap());
    let params = TaskKind::Webserver.sanitize_params(&json!({"stats_lines": 1000})).unwrap();
    let mut vars = params.as_object().unwrap().clone();
    vars.insert("symo_env".into(), json!({"PATH": path}));
    let o = runner().run("webserver.yml", &Target::local(), &Value::Object(vars)).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    let d: WebserverData = serde_json::from_value(TaskKind::Webserver.normalize_output(o.result.clone().unwrap()).unwrap()).unwrap();
    let nginx = d.servers.iter().find(|s| s.software == "nginx").expect("nginx");
    assert_eq!((nginx.version.as_deref(), nginx.config_ok), (Some("1.25.3"), Some(true)));
    assert_eq!(nginx.vhosts, vec!["example.org", "www.example.org"]);
    assert_eq!(nginx.access_logs, vec![access.display().to_string()]);
    assert_eq!(nginx.error_logs, vec![error.display().to_string()]);
    let u = &nginx.usage[0];
    assert_eq!((u.lines, u.requests, u.bytes, u.unique_clients), (121, 120, 120_000, 7));
    assert_eq!((u.status_classes.get("2xx"), u.status_classes.get("4xx"), u.status_classes.get("5xx")), (Some(&90), Some(&20), Some(&10)));
    assert_eq!(u.status_codes[0], StatusCount { code: "200".into(), count: 90 });
    assert_eq!(u.top_paths.iter().find(|p| p.path == "/api/slow").map(|p| p.requests), Some(10), "query string removed");
    assert_eq!(u.top_clients.len(), 7);
    assert_eq!((u.first.as_deref(), u.last.as_deref()), (Some("09/Nov/2026:10:00:00 +0000"), Some("09/Nov/2026:10:59:00 +0000")));
    assert_eq!(u.period_seconds, Some(59 * 60));
    assert!((u.server_error_percent().unwrap() - 8.33).abs() < 0.01);
    // both log files were transferred for the log store
    for f in [&access, &error] {
        let lf = d.log_files.iter().find(|l| l.path == f.display().to_string()).expect("log file entry");
        assert!(lf.exists && lf.error.is_none(), "{lf:?}");
        let local = lf.local_file.as_deref().expect("transferred");
        assert!(o.output_dir().join(local).is_file(), "{local} fetched");
    }
}

/// A task's own playbook: an edited copy of a built-in one still finds the
/// shared variables (group_vars/), a custom one may write any JSON object.
#[tokio::test]
async fn inline_playbooks() {
    if !ansible_available() {
        return;
    }
    let r = runner();
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../ansible/playbooks");
    let copy = std::fs::read_to_string(dir.join("os_info.yml")).unwrap().replace("Collect OS information", "Collect OS information (my copy)");
    assert!(r.syntax_check(&copy).await.is_ok());
    let o = r.run_playbook(symoi::ansible::Playbook::Inline(&copy), &Target::local(), &json!({}), Duration::from_secs(120)).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    assert!(o.output.contains("(my copy)"), "the edited copy ran");
    let os: OsInfoData = serde_json::from_value(TaskKind::OsInfo.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    assert!(os.capabilities.iter().any(|c| c == "linux"));

    let custom = r#"- name: Count my files
  hosts: all
  gather_facts: false
  tasks:
    - ansible.builtin.command: uname -s
      register: u
      changed_when: false
    - ansible.builtin.copy:
        content: "{{ {'status': 'warning', 'message': 'kernel ' ~ u.stdout, 'value': 42} | to_json }}"
        dest: "{{ output_file }}"
        mode: "0600"
      delegate_to: localhost
"#;
    let o = r.run_playbook(symoi::ansible::Playbook::Inline(custom), &Target::local(), &json!({}), Duration::from_secs(120)).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    let d = TaskKind::Custom.normalize_output(o.result.unwrap()).unwrap();
    assert_eq!((d["status"].as_str(), d["value"].as_i64()), (Some("warning"), Some(42)));
    assert!(d["message"].as_str().unwrap().starts_with("kernel "));

    let err = r.syntax_check("- hosts: all\n  tasks: [oops").await.unwrap_err();
    assert!(!err.is_empty() && !err.contains("task-playbook.yml"), "{err}");
    // switched off: inline playbooks are refused
    let off = Runner { custom_playbooks: false, ..runner() };
    assert!(off.run_playbook(symoi::ansible::Playbook::Inline(custom), &Target::local(), &json!({}), Duration::from_secs(30)).await.is_err());
}

/// Release upgrade on the local machine without root: the privileges check
/// blocks it. Check-only reports it; with check_only=false the run stops
/// before changing anything and still delivers the check report.
/// Never runs as root (it could upgrade the machine running the tests).
#[tokio::test]
async fn release_upgrade_blocked_without_privileges() {
    if !ansible_available() {
        return;
    }
    let uid = Command::new("id").arg("-u").output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    if uid == "0" || uid.is_empty() {
        eprintln!("running as root – skipping (the test must not be able to upgrade this machine)");
        return;
    }
    let r = runner();
    let o = r.run("release_upgrade.yml", &Target::local(), &json!({"check_only": true, "min_free_gb": 1})).await.unwrap();
    assert!(o.success, "check-only always succeeds: {:?}\n{}", o.error, o.output);
    let d: ReleaseUpgradeData = serde_json::from_value(TaskKind::ReleaseUpgrade.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    assert!(d.check_only && !d.ready && !d.upgraded && !d.rebooted, "{d:?}");
    assert_eq!(d.phase, "checks");
    let privileges = d.checks.iter().find(|c| c.name == "privileges").unwrap_or_else(|| panic!("{:?}", d.checks));
    assert_eq!(privileges.status, "error");
    assert!(d.checks.iter().all(|c| ["ok", "warning", "error"].contains(&c.status.as_str())), "{:?}", d.checks);

    let o = r.run("release_upgrade.yml", &Target::local(), &json!({"check_only": false, "min_free_gb": 1})).await.unwrap();
    assert!(!o.success, "blocked upgrade fails the run");
    assert!(o.error.as_deref().unwrap_or("").contains("nothing was changed"), "{:?}", o.error);
    let d: ReleaseUpgradeData = serde_json::from_value(TaskKind::ReleaseUpgrade.normalize_output(o.result.expect("report kept on failure")).unwrap()).unwrap();
    assert!(!d.check_only && !d.ready && !d.upgraded && d.phase == "checks", "{d:?}");
}

/// dnf repository check of the release upgrade, with own repository files
/// (symo_root) and a local HTTP server standing in for the repositories.
/// Fedora only (the check runs for the distribution of the machine).
#[tokio::test]
async fn release_upgrade_dnf_repositories_with_local_server() {
    if !ansible_available() {
        return;
    }
    let os_release = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    if !os_release.lines().any(|l| l == "ID=fedora") {
        eprintln!("not Fedora – skipping");
        return;
    }
    let cur: u32 = os_release.lines().find_map(|l| l.strip_prefix("VERSION_ID=")).and_then(|v| v.trim_matches('"').parse().ok()).unwrap();
    let target = cur + 1;
    let arch = String::from_utf8(Command::new("uname").arg("-m").output().unwrap().stdout).unwrap().trim().to_string();

    // repository content served for the target release
    let www = tempfile::tempdir().unwrap();
    let w = www.path();
    std::fs::create_dir_all(w.join(format!("ok/{target}/{arch}/repodata"))).unwrap();
    std::fs::write(w.join(format!("ok/{target}/{arch}/repodata/repomd.xml")), "<repomd/>").unwrap();
    std::fs::write(w.join(format!("metalink-{target}.xml")),
        r#"<?xml version="1.0"?><metalink version="3.0"><files><file name="repomd.xml"><resources><url>http://m/</url></resources></file></files></metalink>"#).unwrap();
    std::fs::write(w.join(format!("mirrorlist-{target}")), "# no mirrors for this release\n").unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let mut server = Command::new("python3")
        .args(["-m", "http.server", "--bind", "127.0.0.1", &port.to_string()])
        .current_dir(w)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..50 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("etc/yum.repos.d")).unwrap();
    let u = format!("http://127.0.0.1:{port}");
    std::fs::write(root.path().join("etc/yum.repos.d/a.repo"), format!(
        "[fedora]\nmetalink=https://mirrors.fedoraproject.org/metalink?repo=fedora-$releasever&arch=$basearch\n\n\
         [symo-ok]\nname=ok\nbaseurl={u}/ok/$releasever/$basearch/\nenabled=1\n\n\
         [symo-missing]\nbaseurl={u}/missing/$releasever/\n\n\
         [symo-static]\nbaseurl={u}/static/\n\n\
         [symo-disabled]\nbaseurl={u}/disabled/$releasever/\nenabled=0\n\n\
         [symo-metalink]\nmetalink={u}/metalink-$releasever.xml\n\n\
         [symo-mirrorlist]\nmirrorlist={u}/mirrorlist-${{releasever}}\n")).unwrap();
    std::fs::write(root.path().join("etc/yum.repos.d/b.repo"), format!("[symo-ok]\nbaseurl={u}/other/$releasever/\n")).unwrap();

    let vars = json!({"check_only": true, "min_free_gb": 1, "symo_root": root.path().display().to_string(),
                      "symo_env": {"no_proxy": "127.0.0.1", "NO_PROXY": "127.0.0.1"}});
    let o = runner().run("release_upgrade.yml", &Target::local(), &vars).await.unwrap();
    server.kill().ok();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    let d: ReleaseUpgradeData = serde_json::from_value(TaskKind::ReleaseUpgrade.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    let repo = |name: &str| d.repos.iter().find(|r| r.name == name).unwrap_or_else(|| panic!("{name}: {:?}", d.repos));
    assert!(repo("fedora").official && !repo("fedora").affected, "Fedora's own repositories are not tested");
    let ok = repo("symo-ok");
    assert!(ok.affected && ok.available, "{ok:?}");
    assert_eq!(d.repos.iter().filter(|r| r.name == "symo-ok").count(), 1, "first definition of an id wins");
    let missing = repo("symo-missing");
    assert!(missing.affected && !missing.available && missing.error.as_deref() == Some("HTTP 404"), "{missing:?}");
    assert!(!repo("symo-static").affected && repo("symo-static").available, "no $releasever: unchanged");
    assert!(!d.repos.iter().any(|r| r.name == "symo-disabled"), "disabled repositories are skipped");
    assert!(repo("symo-metalink").available, "{:?}", repo("symo-metalink"));
    let ml = repo("symo-mirrorlist");
    assert!(!ml.available && ml.error.as_deref().unwrap_or("").contains("mirrorlist is empty"), "{ml:?}");
    let check = d.checks.iter().find(|c| c.name == "repositories").unwrap();
    assert_eq!(check.status, "error");
    assert!(check.message.starts_with("2 third-party repositories are not available"), "{}", check.message);
    assert!(check.message.contains("symo-missing") && check.message.contains("symo-mirrorlist"), "{}", check.message);
}

// ---------------- Backup coverage (no connection, stored data only) ----------------

fn cov_now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn cov_pve() -> Value {
    let guest = |vmid: u64, name: &str, kind: &str, node: &str, template: bool| {
        json!({"vmid": vmid, "name": name, "kind": kind, "node": node, "status": "running", "template": template})
    };
    json!({
        "available": true, "error": null, "version": "9.1", "node": "n1", "cluster_name": "c",
        "guests": [
            guest(100, "web", "qemu", "n1", false), guest(101, "db", "qemu", "n2", false),
            guest(102, "newname", "qemu", "n1", false), guest(200, "dns", "lxc", "n1", false),
            guest(300, "tpl", "qemu", "n1", true), guest(301, "scratch", "qemu", "n1", false)
        ],
        "pbs_storages": [
            {"name": "backup", "server": "10.0.0.9", "datastore": "store1", "namespace": "", "fingerprint": "AA:BB", "disabled": false}
        ],
        "backup_jobs": [
            {"id": "job1", "comment": "nightly", "enabled": true, "storage": "backup", "notes_template": "{{guestname}}", "guests": [100, 101, 102, 200]},
            {"id": "job2", "comment": null, "enabled": false, "storage": "backup", "notes_template": null, "guests": [301]}
        ]
    })
}

fn cov_group(kind: &str, id: &str, age_h: i64, comment: &str) -> Value {
    json!({"store": "store1", "ns": "", "kind": kind, "id": id, "count": 3, "last_backup": cov_now() - age_h * 3600,
           "size_bytes": 1000, "comment": comment, "verify_state": null})
}

fn cov_pbs(fingerprint: &str, addresses: &[&str], groups: Vec<Value>) -> Value {
    json!({"server_id": 7, "name": "pbs1", "hostname": "pbs1.example.com", "data": {
        "hostname": "pbs1.example.com", "addresses": addresses, "fingerprint": fingerprint,
        "datastores": [{"name": "store1"}], "groups": groups}})
}

async fn run_coverage(params: Value, pve: Value, sources: Vec<Value>) -> BackupCoverageData {
    if !ansible_available() {
        panic!("ansible-playbook required");
    }
    let kind = TaskKind::BackupCoverage;
    let params = kind.sanitize_params(&params).expect("valid params");
    let params = symoi::executor::coverage_params(params, &pve, &Value::Array(sources));
    let outcome = runner().run(&kind.playbook(), &Target::local(), &params).await.expect("runner error");
    assert!(outcome.success, "backup coverage failed: {:?}\n{}", outcome.error, outcome.output);
    let v = kind.normalize_output(outcome.result.unwrap()).unwrap();
    serde_json::from_value(v).unwrap()
}

fn cov_state(d: &BackupCoverageData, vmid: u64) -> String {
    d.guests.iter().find(|g| g.vmid == vmid).unwrap().state.clone()
}

#[tokio::test]
async fn backup_coverage_states_per_guest() {
    if !ansible_available() {
        return;
    }
    let src = cov_pbs("aa:bb", &["10.0.0.99"], vec![
        cov_group("vm", "100", 10, "web"),
        cov_group("vm", "101", 50, "db"),
        cov_group("vm", "102", 5, "oldname"),
        cov_group("vm", "999", 5, "gone"),
    ]);
    let d = run_coverage(json!({}), cov_pve(), vec![src]).await;
    assert_eq!(d.storages[0].matched_by.as_deref(), Some("fingerprint"), "case-insensitive fingerprint");
    assert!(d.storages[0].datastore_found);
    assert_eq!(d.max_age_hours, 36);
    assert!(d.report_not_in_job);
    assert_eq!(cov_state(&d, 100), "ok");
    assert_eq!(cov_state(&d, 101), "stale");
    assert_eq!(cov_state(&d, 102), "name_mismatch");
    assert_eq!(cov_state(&d, 200), "missing", "ct/200 does not exist");
    assert_eq!(cov_state(&d, 300), "not_in_job");
    assert_eq!(cov_state(&d, 301), "not_in_job", "only in a disabled job");
    let g = |id: u64| d.guests.iter().find(|g| g.vmid == id).unwrap();
    assert!(g(200).message.contains("ct/200"), "{}", g(200).message);
    assert_eq!(g(300).message, "template, in no backup job");
    assert!(g(101).message.contains("is 2 days old"), "{}", g(101).message);
    assert!(g(102).message.contains("belongs to 'oldname'"), "{}", g(102).message);
    assert_eq!(g(100).jobs, vec!["nightly".to_string()]);
    assert_eq!(d.guests.iter().map(|g| g.vmid).collect::<Vec<_>>(), vec![100, 101, 102, 200, 300, 301], "sorted by VMID");
    assert_eq!(d.orphans.len(), 1);
    assert_eq!(d.orphans[0].group, "vm/999");
    assert_eq!((d.node.as_deref(), d.cluster_name.as_deref()), (Some("n1"), Some("c")));
}

#[tokio::test]
async fn backup_coverage_matching_by_address_and_hostname() {
    if !ansible_available() {
        return;
    }
    let d = run_coverage(json!({}), cov_pve(), vec![cov_pbs("cc:dd", &["10.0.0.9"], vec![])]).await;
    assert_eq!(d.storages[0].matched_by.as_deref(), Some("address"));
    assert_eq!(cov_state(&d, 100), "missing");
    let mut p = cov_pve();
    p["pbs_storages"][0]["server"] = json!("PBS1");
    p["pbs_storages"][0]["fingerprint"] = Value::Null;
    let d = run_coverage(json!({}), p, vec![cov_pbs("cc:dd", &[], vec![])]).await;
    assert_eq!(d.storages[0].matched_by.as_deref(), Some("hostname"), "short name of the configured host name");
    // no monitored PBS: unmonitored, not missing
    let d = run_coverage(json!({}), cov_pve(), vec![]).await;
    assert_eq!(d.storages[0].pbs_server, None);
    assert_eq!(cov_state(&d, 100), "unmonitored");
    assert!(d.orphans.is_empty());
}

#[tokio::test]
async fn backup_coverage_ignored_and_params() {
    if !ansible_available() {
        return;
    }
    let params = json!({"max_age_hours": 100, "ignore_vmids": ["200"], "report_not_in_job": false});
    let src = cov_pbs("aa:bb", &[], vec![cov_group("vm", "100", 10, "web"), cov_group("vm", "101", 50, "db")]);
    let d = run_coverage(params, cov_pve(), vec![src]).await;
    assert!(!d.report_not_in_job);
    assert_eq!(d.max_age_hours, 100);
    assert_eq!(cov_state(&d, 101), "ok", "within 100 hours");
    assert_eq!(cov_state(&d, 200), "ignored");
    // a different namespace does not count
    let mut pv = cov_pve();
    pv["pbs_storages"][0]["namespace"] = json!("prod");
    let src = cov_pbs("aa:bb", &[], vec![cov_group("vm", "100", 10, "web")]);
    assert_eq!(cov_state(&run_coverage(json!({}), pv, vec![src]).await, 100), "missing");
}

/// Guest names, job comments and snapshot comments come from the servers:
/// they must reach the result literally and never be templated by Ansible.
#[tokio::test]
async fn backup_coverage_does_not_template_server_data() {
    if !ansible_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("PWNED");
    let evil = format!("{{{{ lookup('pipe', 'touch {}') }}}}", marker.display());
    let mut p = cov_pve();
    p["guests"][0]["name"] = json!(evil);
    p["guests"][1]["name"] = json!("{{guestname}}");
    p["backup_jobs"][0]["comment"] = json!(evil);
    p["cluster_name"] = json!(evil);
    let mut src = cov_pbs("aa:bb", &[], vec![cov_group("vm", "100", 1, "{{ undefined_var }}"), cov_group("vm", "999", 1, &evil)]);
    src["name"] = json!(format!("pbs {evil}"));
    let d = run_coverage(json!({}), p, vec![src]).await;
    assert!(!marker.exists(), "a lookup in the data was executed");
    let g = |id: u64| d.guests.iter().find(|g| g.vmid == id).unwrap();
    assert_eq!(g(100).name, evil);
    assert_eq!(g(101).name, "{{guestname}}");
    assert_eq!(g(100).jobs, vec![evil.clone()]);
    assert_eq!(d.cluster_name.as_deref(), Some(evil.as_str()));
    assert_eq!(g(100).targets[0].comment.as_deref(), Some("{{ undefined_var }}"));
    assert!(g(100).message.contains("{{ undefined_var }}"), "{}", g(100).message);
    assert_eq!(d.orphans[0].comment.as_deref(), Some(evil.as_str()));
}

// ---------------- systemd units ----------------

#[tokio::test]
async fn services_playbook_with_stub_systemctl() {
    if !ansible_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("PWNED");
    let mut vars = stub_env(json!({"SYMO_STUB_MARKER": marker.display().to_string()}));
    vars["required_services"] = json!(["sshd", "cron.service", "nonexistent"]);
    vars["ignore_units"] = json!(["dnf-makecache.*"]);
    let o = runner().run("services.yml", &Target::local(), &vars).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    let d: ServicesData = serde_json::from_value(TaskKind::Services.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    assert!(d.available && d.error.is_none(), "{:?}", d.error);
    assert_eq!(d.system_state.as_deref(), Some("degraded"));
    let units: Vec<_> = d.failed.iter().map(|u| (u.unit.as_str(), u.ignored)).collect();
    assert_eq!(units, [("backup.service", false), ("dnf-makecache.timer", true), ("evil.service", false)]);
    assert_eq!(d.failed[0].description, "Nightly backup");
    // unit descriptions come from the server: never templated
    assert!(d.failed[2].description.starts_with("{{ lookup("), "{}", d.failed[2].description);
    assert!(!marker.exists());
    let req: Vec<_> = d.required.iter().map(|r| (r.unit.as_str(), r.load.as_str(), r.active.as_str())).collect();
    assert_eq!(req, [("sshd.service", "loaded", "active"), ("cron.service", "loaded", "inactive"), ("nonexistent.service", "not-found", "inactive")],
        "a name without suffix is a service");
    assert_eq!(d.required[0].enabled.as_deref(), Some("enabled"));
}

#[tokio::test]
async fn services_playbook_on_localhost() {
    if !ansible_available() || !std::path::Path::new("/run/systemd/system").exists() {
        return;
    }
    let d: ServicesData = run_typed(TaskKind::Services, json!({"required_services": ["no-such-unit-xyz"]})).await;
    assert!(d.available, "{:?}", d.error);
    assert!(d.system_state.is_some());
    assert_eq!(d.required[0].load, "not-found");
}

// ---------------- disk health ----------------

#[tokio::test]
async fn disk_health_playbook_with_stubs() {
    if !ansible_available() {
        return;
    }
    let mdstat = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../testenv/stubs/fixtures/mdstat");
    let mut vars = stub_env(json!({}));
    vars["symo_mdstat"] = json!(mdstat.display().to_string());
    vars["temp_warn_c"] = json!(50);
    let o = runner().run("disk_health.yml", &Target::local(), &vars).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    let d: DiskHealthData = serde_json::from_value(TaskKind::DiskHealth.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    assert!(d.smartctl && d.error.is_none(), "{:?}", d.error);
    assert_eq!((d.temp_warn_c, d.temp_crit_c), (50.0, 65.0));
    assert_eq!(d.disks.len(), 5);
    // two disks behind a MegaRAID controller share /dev/bus/0: the names stay unique
    let names: Vec<&str> = d.disks.iter().map(|x| x.name.as_str()).collect();
    assert_eq!(&names[3..], ["/dev/bus/0 [megaraid_disk_00]", "/dev/bus/0 [megaraid_disk_01]"]);
    assert_eq!(d.disks[4].device_type.as_deref(), Some("megaraid,1"));
    assert_eq!((d.disks[4].serial.as_deref(), d.disks[4].grown_defects, d.disks[4].passed), (Some("Z1Z1"), Some(0), Some(true)));
    assert_eq!(d.disks[0].name, "/dev/sda");
    let sda = &d.disks[0];
    assert_eq!((sda.protocol.as_deref(), sda.model.as_deref(), sda.passed, sda.reallocated, sda.pending, sda.temperature_c),
        (Some("ATA"), Some("WDC WD40EFRX"), Some(true), Some(8), Some(2), Some(58.0)));
    assert_eq!(sda.capacity_bytes, Some(4_000_787_030_016));
    let nvme = &d.disks[1];
    assert_eq!((nvme.nvme_critical_warning, nvme.percentage_used, nvme.available_spare, nvme.capacity_bytes),
        (Some(0), Some(3.0), Some(100.0), Some(1_000_204_886_016)));
    let vda = &d.disks[2];
    assert!(!vda.smart_available && vda.passed.is_none());
    assert!(vda.error.as_deref().unwrap().contains("Unable to detect device type"));
    let md1 = d.md.iter().find(|m| m.name == "md1").unwrap();
    assert!(md1.degraded);
    assert_eq!((md1.level.as_deref(), md1.status.as_deref(), md1.raid_disks, md1.active_disks), (Some("raid5"), Some("_UU"), Some(3), Some(2)));
    assert_eq!(md1.failed_devices, ["sdb1"]);
    assert_eq!(md1.devices, ["sdd1", "sdc1", "sdb1"]);
    assert_eq!((md1.sync_action.as_deref(), md1.sync_progress), (Some("recovery"), Some(8.5)));
    let md0 = d.md.iter().find(|m| m.name == "md0").unwrap();
    assert!(!md0.degraded && md0.sync_action.is_none());
    assert_eq!(d.zpools.len(), 2);
    assert_eq!((d.zpools[1].name.as_str(), d.zpools[1].health.as_str(), d.zpools[1].capacity_percent, d.zpools[1].fragmentation_percent),
        ("tank", "DEGRADED", 92.0, None));
}

#[tokio::test]
async fn disk_health_playbook_on_localhost() {
    if !ansible_available() {
        return;
    }
    // without smartctl / RAID / ZFS: an empty but valid result
    let d: DiskHealthData = run_typed(TaskKind::DiskHealth, json!({})).await;
    assert!(d.error.is_none(), "{:?}", d.error);
    if !d.smartctl {
        assert!(d.disks.is_empty());
    }
}

// ---------------- vulnerabilities ----------------

fn vuln_env(extra: Value) -> Value {
    let stubs = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../testenv/stubs");
    let mut env = json!({"PATH": format!("{}:{}:{}", stubs.join("vuln").display(), stubs.display(), std::env::var("PATH").unwrap())});
    env.as_object_mut().unwrap().extend(extra.as_object().cloned().unwrap_or_default());
    json!({"symo_env": env})
}

fn fixture(name: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../testenv/stubs/fixtures").join(name).display().to_string()
}

type OsvRequests = std::sync::Arc<std::sync::Mutex<Vec<(String, Value)>>>;

/// Stub of api.osv.dev: openssl and bash are affected; records the requests.
async fn osv_stub(marker: &std::path::Path) -> (String, OsvRequests) {
    let seen: OsvRequests = Default::default();
    let s2 = seen.clone();
    let evil = format!("{{{{ lookup('pipe', 'touch {}') }}}}", marker.display());
    let app = axum::Router::new().fallback(move |uri: axum::http::Uri, body: String| {
        let s2 = s2.clone();
        let evil = evil.clone();
        async move {
            let req: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            s2.lock().unwrap().push((uri.path().to_string(), req.clone()));
            let affected = |name: &str| matches!(name, "openssl" | "bash");
            let out = match uri.path() {
                "/v1/querybatch" => json!({"results": req["queries"].as_array().unwrap().iter().map(|q| {
                    if affected(q["package"]["name"].as_str().unwrap()) { json!({"vulns": [{"id": "X", "modified": "2024-01-01T00:00:00Z"}]}) } else { json!({}) }
                }).collect::<Vec<_>>()}),
                "/v1/query" => match req["package"]["name"].as_str().unwrap() {
                    "openssl" => json!({"vulns": [
                        {"id": "DEBIAN-CVE-2024-5535", "upstream": ["CVE-2024-5535"], "details": "SSL_select_next_proto buffer overread\nmore text",
                         "affected": [{"package": {"name": "openssl", "ecosystem": "Debian:12"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]},
                        {"id": "DSA-5764-1", "aliases": ["CVE-2024-5535"], "summary": "openssl - security update",
                         "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
                         "affected": [{"package": {"name": "openssl", "ecosystem": "Debian:12"},
                                       "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.14-1~deb12u2"}]}]}]}
                    ]}),
                    _ => json!({"vulns": [
                        {"id": "DEBIAN-CVE-2022-3715", "upstream": ["CVE-2022-3715"], "summary": evil,
                         "affected": [{"package": {"name": "bash", "ecosystem": "Debian:12"}, "ecosystem_specific": {"urgency": "unimportant"},
                                       "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}
                    ]}),
                },
                _ => json!({}),
            };
            axum::Json(out)
        }
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (format!("http://{addr}"), seen)
}

async fn run_vulns(vars: Value) -> VulnerabilitiesData {
    let o = runner().run("vulnerabilities.yml", &Target::local(), &vars).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    serde_json::from_value(TaskKind::Vulnerabilities.normalize_output(o.result.unwrap()).unwrap()).unwrap()
}

#[tokio::test]
async fn vulnerabilities_debian_via_osv_stub() {
    if !ansible_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("PWNED");
    let (url, seen) = osv_stub(&marker).await;
    let mut vars = vuln_env(json!({"SYMO_STUB_MARKER": marker.display().to_string()}));
    vars["symo_vuln_backend"] = json!("dpkg");
    vars["symo_os_release"] = json!(fixture("os-release-debian12"));
    vars["symo_osv_url"] = json!(url);
    vars["osv"] = json!(true);
    vars["min_severity"] = json!("all");
    let d = run_vulns(vars.clone()).await;
    assert!(d.available && d.error.is_none(), "{:?}", d.error);
    assert_eq!((d.source.as_deref(), d.ecosystem.as_deref()), (Some("osv"), Some("Debian:12")));
    assert_eq!(d.checked_packages, 3, "openssl, bash, zlib (installed, covered)");
    assert_eq!(d.not_covered, ["pve-manager", "proxmox-backup-client"]);
    assert_eq!(d.filter.min_severity.as_deref(), Some("all"));
    assert_eq!(d.filter.only_fixable, None);
    // requests: one batch with the covered source packages, details only for the affected ones
    let reqs = seen.lock().unwrap().clone();
    assert_eq!(reqs[0].0, "/v1/querybatch");
    let names: Vec<&str> = reqs[0].1["queries"].as_array().unwrap().iter().map(|q| q["package"]["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["openssl", "bash", "zlib"], "Proxmox packages and removed packages are not sent");
    assert_eq!(reqs[0].1["queries"][0], json!({"package": {"name": "openssl", "ecosystem": "Debian:12"}, "version": "3.0.11-1~deb12u1"}));
    let detail: Vec<&str> = reqs[1..].iter().map(|(p, b)| { assert_eq!(p, "/v1/query"); b["package"]["name"].as_str().unwrap() }).collect();
    assert_eq!(detail, ["openssl", "bash"]);
    // DSA + DEBIAN-CVE of the same CVE are one entry with the fix and the CVSS severity
    assert_eq!(d.vulns.len(), 2);
    let o = &d.vulns[0];
    assert_eq!((o.id.as_str(), o.package.as_str(), o.installed.as_deref(), o.fixed.as_deref()),
        ("DSA-5764-1", "openssl", Some("3.0.11-1~deb12u1"), Some("3.0.14-1~deb12u2")));
    assert_eq!((o.severity.as_str(), o.cvss_score, o.aliases.clone()), ("critical", Some(9.8), vec!["CVE-2024-5535".to_string()]));
    assert_eq!(o.binaries, ["libssl3", "openssl"]);
    assert_eq!(o.url.as_deref(), Some("https://osv.dev/vulnerability/DSA-5764-1"));
    let b = &d.vulns[1];
    assert_eq!((b.package.as_str(), b.severity.as_str(), b.fixed.as_deref(), b.rating.as_deref()), ("bash", "low", None, Some("unimportant")));
    // data from the server and from OSV is never templated
    assert!(b.summary.as_deref().unwrap().starts_with("{{ lookup("), "{:?}", b.summary);
    assert!(!marker.exists(), "a lookup in the data was executed");

    // Ubuntu: LTS ecosystem
    vars["symo_os_release"] = json!(fixture("os-release-ubuntu2404"));
    let d = run_vulns(vars.clone()).await;
    assert_eq!(d.ecosystem.as_deref(), Some("Ubuntu:24.04:LTS"));
    // Debian sid: no OSV ecosystem → cannot run here, no request
    let before = seen.lock().unwrap().len();
    vars["symo_os_release"] = json!(fixture("os-release-sid"));
    let d = run_vulns(vars.clone()).await;
    assert!(!d.available && d.error.as_deref().unwrap().contains("No OSV.dev ecosystem"), "{:?}", d.error);
    assert_eq!(seen.lock().unwrap().len(), before);
    // OSV off (the default): nothing leaves the host
    vars["symo_os_release"] = json!(fixture("os-release-debian12"));
    vars["osv"] = json!(false);
    let d = run_vulns(vars.clone()).await;
    assert!(!d.available && d.error.as_deref().unwrap().contains("OSV.dev lookup is off"), "{:?}", d.error);
    assert_eq!(seen.lock().unwrap().len(), before, "no request with osv off");
    // OSV unreachable: the check ran and failed
    vars["osv"] = json!(true);
    vars["symo_osv_url"] = json!("http://127.0.0.1:1");
    let d = run_vulns(vars).await;
    assert!(d.available && d.error.as_deref().unwrap().starts_with("OSV.dev:"), "{:?}", d.error);
}

#[tokio::test]
async fn vulnerabilities_dnf_advisories() {
    if !ansible_available() {
        return;
    }
    let mut vars = vuln_env(json!({}));
    vars["symo_vuln_backend"] = json!("dnf");
    vars["symo_dnf_cmd"] = json!("dnf5");
    vars["only_fixable"] = json!("no");
    let d = run_vulns(vars.clone()).await;
    assert!(d.available && d.error.is_none(), "{:?}", d.error);
    assert_eq!((d.source.as_deref(), d.ecosystem.as_deref(), d.checked_packages), (Some("dnf"), Some("dnf5"), 7), "installed package versions");
    assert_eq!(d.filter.only_fixable, Some(false));
    let got: Vec<(&str, &str, Option<&str>, Option<&str>, &str)> = d.vulns.iter()
        .map(|v| (v.id.as_str(), v.package.as_str(), v.installed.as_deref(), v.fixed.as_deref(), v.severity.as_str())).collect();
    assert_eq!(got, [
        ("CVE-2024-1111", "openssl", Some("1:3.2.1-1.fc41"), Some("1:3.2.2-1.fc41"), "high"),
        ("CVE-2024-2222", "curl", Some("8.9.0-1.fc41"), Some("8.9.1-2.fc41"), "medium"),
        ("FEDORA-2024-ab1", "vim", Some("2:9.1.0-1.fc41"), Some("2:9.1.1-1.fc41"), "unknown"),
    ], "header skipped, one entry per CVE and source package (binaries and arches merged), sorted by severity, epochs kept, 0: dropped");
    assert_eq!(d.vulns[0].binaries, ["openssl-libs", "openssl"]);
    assert_eq!(d.vulns[2].binaries, ["vim-enhanced"]);
    assert_eq!(d.vulns[0].url.as_deref(), Some("https://access.redhat.com/security/cve/CVE-2024-1111"));
    assert!(d.vulns[2].aliases.is_empty() && d.vulns[2].url.is_none());
    // dnf4 output format
    vars["symo_dnf_cmd"] = json!("dnf");
    let d = run_vulns(vars).await;
    let got: Vec<(&str, &str, &str)> = d.vulns.iter().map(|v| (v.id.as_str(), v.package.as_str(), v.severity.as_str())).collect();
    assert_eq!(got, [("CVE-2024-5555", "kernel", "critical"), ("CVE-2024-1111", "openssl", "high"), ("CVE-2024-3333", "curl", "low")],
        "CVE-2024-4444 is fixed by the newer of the two installed kernels (regression: RHEL 10 server red forever)");
    let k = &d.vulns[0];
    assert_eq!(k.installed.as_deref(), Some("6.12.0-211.22.1.el10_2, 6.12.0-264.22.1.el10_3"), "every installed kernel");
    assert_eq!(d.ecosystem.as_deref(), Some("dnf"));
}

#[tokio::test]
async fn vulnerabilities_pkg_audit() {
    if !ansible_available() {
        return;
    }
    for fetch_fails in [false, true] {
        let mut vars = vuln_env(if fetch_fails { json!({"STUB_PKG_FETCH_FAIL": "1"}) } else { json!({}) });
        vars["symo_vuln_backend"] = json!("pkg");
        let d = run_vulns(vars).await;
        assert!(d.available && d.error.is_none(), "{:?}", d.error);
        assert_eq!((d.source.as_deref(), d.ecosystem.as_deref(), d.checked_packages), (Some("pkg"), Some("VuXML"), 120));
        assert_eq!(d.vulns.len(), 2, "fetch fails: {fetch_fails}");
        let curl = d.vulns.iter().find(|v| v.package == "curl").unwrap();
        assert_eq!((curl.id.as_str(), curl.installed.as_deref(), curl.fixed.as_deref(), curl.severity.as_str()),
            ("CVE-2023-38545", Some("8.1.0"), Some("8.4.0"), "unknown"));
        assert_eq!(curl.aliases, ["CVE-2023-38545", "CVE-2023-38546"]);
        assert_eq!(curl.summary.as_deref(), Some("curl -- SOCKS5 heap buffer overflow"));
        let sudo = d.vulns.iter().find(|v| v.package == "sudo").unwrap();
        assert_eq!((sudo.id.as_str(), sudo.fixed.as_deref()), ("VuXML-abcdef12", Some("1.9.15p5")));
    }
}

#[tokio::test]
async fn vulnerabilities_without_package_manager() {
    if !ansible_available() {
        return;
    }
    let mut vars = vuln_env(json!({}));
    vars["symo_vuln_backend"] = json!("none");
    let d = run_vulns(vars).await;
    assert!(!d.available && d.error.as_deref().unwrap().contains("No supported package manager"));
    assert!(d.vulns.is_empty());
}

// ---------------- SNMP ----------------

fn snmp_target(cfg: symoi::snmp::SnmpConfig, host: &str, default_community: Option<&str>) -> Target {
    let defaults = symoi::snmp::SnmpDefaults { community: default_community.map(Into::into) };
    // a device without SSH login (switch with SNMP only): no CLI fallback
    Target { snmp: Some(symoi::snmp::resolve(&cfg, host, &defaults)), user: String::new(), ..Target::local() }
}

fn snmp_v2(community: Option<&str>, port: u16) -> symoi::snmp::SnmpConfig {
    symoi::snmp::SnmpConfig { version: symoi::snmp::SnmpVersion::V2c, port, community: community.map(Into::into), ..Default::default() }
}

/// Runs snmp.yml with the stub net-snmp tools (testenv/stubs/snmp); returns
/// the normalized data and the logged command lines.
async fn snmp_stub_run(target: &Target, params: Value) -> (SnmpData, String) {
    let stubs = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../testenv/stubs/snmp");
    let log = tempfile::NamedTempFile::new().unwrap();
    let mut p = TaskKind::Snmp.sanitize_params(&params).unwrap();
    p.as_object_mut().unwrap().insert(
        "symo_env".into(),
        json!({"PATH": format!("{}:{}", stubs.display(), std::env::var("PATH").unwrap()), "SNMP_STUB_LOG": log.path()}),
    );
    let o = runner().run("snmp.yml", target, &p).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    let d = serde_json::from_value(TaskKind::Snmp.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    (d, std::fs::read_to_string(log.path()).unwrap())
}

#[tokio::test]
async fn snmp_playbook_fs_switch() {
    if !ansible_available() {
        return;
    }
    let t = snmp_target(snmp_v2(Some("fs-ro"), 161), "192.0.2.10", Some("global-ro"));
    let (d, log) = snmp_stub_run(&t, json!({"watch_ports": ["uplink-core"]})).await;
    assert!(d.available, "{:?}", d.error);
    assert_eq!(d.version.as_deref(), Some("2c"));
    assert_eq!((d.vendor.as_deref(), d.model.as_deref(), d.os_version.as_deref(), d.platform.as_deref()),
               (Some("FS"), Some("S5850-48S6Q"), Some("7.4.1.r3"), Some("fs_fsos")));
    assert!(d.system.descr.contains("FSOS Software") && d.system.descr.contains('\n'), "multi-line sysDescr: {:?}", d.system.descr);
    assert_eq!((d.system.name.as_str(), d.system.location.as_str(), d.system.uptime_seconds), ("sw-core-01", "DC1 rack 12", Some(1_234_567)));
    assert_eq!(d.interfaces.iter().map(|i| i.index).collect::<Vec<_>>(), vec![1, 2, 49, 50, 100]);
    let up = d.interfaces.iter().find(|i| i.index == 49).unwrap();
    assert_eq!((up.name.as_str(), up.alias.as_str(), up.admin.as_str(), up.oper.as_str()), ("eth-0-49", "uplink-core", "up", "up"));
    assert_eq!(up.speed_mbps, Some(40_000), "ifHighSpeed");
    assert_eq!((up.in_octets, up.out_octets), (Some(9_000_000_000_000), Some(7_000_000_000_000)), "64-bit counters");
    assert_eq!((up.in_errors, up.in_discards, up.mtu), (Some(17), Some(3), Some(9216)));
    assert_eq!(up.mac.as_deref(), Some("64:9d:99:11:22:31"));
    let down = d.interfaces.iter().find(|i| i.index == 2).unwrap();
    assert_eq!((down.oper.as_str(), down.alias.as_str()), ("down", "server-07"));
    assert_eq!(d.interfaces.iter().find(|i| i.index == 50).unwrap().admin, "down");
    let vlan = d.interfaces.iter().find(|i| i.index == 100).unwrap();
    assert_eq!((vlan.if_type, vlan.speed_mbps), (Some(136), None));
    assert_eq!(d.watch_ports, vec!["uplink-core"]);
    // credentials only in snmp.conf, never on the command line
    assert!(log.contains("udp:192.0.2.10:161") && log.contains("snmpbulkwalk -Cr50"), "{log}");
    assert!(!log.contains("fs-ro") && !log.contains("global-ro"), "community on a command line: {log}");
}

#[tokio::test]
async fn snmp_playbook_errors_and_v1() {
    if !ansible_available() {
        return;
    }
    // wrong community: the agent does not answer
    let (d, _) = snmp_stub_run(&snmp_target(snmp_v2(Some("wrong"), 161), "192.0.2.10", None), json!({"snmp_timeout": 1})).await;
    assert!(!d.available && d.interfaces.is_empty());
    assert!(d.error.as_deref().unwrap().starts_with("no SNMP response"), "{:?}", d.error);
    // no community on the device: the global default is used
    let (d, _) = snmp_stub_run(&snmp_target(snmp_v2(None, 161), "192.0.2.10", Some("fs-ro")), json!({})).await;
    assert!(d.available, "{:?}", d.error);
    // ... and without a default there is nothing to query with
    let (d, log) = snmp_stub_run(&snmp_target(snmp_v2(None, 161), "192.0.2.10", None), json!({})).await;
    assert!(!d.available && d.error.as_deref().unwrap().contains("community"), "{:?}", d.error);
    assert!(log.is_empty(), "nothing is queried: {log}");
    // v1: no GETBULK
    let v1 = symoi::snmp::SnmpConfig { version: symoi::snmp::SnmpVersion::V1, ..snmp_v2(Some("fs-ro"), 1161) };
    let (d, log) = snmp_stub_run(&snmp_target(v1, "2001:db8::10", None), json!({})).await;
    assert!(d.available && d.version.as_deref() == Some("1"));
    assert!(log.contains("snmpwalk ") && !log.contains("snmpbulkwalk") && log.contains("udp6:[2001:db8::10]:1161"), "{log}");
    // not configured at all
    let o = runner().run("snmp.yml", &Target::local(), &json!({})).await.unwrap();
    let d: SnmpData = serde_json::from_value(TaskKind::Snmp.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    assert_eq!(d.error.as_deref(), Some("SNMP is not configured for this device"));
}

/// Against the SNMP agent of the disposable test target (`make target`:
/// SYMO_TEST_SNMP=127.0.0.1:1161) with v1, v2c and v3.
#[tokio::test]
async fn snmp_playbook_real_agent() {
    let Ok(spec) = std::env::var("SYMO_TEST_SNMP") else { return };
    if !ansible_available() {
        return;
    }
    let (host, port) = spec.rsplit_once(':').unwrap();
    let port: u16 = port.parse().unwrap();
    use symoi::snmp::{SecurityLevel, SnmpConfig, SnmpVersion};
    let v3 = SnmpConfig {
        version: SnmpVersion::V3, port, user: "symoiv3".into(), level: SecurityLevel::AuthPriv,
        auth_protocol: "SHA".into(), auth_password: Some("symoi-auth-pass".into()),
        priv_protocol: "AES".into(), priv_password: Some("symoi-priv-pass".into()), community: None,
    };
    let configs = [
        SnmpConfig { version: SnmpVersion::V1, ..snmp_v2(Some("symoi-test"), port) },
        snmp_v2(None, port), // global default
        v3,
    ];
    for cfg in configs {
        let version = cfg.version;
        let t = snmp_target(cfg, host, Some("symoi-test"));
        let (_, v) = run_kind_on(TaskKind::Snmp, &t, json!({})).await;
        let d: SnmpData = serde_json::from_value(v).unwrap();
        assert!(d.available, "{version:?}: {:?}", d.error);
        assert_eq!((d.system.name.as_str(), d.system.location.as_str(), d.vendor.as_deref()), ("test-switch", "Lab rack 1", Some("Net-SNMP")));
        assert!(d.interfaces.iter().any(|i| i.name == "lo" && i.oper == "up"), "{version:?}: {:?}", d.interfaces);
    }
    // wrong v3 passphrase
    let bad = SnmpConfig { auth_password: Some("wrong-pass".into()), ..SnmpConfig {
        version: SnmpVersion::V3, port, user: "symoiv3".into(), level: SecurityLevel::AuthNoPriv, auth_protocol: "SHA".into(), ..Default::default() } };
    let (_, v) = run_kind_on(TaskKind::Snmp, &snmp_target(bad, host, None), json!({"snmp_timeout": 2, "snmp_retries": 0})).await;
    let d: SnmpData = serde_json::from_value(v).unwrap();
    assert!(!d.available && d.error.is_some(), "{d:?}");
}

async fn run_kind_on(kind: TaskKind, target: &Target, params: Value) -> (Outcome, Value) {
    let params = kind.sanitize_params(&params).expect("valid params");
    let o = runner().run(&kind.playbook(), target, &params).await.expect("runner error");
    assert!(o.success, "{kind}: {:?}\n{}", o.error, o.output);
    let v = kind.normalize_output(o.result.clone().unwrap()).unwrap();
    (o, v)
}

/// "Test connection" of a switch with SSH: the raw login check works without
/// Python and ignores the exit code ("show version" is no Linux command);
/// a wrong password fails. Local runs use the local connection; the real SSH
/// login runs against SYMO_TEST_TARGET.
#[tokio::test]
async fn ssh_login_playbook() {
    if !ansible_available() {
        return;
    }
    let o = runner().run("ssh_login.yml", &Target::local(), &json!({})).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    let r = o.result.unwrap();
    assert_eq!(r["login"], true);
    assert_ne!(r["rc"], 0, "unknown command, still a successful login: {r}");
    let Ok(spec) = std::env::var("SYMO_TEST_TARGET") else {
        eprintln!("SYMO_TEST_TARGET not set – skipping the SSH part");
        return;
    };
    let parts: Vec<&str> = spec.splitn(4, ':').collect();
    let target = |password: &str| Target {
        host: parts[0].into(),
        port: parts[1].parse().unwrap(),
        user: parts[2].into(),
        password: Some(password.into()),
        private_key: None,
        use_become: false,
        become_password: None,
        connection: None,
        snmp: None,
    };
    let o = runner().run_fresh("ssh_login.yml", &target(parts[3]), &json!({})).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    let o = runner().run_fresh("ssh_login.yml", &target("wrong-password"), &json!({})).await.unwrap();
    assert!(!o.success, "a wrong password fails the login check");
}

// ---------------- MAC address table ----------------

/// Runs mac_table.yml with the stub net-snmp tools; `fdb` selects the
/// forwarding tables the stub serves (q / bridge / none).
async fn mac_stub_run(target: &Target, fdb: &str) -> (MacTableData, String) {
    let stubs = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../testenv/stubs/snmp");
    let log = tempfile::NamedTempFile::new().unwrap();
    let mut p = TaskKind::MacTable.sanitize_params(&json!({})).unwrap();
    p.as_object_mut().unwrap().insert(
        "symo_env".into(),
        json!({"PATH": format!("{}:{}", stubs.display(), std::env::var("PATH").unwrap()), "SNMP_STUB_LOG": log.path(), "SNMP_STUB_FDB": fdb}),
    );
    let o = runner().run("mac_table.yml", target, &p).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    let d = serde_json::from_value(TaskKind::MacTable.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    (d, std::fs::read_to_string(log.path()).unwrap())
}

#[tokio::test]
async fn mac_table_playbook_q_bridge() {
    if !ansible_available() {
        return;
    }
    let t = snmp_target(snmp_v2(Some("fs-ro"), 161), "192.0.2.10", None);
    let (d, log) = mac_stub_run(&t, "q").await;
    assert!(d.available, "{:?}", d.error);
    assert_eq!(d.source.as_deref(), Some("q-bridge"));
    let rows: Vec<_> = d.entries.iter().map(|e| (e.mac.as_str(), e.vlan, e.port.as_str(), e.if_index.unwrap_or(0), e.status.as_str())).collect();
    assert_eq!(rows, [
        ("00:1b:21:aa:bb:01", Some(1), "eth-0-1", 1, "learned"),
        ("00:1b:21:aa:bb:02", Some(100), "eth-0-2", 2, "learned"),   // FDB 2 → VLAN 100 (dot1qVlanFdbId)
        ("00:1b:21:aa:bb:03", Some(1), "port 7", 7, "learned"),      // no ifIndex / ifName for bridge port 7
        ("52:54:00:00:00:01", Some(1), "eth-0-49", 49, "learned"),
        ("52:54:00:00:00:02", Some(1), "eth-0-49", 49, "learned"),
        ("52:54:00:00:00:03", Some(1), "eth-0-49", 49, "learned"),
    ], "own MAC (self, port 0) and multicast left out");
    let arp: Vec<_> = d.arp.iter().map(|a| (a.ip.as_str(), a.mac.as_str(), a.if_index.unwrap_or(0))).collect();
    assert_eq!(arp, [("10.0.1.21", "00:1b:21:aa:bb:01", 100), ("10.0.1.22", "00:1b:21:aa:bb:02", 100)], "broadcast left out");
    assert!(log.contains("-Ox udp:192.0.2.10:161 .1.3.6.1.2.1.4.22.1.2"), "ARP as hex: {log}");
    assert!(!log.contains("fs-ro"), "community on a command line: {log}");
}

#[tokio::test]
async fn mac_table_playbook_bridge_fallback_and_errors() {
    if !ansible_available() {
        return;
    }
    let t = snmp_target(snmp_v2(Some("fs-ro"), 161), "192.0.2.10", None);
    let (d, _) = mac_stub_run(&t, "bridge").await;
    assert_eq!(d.source.as_deref(), Some("bridge"));
    let rows: Vec<_> = d.entries.iter().map(|e| (e.mac.as_str(), e.vlan, e.port.as_str())).collect();
    assert_eq!(rows, [("00:1b:21:aa:bb:01", None, "eth-0-1"), ("00:1b:21:aa:bb:09", None, "eth-0-2")]);
    // no forwarding table over SNMP (e.g. a server): available, but empty
    let (d, _) = mac_stub_run(&t, "none").await;
    assert!(d.available && d.source.is_none() && d.entries.is_empty() && d.arp.len() == 2, "{d:?}");
    // no answer
    let (d, _) = mac_stub_run(&snmp_target(snmp_v2(Some("wrong"), 161), "192.0.2.10", None), "q").await;
    assert!(!d.available && d.error.as_deref().unwrap().starts_with("no SNMP response"), "{:?}", d.error);
    // not configured
    let no_ssh = Target { user: String::new(), ..Target::local() };
    let o = runner().run("mac_table.yml", &no_ssh, &json!({})).await.unwrap();
    let d: MacTableData = serde_json::from_value(TaskKind::MacTable.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    assert_eq!(d.error.as_deref(), Some("SNMP is not configured for this device"));
    let o = runner().run("mac_table.yml", &no_ssh, &json!({"mac_source": "cli"})).await.unwrap();
    let d: MacTableData = serde_json::from_value(TaskKind::MacTable.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    assert_eq!(d.error.as_deref(), Some("no SSH access configured for the CLI"));
}

/// The real agent of the test target serves a fake forwarding table
/// (testenv/fake-bridge.py) and its own ARP table.
#[tokio::test]
async fn mac_table_playbook_real_agent() {
    let Ok(spec) = std::env::var("SYMO_TEST_SNMP") else { return };
    if !ansible_available() {
        return;
    }
    let (host, port) = spec.rsplit_once(':').unwrap();
    let t = snmp_target(snmp_v2(Some("symoi-test"), port.parse().unwrap()), host, None);
    let (_, v) = run_kind_on(TaskKind::MacTable, &t, json!({})).await;
    let d: MacTableData = serde_json::from_value(v).unwrap();
    assert!(d.available && d.source.as_deref() == Some("q-bridge"), "{d:?}");
    let rows: Vec<_> = d.entries.iter().map(|e| (e.mac.as_str(), e.vlan, e.port.as_str())).collect();
    assert_eq!(rows, [("02:00:00:00:00:01", Some(10), "lo"), ("02:00:00:00:00:02", Some(10), "port 2"), ("02:00:00:00:00:03", Some(20), "port 2")]);
}

// ---------------- Switch CLI (Lenovo CNOS) ----------------

/// Params with the stub CNOS "show" command (testenv/stubs/cnos). The raw
/// module does not get the play environment, so a wrapper in a temp dir sets
/// the stub's variables (log file, faults). Returns the params, the log file
/// and the wrapper dir (keep it alive).
fn cnos_params(kind: TaskKind, params: Value, env: &[(&str, &str)]) -> (Value, tempfile::NamedTempFile, tempfile::TempDir) {
    use std::os::unix::fs::PermissionsExt;
    let stub = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../testenv/stubs/cnos/show");
    let log = tempfile::NamedTempFile::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let vars: String = env.iter().map(|(k, v)| format!("{k}='{v}' ")).collect();
    let wrapper = dir.path().join("show");
    std::fs::write(&wrapper, format!("#!/bin/sh\nCNOS_STUB_LOG='{}' {vars}exec '{}' \"$@\"\n", log.path().display(), stub.display())).unwrap();
    std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut p = kind.sanitize_params(&params).unwrap();
    p.as_object_mut().unwrap().insert("symo_cli_dir".into(), json!(dir.path()));
    (p, log, dir)
}

async fn cnos_run<T: DeserializeOwned>(kind: TaskKind, target: &Target, params: Value, env: &[(&str, &str)]) -> (T, String) {
    let (p, log, _dir) = cnos_params(kind, params, env);
    let o = runner().run(&kind.playbook(), target, &p).await.unwrap();
    assert!(o.success, "{:?}\n{}", o.error, o.output);
    let d = serde_json::from_value(kind.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    (d, std::fs::read_to_string(log.path()).unwrap_or_default())
}

#[tokio::test]
async fn net_info_playbook_cnos() {
    if !ansible_available() {
        return;
    }
    let (d, log): (NetInfoData, String) = cnos_run(TaskKind::NetInfo, &Target::local(), json!({}), &[]).await;
    assert!(d.available, "{:?}", d.error);
    assert_eq!(d.platform.as_deref(), Some("lenovo_cnos"));
    assert_eq!((d.model.as_deref(), d.description.as_deref(), d.os_version.as_deref(), d.bootloader_version.as_deref()),
               (Some("NE0152T"), Some("48x1GE + 4x10GE"), Some("10.10.8.0"), Some("10.10.8.0")));
    assert_eq!((d.device_name.as_deref(), d.memory_mb, d.mtm.as_deref()), (Some("sw-lab-01"), Some(4096), Some("7Y81CTO1WW")));
    assert_eq!(d.cpu.as_deref(), Some("Intel(R) Celeron(R)"));
    assert_eq!(d.uptime_seconds, Some(924 * 86400 + 6 * 3600 + 57 * 60 + 54));
    assert_eq!(d.last_reset.as_deref(), Some("Reset by Service Manager"));
    assert_eq!(d.serial, None, "placeholder serial 00000000000 dropped");
    let psu: Vec<_> = d.power_supplies.iter().map(|p| (p.name.as_str(), p.manufacturer.as_deref(), p.model.as_deref(), p.state.as_str(), p.ok)).collect();
    assert_eq!(psu, [("Power Supply 1", Some("3Y POWER"), Some("YM-1151D"), "Normal ON", true), ("Power Supply 2", Some("3Y POWER"), Some("YM-1151D"), "Normal ON", true)]);
    assert!(d.power_supplies[0].serial.as_deref().unwrap().starts_with("PSU"), "serial from show inventory");
    let fans: Vec<_> = d.fans.iter().map(|f| (f.name.as_str(), f.airflow.as_str(), f.speed_pct, f.rpm, f.ok)).collect();
    assert_eq!(fans, [("Fan1", "Front-to-Back", Some(50), Some(6139), true), ("Fan2", "Front-to-Back", Some(50), Some(6253), true), ("Fan3", "Front-to-Back", Some(50), Some(6139), true)]);
    let temps: Vec<_> = d.temperatures.iter().map(|t| (t.name.as_str(), t.celsius, t.ok)).collect();
    assert_eq!(temps, [("CPU Local", Some(35.0), true), ("FAN", Some(33.0), true), ("LM77", Some(39.0), true), ("LM75", Some(44.0), true)]);
    assert_eq!(d.ports.len(), 53, "52 Ethernet ports + mgmt0");
    let p1 = &d.ports[0];
    assert_eq!((p1.port.as_str(), p1.name.as_str(), p1.status.as_str(), p1.vlan.as_str(), p1.speed.as_str()), ("Ethernet1/1", "server-01", "notconnec", "trunk", "auto"));
    let up = d.ports.iter().find(|p| p.port == "Ethernet1/52").unwrap();
    assert_eq!((up.name.as_str(), up.status.as_str(), up.speed.as_str()), ("-> core-sw-1 p50", "connected", "10000"), "names with spaces (fixed columns)");
    assert_eq!(d.ports.iter().find(|p| p.port == "Ethernet1/50").unwrap().name, "", "-- = no description");
    // only read-only show commands
    assert!(log.lines().all(|l| l.starts_with("show ")), "{log}");
    assert!(log.contains("show version") && log.contains("show env power") && log.contains("show interface status"), "{log}");
}

#[tokio::test]
async fn net_topology_playbook_cnos() {
    if !ansible_available() {
        return;
    }
    let (d, log): (NetTopologyData, String) = cnos_run(TaskKind::NetTopology, &Target::local(), json!({}), &[]).await;
    assert!(d.available, "{:?}", d.error);
    assert_eq!(d.platform.as_deref(), Some("lenovo_cnos"));
    assert!(d.lldp_enabled);
    let rows: Vec<_> = d.neighbors.iter().map(|n| (n.local_port.as_str(), n.device_id.as_str(), n.hold_time, n.capabilities.as_str(), n.port_id.as_str())).collect();
    assert_eq!(rows, [
        ("Ethernet1/52", "core-sw-1", Some(120), "PBR", "ethernet1/1/50"),
        ("mgmt0", "core-sw-2", Some(120), "PBR", "ethernet1/1/52"),
    ], "neighbors in natural port order");
    // detail view merged in: chassis id, management address, system description
    let n = &d.neighbors[0];
    assert_eq!((n.chassis_id.as_deref(), n.system_description.as_deref()), (Some("10.0.20.11"), Some("Lenovo RackSwitch NE2572, CNOS version 10.10.8.0")));
    assert_eq!(n.mgmt_addresses, ["10.0.20.11"]);
    assert_eq!(d.device_name.as_deref(), Some("sw-lab-01"), "device name from show version");
    // only read-only show commands
    assert!(log.lines().all(|l| l.starts_with("show ")), "{log}");
    assert!(log.contains("show version") && log.contains("show lldp neighbors"), "{log}");
}

#[tokio::test]
async fn net_topology_playbook_lldp_off_and_unsupported() {
    if !ansible_available() {
        return;
    }
    // LLDP disabled: not an error, but lldp_enabled false and no neighbors
    let (d, _): (NetTopologyData, String) = cnos_run(TaskKind::NetTopology, &Target::local(), json!({}), &[("CNOS_STUB_LLDP_OFF", "1")]).await;
    assert!(d.available && d.lldp_enabled == false, "{d:?}");
    assert!(d.neighbors.is_empty());
    // not a CNOS switch: "show" is unknown (here: no such command)
    let empty = tempfile::tempdir().unwrap();
    let mut p = TaskKind::NetTopology.sanitize_params(&json!({})).unwrap();
    p["symo_cli_dir"] = json!(empty.path());
    let o = runner().run("net_topology.yml", &Target::local(), &p).await.unwrap();
    assert!(o.success, "{}", o.output);
    let d: NetTopologyData = serde_json::from_value(TaskKind::NetTopology.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    assert!(!d.available && d.error.as_deref().unwrap().contains("not supported"), "{d:?}");
}

#[tokio::test]
async fn net_info_playbook_faults_and_unsupported() {
    if !ansible_available() {
        return;
    }
    let (d, _): (NetInfoData, String) = cnos_run(TaskKind::NetInfo, &Target::local(), json!({}), &[("CNOS_STUB_PSU_FAULT", "1")]).await;
    let psu2 = &d.power_supplies[1];
    assert_eq!((psu2.state.as_str(), psu2.ok), ("12V Output Fault", false));
    let lm75 = d.temperatures.iter().find(|t| t.name == "LM75").unwrap();
    assert_eq!((lm75.celsius, lm75.state.as_str(), lm75.ok), (Some(78.0), "Warning", false));
    // not a CNOS switch: "show" is unknown (here: no such command)
    let empty = tempfile::tempdir().unwrap();
    let mut p = TaskKind::NetInfo.sanitize_params(&json!({})).unwrap();
    p["symo_cli_dir"] = json!(empty.path());
    let o = runner().run("net_info.yml", &Target::local(), &p).await.unwrap();
    assert!(o.success, "{}", o.output);
    let d: NetInfoData = serde_json::from_value(TaskKind::NetInfo.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    assert!(!d.available && d.error.as_deref().unwrap().contains("not supported"), "{d:?}");
}

#[tokio::test]
async fn mac_table_playbook_cli() {
    if !ansible_available() {
        return;
    }
    // no SNMP configured: the CLI
    let (d, log): (MacTableData, String) = cnos_run(TaskKind::MacTable, &Target::local(), json!({}), &[]).await;
    assert!(d.available, "{:?}", d.error);
    assert_eq!((d.source.as_deref(), d.version.as_deref()), (Some("cli"), None));
    assert_eq!(d.entries.len(), 105, "all dynamic entries of the recorded switch");
    assert!(d.entries.iter().all(|e| e.if_index.is_none() && e.status == "dynamic"));
    let uplink = d.entries.iter().filter(|e| e.port == "Ethernet1/52").count();
    assert_eq!(uplink, 98);
    let ports: Vec<&str> = d.entries.iter().map(|e| e.port.as_str()).collect();
    let mut natural = ports.clone();
    natural.sort_by_key(|p| natural_key(p));
    assert_eq!(ports, natural, "natural port order");
    assert_eq!(ports[0], "Ethernet1/14");
    assert!(d.entries.iter().all(|e| e.mac.len() == 17 && e.mac.matches(':').count() == 5), "xxxx.xxxx.xxxx → colons");
    let arp: Vec<_> = d.arp.iter().map(|a| (a.ip.as_str(), a.interface.as_deref())).collect();
    assert_eq!(arp, [("192.0.2.11", Some("mgmt0")), ("192.0.2.12", Some("mgmt0")), ("192.0.2.13", Some("mgmt0")), ("192.0.2.14", Some("Vlan1010"))]);
    assert_eq!(log, "show mac address-table\nshow ip arp vrf all\n");
    // SNMP configured but not answering: falls back to the CLI ...
    let stubs = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../testenv/stubs/snmp");
    let t = Target { user: "admin".into(), ..snmp_target(snmp_v2(Some("wrong"), 161), "192.0.2.10", None) };
    let (mut p, _log, _dir) = cnos_params(TaskKind::MacTable, json!({"snmp_timeout": 1, "snmp_retries": 0}), &[]);
    p["symo_env"] = json!({"PATH": format!("{}:{}", stubs.display(), std::env::var("PATH").unwrap())});
    let o = runner().run("mac_table.yml", &t, &p).await.unwrap();
    let d: MacTableData = serde_json::from_value(TaskKind::MacTable.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    assert_eq!((d.available, d.source.as_deref()), (true, Some("cli")));
    // ... but not with mac_source = snmp
    let (mut p, log, _dir2) = cnos_params(TaskKind::MacTable, json!({"mac_source": "snmp", "snmp_timeout": 1, "snmp_retries": 0}), &[]);
    p["symo_env"] = json!({"PATH": format!("{}:{}", stubs.display(), std::env::var("PATH").unwrap())});
    let o = runner().run("mac_table.yml", &t, &p).await.unwrap();
    let d: MacTableData = serde_json::from_value(TaskKind::MacTable.normalize_output(o.result.unwrap()).unwrap()).unwrap();
    assert!(!d.available && d.error.as_deref().unwrap().starts_with("no SNMP response"), "{d:?}");
    assert_eq!(std::fs::read_to_string(log.path()).unwrap_or_default(), "", "no CLI command");
}

/// Against a real Lenovo CNOS switch, read-only: SYMO_TEST_CNOS=host:port:user,
/// password in SYMO_TEST_CNOS_PASSWORD.
#[tokio::test]
async fn cnos_playbooks_real_switch() {
    let (Ok(spec), Ok(password)) = (std::env::var("SYMO_TEST_CNOS"), std::env::var("SYMO_TEST_CNOS_PASSWORD")) else { return };
    if !ansible_available() {
        return;
    }
    let parts: Vec<&str> = spec.splitn(3, ':').collect();
    let t = Target { host: parts[0].into(), port: parts[1].parse().unwrap(), user: parts[2].into(), password: Some(password),
                     private_key: None, use_become: false, become_password: None, connection: None, snmp: None };
    let (_, v) = run_kind_on(TaskKind::NetInfo, &t, json!({})).await;
    let d: NetInfoData = serde_json::from_value(v).unwrap();
    assert!(d.available && d.platform.as_deref() == Some("lenovo_cnos"), "{d:?}");
    assert!(d.model.is_some() && d.os_version.is_some() && !d.power_supplies.is_empty() && !d.fans.is_empty() && !d.ports.is_empty(), "{d:?}");
    eprintln!("{} {} · {} PSUs · {} fans · {} sensors · {} ports", d.model.unwrap(), d.os_version.unwrap(), d.power_supplies.len(), d.fans.len(), d.temperatures.len(), d.ports.len());
    let (_, v) = run_kind_on(TaskKind::MacTable, &t, json!({"mac_source": "cli"})).await;
    let d: MacTableData = serde_json::from_value(v).unwrap();
    assert!(d.available && d.source.as_deref() == Some("cli") && !d.entries.is_empty(), "{d:?}");
    eprintln!("{} MAC entries, {} ARP entries", d.entries.len(), d.arp.len());
}
