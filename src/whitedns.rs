use flate2::read::GzDecoder;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use tokio::sync::broadcast;

use crate::config::{
    ensure_runtime_engine_dir, next_available_color, Protocol, ProxyProfile,
};

#[cfg(not(target_os = "windows"))]
const EMBEDDED_MASTERDNS_GZ: &[u8] = include_bytes!("../bundled/masterdns-client.gz");
#[cfg(target_os = "windows")]
const EMBEDDED_MASTERDNS_GZ: &[u8] = include_bytes!("../bundled/masterdns-client-windows.exe.gz");
const MASTERDNS_BUNDLED_VERSION: &str = "2026.11.18-7198b45";

pub const DEFAULT_WHITEDNS_RESOLVERS: &[&str] = &[
    "217.218.127.127",
    "217.218.155.155",
    "185.51.200.2",
    "178.22.122.100",
    "10.202.10.10",
    "10.202.10.11",
    "78.157.42.100",
    "78.157.42.101",
    "194.225.150.10",
    "8.8.8.8",
    "8.8.4.4",
    "1.1.1.1",
    "1.0.0.1",
    "9.9.9.9",
    "149.112.112.112",
    "208.67.222.222",
    "208.67.220.220",
    "4.2.2.4",
    "77.88.8.8",
    "94.140.14.14",
];

fn embedded_masterdns_expected_len() -> Result<usize, String> {
    static EXPECTED_LEN: OnceLock<usize> = OnceLock::new();
    if let Some(&len) = EXPECTED_LEN.get() {
        return Ok(len);
    }
    let mut decoder = GzDecoder::new(EMBEDDED_MASTERDNS_GZ);
    let mut count = 0usize;
    let mut buf = [0u8; 32768];
    loop {
        let n = decoder
            .read(&mut buf)
            .map_err(|e| format!("Failed verifying embedded WhiteDNS engine: {e}"))?;
        if n == 0 {
            break;
        }
        count += n;
    }
    let _ = EXPECTED_LEN.set(count);
    Ok(count)
}

pub fn ensure_masterdns_binary() -> Result<PathBuf, String> {
    let bin_dir = ensure_runtime_engine_dir()?;
    #[cfg(target_os = "windows")]
    let bin_path = bin_dir.join("masterdns-client.exe");
    #[cfg(not(target_os = "windows"))]
    let bin_path = bin_dir.join("masterdns-client");
    let ver_path = bin_dir.join("masterdns-client.version");

    if let (Ok(meta), Ok(ver)) = (fs::metadata(&bin_path), fs::read_to_string(&ver_path)) {
        if meta.is_file() && ver.trim() == MASTERDNS_BUNDLED_VERSION {
            let expected_len = embedded_masterdns_expected_len()?;
            if meta.len() as usize == expected_len {
                return Ok(bin_path);
            }
        }
    }

    let tmp_path = bin_dir.join(format!("masterdns-client.tmp.{}", uuid::Uuid::new_v4()));

    let mut decoder = GzDecoder::new(EMBEDDED_MASTERDNS_GZ);
    let mut out_bytes = Vec::with_capacity(8 * 1024 * 1024);
    decoder
        .read_to_end(&mut out_bytes)
        .map_err(|e| format!("Failed decompressing embedded WhiteDNS engine: {e}"))?;

    fs::write(&tmp_path, &out_bytes)
        .map_err(|e| format!("Failed writing WhiteDNS engine binary: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o500))
            .map_err(|e| format!("Failed locking WhiteDNS engine: {e}"))?;
    }
    #[cfg(windows)]
    {
        let _ = fs::remove_file(&bin_path);
    }
    fs::rename(&tmp_path, &bin_path)
        .map_err(|e| format!("Failed finalizing WhiteDNS engine binary: {e}"))?;
    let _ = fs::write(&ver_path, MASTERDNS_BUNDLED_VERSION);

    Ok(bin_path)
}

fn allocate_ephemeral_port() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("Failed allocating loopback port for WhiteDNS: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("Failed reading loopback port: {e}"))?
        .port();
    Ok(port)
}

fn system_ipv4_resolvers() -> Vec<String> {
    let mut out = Vec::new();
    for resolv_path in ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"] {
        if let Ok(raw) = fs::read_to_string(resolv_path) {
            for line in raw.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("nameserver") {
                    let ip = rest.trim();
                    // Include non-loopback IPv4 resolvers (e.g. router / ISP recursive DNS)
                    if ip.contains('.')
                        && !ip.starts_with("127.")
                        && !ip.starts_with("172.19.")
                        && !ip.starts_with("10.10.34.")
                        && !out.iter().any(|x| x == ip)
                    {
                        out.push(ip.to_string());
                    }
                }
            }
        }
    }
    out
}

fn build_resolvers_text(custom: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    let mut push_unique = |s: &str| {
        let clean = s.trim();
        if !clean.is_empty() && !clean.starts_with('#') && !lines.iter().any(|x| x == clean) {
            lines.push(clean.to_string());
        }
    };

    let has_custom = custom
        .split(|c| c == '\n' || c == ',' || c == ';')
        .any(|t| !t.trim().is_empty() && !t.trim().eq_ignore_ascii_case("auto"));

    if has_custom {
        for tok in custom.split(|c| c == '\n' || c == ',' || c == ';') {
            let t = tok.trim();
            if t.eq_ignore_ascii_case("auto") {
                for sys_ip in system_ipv4_resolvers() {
                    push_unique(&sys_ip);
                }
                for def_ip in DEFAULT_WHITEDNS_RESOLVERS {
                    push_unique(def_ip);
                }
            } else {
                push_unique(t);
            }
        }
    } else {
        for sys_ip in system_ipv4_resolvers() {
            push_unique(&sys_ip);
        }
        for def_ip in DEFAULT_WHITEDNS_RESOLVERS {
            push_unique(def_ip);
        }
    }

    lines.join("\n") + "\n"
}

fn escape_toml_str(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

struct WhiteDnsWorker {
    child: Child,
}

pub struct WhiteDnsManager {
    workers: HashMap<String, WhiteDnsWorker>,
}

impl WhiteDnsManager {
    pub fn new() -> Self {
        Self {
            workers: HashMap::new(),
        }
    }

    pub fn stop_all(&mut self) {
        for (_, mut w) in self.workers.drain() {
            #[cfg(unix)]
            {
                let pid = w.child.id() as i32;
                let _ = nix::sys::signal::kill(
                    nix::unistd::Pid::from_raw(pid),
                    nix::sys::signal::Signal::SIGTERM,
                );
            }
            let _ = w.child.kill();
            let _ = w.child.wait();
        }
    }

    /// Start local WhiteDNS SOCKS5 listeners for the given WhiteDns profiles,
    /// returning a map of `profile.id -> local_socks5_port`.
    pub fn start_profiles(
        &mut self,
        profiles: &[ProxyProfile],
        core_logs: &Arc<StdMutex<VecDeque<String>>>,
        log_tx: &Option<broadcast::Sender<Value>>,
    ) -> Result<HashMap<String, u16>, String> {
        self.stop_all();

        let wdns_profiles: Vec<&ProxyProfile> = profiles
            .iter()
            .filter(|p| p.protocol == Protocol::WhiteDns)
            .collect();

        if wdns_profiles.is_empty() {
            return Ok(HashMap::new());
        }

        let bin = ensure_masterdns_binary()?;
        let base_dir = ensure_runtime_engine_dir()?.join("whitedns-runtime");
        fs::create_dir_all(&base_dir)
            .map_err(|e| format!("Failed creating whitedns runtime dir: {e}"))?;

        let mut port_map = HashMap::new();

        for p in wdns_profiles {
            let port = allocate_ephemeral_port()?;
            let prof_dir = base_dir.join(&p.id);
            fs::create_dir_all(&prof_dir)
                .map_err(|e| format!("Failed creating whitedns profile dir: {e}"))?;

            let raw_domains = if !p.wdns_domains.trim().is_empty() {
                p.wdns_domains.trim()
            } else {
                p.server.trim()
            };
            let domain_items: Vec<String> = raw_domains
                .split(|c| c == ',' || c == '\n' || c == ';')
                .map(|d| d.trim())
                .filter(|d| !d.is_empty())
                .map(|d| format!("\"{}\"", escape_toml_str(d)))
                .collect();

            if domain_items.is_empty() {
                return Err(format!(
                    "WhiteDNS profile \"{}\" is missing a tunnel NS domain",
                    p.name
                ));
            }

            let enc_method = p.wdns_encryption_method.min(5);
            let secret_key = escape_toml_str(p.password.trim());

            let toml_content = format!(
                "PROTOCOL_TYPE = \"SOCKS5\"\n\
                 LISTEN_IP = \"127.0.0.1\"\n\
                 LISTEN_PORT = {port}\n\
                 DOMAINS = [{}]\n\
                 DATA_ENCRYPTION_METHOD = {enc_method}\n\
                 ENCRYPTION_KEY = \"{secret_key}\"\n\
                 SAVE_MTU_SERVERS_TO_FILE = false\n\
                 AUTO_REMOVE_LOW_MTU_SERVERS = true\n\
                 RESOLVER_BALANCING_STRATEGY = 9\n",
                domain_items.join(", ")
            );

            let cfg_file = prof_dir.join("client_config.toml");
            let res_file = prof_dir.join("client_resolvers.txt");
            fs::write(&cfg_file, toml_content)
                .map_err(|e| format!("Failed writing WhiteDNS config: {e}"))?;
            fs::write(&res_file, build_resolvers_text(&p.wdns_resolvers))
                .map_err(|e| format!("Failed writing WhiteDNS resolvers: {e}"))?;

            let mut wdns_cmd = Command::new(&bin);
            wdns_cmd
                .current_dir(&prof_dir)
                .args(["-config"])
                .arg(&cfg_file)
                .args(["-resolvers"])
                .arg(&res_file)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                wdns_cmd.creation_flags(0x0800_0000);
            }
            let mut child = wdns_cmd
                .spawn()
                .map_err(|e| format!("Failed spawning WhiteDNS client for \"{}\": {e}", p.name))?;

            let tag_name = p.name.clone();
            if let Some(stdout) = child.stdout.take() {
                let logs_ref = Arc::clone(core_logs);
                let tx_ref = log_tx.clone();
                let tname = tag_name.clone();
                std::thread::spawn(move || {
                    let reader = BufReader::new(stdout);
                    for line in reader.lines().map_while(Result::ok) {
                        push_wdns_log(&logs_ref, &tx_ref, format!("[WhiteDNS:{tname}] {line}"));
                    }
                });
            }
            if let Some(stderr) = child.stderr.take() {
                let logs_ref = Arc::clone(core_logs);
                let tx_ref = log_tx.clone();
                let tname = tag_name;
                std::thread::spawn(move || {
                    let reader = BufReader::new(stderr);
                    for line in reader.lines().map_while(Result::ok) {
                        push_wdns_log(&logs_ref, &tx_ref, format!("[WhiteDNS:{tname}] {line}"));
                    }
                });
            }

            port_map.insert(p.id.clone(), port);
            self.workers.insert(p.id.clone(), WhiteDnsWorker { child });
        }

        // Brief settle window so local SOCKS5 port is listening before sing-box probes it
        std::thread::sleep(std::time::Duration::from_millis(120));
        Ok(port_map)
    }
}

impl Drop for WhiteDnsManager {
    fn drop(&mut self) {
        self.stop_all();
    }
}

fn push_wdns_log(
    buf: &Arc<StdMutex<VecDeque<String>>>,
    tx: &Option<broadcast::Sender<Value>>,
    line: String,
) {
    {
        let mut guard = buf.lock().unwrap();
        if guard.len() >= 250 {
            guard.pop_front();
        }
        guard.push_back(line.clone());
    }
    if let Some(sender) = tx {
        let _ = sender.send(json!({ "type": "core_log", "line": line }));
    }
}

pub fn whitedns_desktop_state_path() -> Option<PathBuf> {
    let cfg = dirs::config_dir()?;
    let p = cfg.join("WhiteDNS Desktop").join("state.json");
    if p.is_file() {
        Some(p)
    } else {
        None
    }
}

/// One-click importer from an installed WhiteDNS Desktop `state.json`.
pub fn import_from_whitedns_desktop(existing: &[ProxyProfile]) -> Result<Vec<ProxyProfile>, String> {
    let path = whitedns_desktop_state_path()
        .ok_or_else(|| "WhiteDNS Desktop state.json was not found in ~/.config/WhiteDNS Desktop".to_string())?;
    let raw = fs::read_to_string(&path)
        .map_err(|e| format!("Failed reading WhiteDNS state.json: {e}"))?;
    let v: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("Invalid WhiteDNS state.json: {e}"))?;

    let mut resolver_map: HashMap<String, String> = HashMap::new();
    if let Some(r_arr) = v["resolverProfiles"].as_array() {
        for r in r_arr {
            if let (Some(id), Some(txt)) = (r["id"].as_str(), r["resolverText"].as_str()) {
                resolver_map.insert(id.to_string(), txt.to_string());
            }
        }
    }

    let mut imported = Vec::new();
    let mut pool = existing.to_vec();

    if let Some(c_arr) = v["connectionProfiles"].as_array() {
        for item in c_arr {
            let mut domains: Vec<String> = Vec::new();
            if let Some(d_arr) = item["domains"].as_array() {
                for d in d_arr {
                    if let Some(s) = d.as_str() {
                        let t = s.trim();
                        if !t.is_empty() {
                            domains.push(t.to_string());
                        }
                    }
                }
            }
            if domains.is_empty() {
                if let Some(d) = item["domain"].as_str() {
                    if !d.trim().is_empty() {
                        domains.push(d.trim().to_string());
                    }
                }
            }
            if domains.is_empty() {
                continue;
            }

            let key = item["encryptionKey"]
                .as_str()
                .or_else(|| item["publicKey"].as_str())
                .unwrap_or("")
                .to_string();
            let method = item["encryptionMethod"].as_u64().unwrap_or(1) as u8;
            let engine = item["importType"].as_str().unwrap_or("masterdns").to_string();
            let res_id = item["resolverProfileId"].as_str().unwrap_or("");
            let resolvers = resolver_map.get(res_id).cloned().unwrap_or_default();

            let mut prof = ProxyProfile::default();
            prof.name = item["name"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("WhiteDNS Profile")
                .to_string();
            prof.protocol = Protocol::WhiteDns;
            prof.server = domains[0].clone();
            prof.port = 53;
            prof.wdns_domains = domains.join(", ");
            prof.password = key;
            prof.wdns_encryption_method = method;
            prof.wdns_engine = engine;
            prof.wdns_resolvers = resolvers;
            prof.color = next_available_color(&pool, None);

            pool.push(prof.clone());
            imported.push(prof);
        }
    }

    if imported.is_empty() {
        return Err("No configured WhiteDNS profiles with domains found in WhiteDNS Desktop".to_string());
    }
    Ok(imported)
}
