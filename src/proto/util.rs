//! Profile helpers both sides need: fresh profile skeletons, UUIDs, and
//! parsing of the address forms the editor and the importers accept.

use std::collections::BTreeMap;

use super::val::{Dict, Settings, Val};

pub fn split_list(s: &str) -> Vec<String> {
    s.split([',', ';', '\n']).map(str::trim).filter(|x| !x.is_empty()).map(str::to_string).collect()
}

pub fn parse_cidr(s: &str) -> Option<(std::net::IpAddr, u32)> {
    let (ip, prefix) = match s.split_once('/') {
        Some((ip, p)) => (ip.trim().parse::<std::net::IpAddr>().ok()?, p.trim().parse::<u32>().ok()?),
        None => {
            let ip: std::net::IpAddr = s.trim().parse().ok()?;
            (ip, if ip.is_ipv6() { 128 } else { 32 })
        }
    };
    let max = if ip.is_ipv6() { 128 } else { 32 };
    (prefix <= max).then_some((ip, prefix))
}

pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.split([':', '-']).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        if p.len() != 2 {
            return None;
        }
        out[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(out)
}

/// Random UUID v4 for new profiles.
pub fn new_uuid() -> String {
    let mut b = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        let _ = f.read_exact(&mut b);
    } else {
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        b = t.to_le_bytes();
    }
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

/// Skeleton settings for a brand-new profile of `kind`.
pub fn new_settings(kind: &str, name: &str) -> Settings {
    let mut s = Settings::new();
    let mut c = Dict::new();
    c.insert("id".into(), Val::Str(name.to_string()));
    c.insert("type".into(), Val::Str(kind.to_string()));
    c.insert("uuid".into(), Val::Str(new_uuid()));
    c.insert("autoconnect".into(), Val::Bool(kind != "wireguard"));
    s.insert("connection".into(), c);
    match kind {
        "802-11-wireless" => {
            let mut w = Dict::new();
            w.insert("mode".into(), Val::Str("infrastructure".into()));
            s.insert("802-11-wireless".into(), w);
        }
        "802-3-ethernet" => {
            s.insert("802-3-ethernet".into(), Dict::new());
        }
        "bond" => {
            let mut b = Dict::new();
            b.insert("options".into(), Val::StrMap(BTreeMap::from([("mode".into(), "active-backup".into()), ("miimon".into(), "100".into())])));
            s.insert("bond".into(), b);
            s.get_mut("connection").expect("set above").insert("interface-name".into(), Val::Str("bond0".into()));
        }
        "bridge" => {
            s.insert("bridge".into(), Dict::new());
            s.get_mut("connection").expect("set above").insert("interface-name".into(), Val::Str("br0".into()));
        }
        "vlan" => {
            s.insert("vlan".into(), Dict::new());
        }
        "wireguard" => {
            s.insert("wireguard".into(), Dict::new());
            s.get_mut("connection").expect("set above").insert("interface-name".into(), Val::Str("wg0".into()));
            let mut v4 = Dict::new();
            v4.insert("method".into(), Val::Str("manual".into()));
            s.insert("ipv4".into(), v4);
            let mut v6 = Dict::new();
            v6.insert("method".into(), Val::Str("disabled".into()));
            s.insert("ipv6".into(), v6);
        }
        _ => {}
    }
    s
}

/// Settings for a Wi-Fi hotspot (access point mode, shared IPv4).
pub fn hotspot_settings(ssid: &str, password: &str, band: &str, iface: &str) -> Settings {
    let mut s = new_settings("802-11-wireless", "Hotspot");
    s.get_mut("connection").expect("set").insert("autoconnect".into(), Val::Bool(false));
    if !iface.is_empty() {
        s.get_mut("connection").expect("set").insert("interface-name".into(), Val::Str(iface.into()));
    }
    let w = s.get_mut("802-11-wireless").expect("set");
    w.insert("ssid".into(), Val::Bytes(ssid.as_bytes().to_vec()));
    w.insert("mode".into(), Val::Str("ap".into()));
    if !band.is_empty() {
        w.insert("band".into(), Val::Str(band.into()));
    }
    let mut sec = Dict::new();
    sec.insert("key-mgmt".into(), Val::Str("wpa-psk".into()));
    sec.insert("psk".into(), Val::Str(password.into()));
    // WPA2-only (CCMP): the most compatible secure hotspot setting.
    sec.insert("proto".into(), Val::StrList(vec!["rsn".into()]));
    sec.insert("pairwise".into(), Val::StrList(vec!["ccmp".into()]));
    sec.insert("group".into(), Val::StrList(vec!["ccmp".into()]));
    s.insert("802-11-wireless-security".into(), sec);
    let mut v4 = Dict::new();
    v4.insert("method".into(), Val::Str("shared".into()));
    s.insert("ipv4".into(), v4);
    let mut v6 = Dict::new();
    v6.insert("method".into(), Val::Str("ignore".into()));
    s.insert("ipv6".into(), v6);
    s
}

/// Settings to join a Wi-Fi network for the first time.
pub fn wifi_join_settings(ssid: &str, key_mgmt: Option<&str>, password: &str, hidden: bool) -> Settings {
    let mut s = new_settings("802-11-wireless", ssid);
    let w = s.get_mut("802-11-wireless").expect("set");
    w.insert("ssid".into(), Val::Bytes(ssid.as_bytes().to_vec()));
    if hidden {
        w.insert("hidden".into(), Val::Bool(true));
    }
    if let Some(km) = key_mgmt {
        let mut sec = Dict::new();
        sec.insert("key-mgmt".into(), Val::Str(km.into()));
        match km {
            "wpa-psk" | "sae" => {
                sec.insert("psk".into(), Val::Str(password.into()));
            }
            "none" => {
                sec.insert("wep-key0".into(), Val::Str(password.into()));
                sec.insert("wep-key-type".into(), Val::U32(1));
            }
            _ => {}
        }
        s.insert("802-11-wireless-security".into(), sec);
    }
    s
}
