//! Guessing the operating system from version strings and network behaviour.

use crate::model::Host;

/// Package versions that belong to one release: (start of version, must contain, release).
const OPENSSH: [(&str, &str, &str); 40] = [
    ("4.3", "Debian", "Debian 4"),
    ("4.7p1", "ubuntu", "Ubuntu 8.04"),
    ("5.1p1", "3ubuntu", "Ubuntu 8.10"),
    ("5.1p1", "5ubuntu", "Ubuntu 9.04"),
    ("5.1p1", "6ubuntu", "Ubuntu 9.10"),
    ("5.1p1", "Debian", "Debian 5"),
    ("5.3p1", "ubuntu", "Ubuntu 10.04"),
    ("5.5p1", "ubuntu", "Ubuntu 10.10"),
    ("5.5p1", "Debian", "Debian 6"),
    ("5.8p1", "1ubuntu", "Ubuntu 11.04"),
    ("5.8p1", "7ubuntu", "Ubuntu 11.10"),
    ("5.9p1", "ubuntu", "Ubuntu 12.04"),
    ("6.0p1", "ubuntu", "Ubuntu 12.10"),
    ("6.0p1", "Debian", "Debian 7"),
    ("6.2p2", "ubuntu", "Ubuntu 13.10"),
    ("6.6p1", "ubuntu", "Ubuntu 14.04"),
    ("6.6.1p1", "2ubuntu", "Ubuntu 14.04"),
    ("6.7p1", "Debian", "Debian 8"),
    ("6.7p1", "Raspbian", "Raspbian 8"),
    ("7.2p2", "ubuntu", "Ubuntu 16.04"),
    ("7.4p1", "Raspbian", "Raspbian 9"),
    ("7.4p1", "Debian", "Debian 9"),
    ("7.6p1", "ubuntu", "Ubuntu 18.04"),
    ("7.9p1", "Raspbian", "Raspbian 10"),
    ("7.9p1", "Debian", "Debian 10"),
    ("8.2p1", "ubuntu", "Ubuntu 20.04"),
    ("8.4p1", "Raspbian", "Raspbian 11"),
    ("8.4p1", "Debian", "Debian 11"),
    ("8.9p1", "ubuntu", "Ubuntu 22.04"),
    ("9.0p1", "1ubuntu7", "Ubuntu 22.10"),
    ("9.0p1", "1ubuntu8", "Ubuntu 23.04"),
    ("9.2p1", "Raspbian", "Raspbian 12"),
    ("9.2p1", "Debian", "Debian 12"),
    ("9.3p1", "ubuntu", "Ubuntu 23.10"),
    ("9.6p1", "ubuntu", "Ubuntu 24.04"),
    ("9.7p1", "ubuntu", "Ubuntu 24.10"),
    ("9.9p1", "ubuntu", "Ubuntu 25.04"),
    ("10.0p1", "ubuntu", "Ubuntu 25.10"),
    ("10.0p1", "Debian", "Debian 13"),
    ("10.0p2", "Debian", "Debian 13"),
];

/// A few of these were also in a release that lived for only nine months.
const APACHE: [(&str, &str, &str); 18] = [
    ("2.2.8", "ubuntu", "Ubuntu 8.04"),
    ("2.2.14", "ubuntu", "Ubuntu 10.04"),
    ("2.2.16", "debian", "Debian 6"),
    ("2.2.22", "ubuntu", "Ubuntu 12.04"),
    ("2.2.22", "debian", "Debian 7"),
    ("2.4.7", "ubuntu", "Ubuntu 14.04"),
    ("2.4.10", "debian", "Debian 8"),
    ("2.4.18", "ubuntu", "Ubuntu 16.04"),
    ("2.4.25", "debian", "Debian 9"),
    ("2.4.29", "ubuntu", "Ubuntu 18.04"),
    ("2.4.38", "debian", "Debian 10"),
    ("2.4.41", "ubuntu", "Ubuntu 20.04"),
    ("2.4.52", "ubuntu", "Ubuntu 22.04"),
    ("2.4.58", "ubuntu", "Ubuntu 24.04"),
    ("2.2.15", "centos", "CentOS 6"),
    ("2.4.6", "centos", "CentOS 7"),
    ("2.4.37", "centos", "CentOS 8"),
    ("2.4.6", "red hat", "Red Hat 7"),
];

/// IIS ships with Windows, so its version is the version of Windows. Most have a twin for desktops.
const IIS: [(&str, &str); 8] = [
    ("5.0", "Windows 2000"),
    ("5.1", "Windows XP"),
    ("6.0", "Windows Server 2003"),
    ("7.0", "Windows Vista or Server 2008"),
    ("7.5", "Windows 7 or Server 2008 R2"),
    ("8.0", "Windows 8 or Server 2012"),
    ("8.5", "Windows 8.1 or Server 2012 R2"),
    ("10.0", "Windows 10 or Server 2016+"),
];

/// Operating system names that may simply appear in a version or banner.
const NAMES: [(&str, &str); 22] = [
    ("ubuntu", "Ubuntu"),
    ("raspbian", "Raspbian"),
    ("debian", "Debian"),
    ("centos", "CentOS"),
    ("fedora", "Fedora"),
    ("red hat", "Red Hat"),
    ("redhat", "Red Hat"),
    ("rocky", "Rocky Linux"),
    ("almalinux", "AlmaLinux"),
    ("alpine", "Alpine Linux"),
    ("arch linux", "Arch Linux"),
    ("gentoo", "Gentoo"),
    ("suse", "SUSE"),
    ("amazon", "Amazon Linux"),
    ("mageia", "Mageia"),
    ("freebsd", "FreeBSD"),
    ("openbsd", "OpenBSD"),
    ("netbsd", "NetBSD"),
    ("solaris", "Solaris"),
    ("win32", "Windows"),
    ("win64", "Windows"),
    ("windows", "Windows"),
];

/// What a product and its version say about the system they run on.
pub fn from_software(product: &str, version: &str) -> Option<String> {
    let product = product.to_ascii_lowercase();
    let lower = version.to_ascii_lowercase();
    let release = |table: &[(&str, &str, &str)]| {
        let fits = |(v, has, _): &&(&str, &str, &str)| {
            lower
                .strip_prefix(v)
                .is_some_and(|rest| !rest.starts_with(|c: char| c.is_ascii_digit() || c == '.'))
                && lower.contains(&has.to_ascii_lowercase())
                // Ubuntu's old packages call themselves "Debian 4ubuntu6".
                && (has.contains("ubuntu") || !lower.contains("ubuntu"))
        };
        table.iter().find(fits).map(|(_, _, os)| os.to_string())
    };
    if product.contains("openssh") {
        if let Some(os) = release(&OPENSSH) {
            return Some(os);
        }
    } else if product.contains("apache httpd") {
        if let Some(os) = release(&APACHE) {
            return Some(os);
        }
    } else if product.contains("microsoft iis")
        && let Some((_, os)) = IIS.iter().find(|(v, _)| lower.starts_with(v))
    {
        return Some(os.to_string());
    }
    // Since 2017, SQL Server runs on Linux too.
    let years = ["2017", "2019", "2022", "2025"];
    let is_new = years.iter().any(|year| product.contains(year) || lower.starts_with(year));
    if product.contains("microsoft") && !(product.contains("sql server") && is_new) {
        return Some("Windows".into());
    }
    NAMES.iter().find(|(n, _)| lower.contains(n)).map(|(_, os)| os.to_string())
}

/// Most systems start at 64 (Linux, macOS, BSD), Windows at 128, network gear at 255.
pub fn from_ttl(ttl: u8) -> &'static str {
    match ttl {
        0..=64 => "Linux/Unix",
        65..=128 => "Windows",
        _ => "network device",
    }
}

/// Services whose word counts most: they belong to the machine itself, not to a container on it.
const TRUSTED: [&str; 6] = ["smb", "rdp", "ssh", "snmp", "netbios", "ldap"];

/// The best answer from everything the ports said, falling back to the ping reply.
pub fn decide(host: &Host, ttl: Option<u8>) -> Option<String> {
    let specific = |os: &str| os.bytes().any(|b| b.is_ascii_digit());
    let mut best: Option<(u8, &str)> = None;
    for port in &host.ports {
        let Some(os) = port.os.as_deref().filter(|o| !o.is_empty()) else { continue };
        let trusted = TRUSTED.iter().position(|s| *s == port.service);
        let points = u8::from(specific(os)) * 10 + trusted.map_or(0, |i| 8 - i as u8);
        if best.is_none_or(|(p, _)| points > p) {
            best = Some((points, os));
        }
    }
    best.map(|(_, os)| os.to_string()).or_else(|| ttl.map(|t| from_ttl(t).to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Port, Proto};

    #[test]
    fn releases_from_package_versions() {
        let os = |p: &str, v: &str| from_software(p, v).unwrap_or_default();
        assert_eq!(os("OpenSSH", "4.7p1 Debian 8ubuntu1"), "Ubuntu 8.04");
        assert_eq!(os("OpenSSH", "7.4p1 Debian 10+deb9u7"), "Debian 9");
        assert_eq!(os("OpenSSH", "8.2p1 Ubuntu 4ubuntu0.5"), "Ubuntu 20.04");
        assert_eq!(os("OpenSSH", "9.6p1 Ubuntu 3ubuntu13.5"), "Ubuntu 24.04");
        assert_eq!(os("OpenSSH", "10.0p2 Debian 7"), "Debian 13");
        assert_eq!(os("OpenSSH", "for_Windows_8.1"), "Windows");
        assert_eq!(os("OpenSSH", "9.9"), "");
        assert_eq!(os("OpenSSH", "5.5p1 Debian 4ubuntu6"), "Ubuntu 10.10");
        assert_eq!(os("OpenSSH", "5.5p1 Debian 6+squeeze5"), "Debian 6");
        assert_eq!(os("OpenSSH", "5.8p1 Debian 1ubuntu3"), "Ubuntu 11.04");
        assert_eq!(os("OpenSSH", "6.6.1p1 Ubuntu 8"), "Ubuntu", "14.10, not 14.04");
        assert_eq!(os("OpenSSH", "7.9p1 Raspbian 10+deb10u2"), "Raspbian 10");
        assert_eq!(os("Apache httpd", "2.4.41 (Ubuntu)"), "Ubuntu 20.04");
        assert_eq!(os("Apache httpd", "2.4.4 (Win32) OpenSSL/1.0.1"), "Windows");
        assert_eq!(os("Microsoft IIS httpd", "7.5"), "Windows 7 or Server 2008 R2");
        assert_eq!(os("Microsoft IIS httpd", ""), "Windows");
        assert_eq!(os("Microsoft SQL Server", "2016 (13.0.5026)"), "Windows");
        assert_eq!(os("Microsoft SQL Server", "2019 (15.0.4153)"), "");
    }

    #[test]
    fn the_machine_beats_its_containers() {
        let port = |service: &str, os: &str| Port {
            service: service.into(),
            os: Some(os.into()),
            ..Port::new(1, Proto::Tcp)
        };
        let mut h = Host::new("10.10.10.3");
        h.ports = vec![port("http", "Debian 10"), port("ssh", "Ubuntu 20.04"), port("smb", "Windows")];
        assert_eq!(decide(&h, Some(63)).as_deref(), Some("Ubuntu 20.04"));
        h.ports.clear();
        assert_eq!(decide(&h, Some(127)).as_deref(), Some("Windows"));
        assert_eq!(decide(&h, None), None);
    }
}
