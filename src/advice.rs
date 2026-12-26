//! What to try by hand when no known exploit fits: ready-made commands for the services found.

use crate::exploit::commands::Toolbox;
use crate::model::{Command, Host, Port, Proto, Software, shell_quote};
use crate::report::terminal::useful_names;
use crate::web::paths::has_checks;
use std::path::Path;

const FOLDER_LISTS: [&str; 6] = [
    "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
    "/usr/share/SecLists/Discovery/Web-Content/raft-medium-directories.txt",
    "/usr/share/wordlists/seclists/Discovery/Web-Content/raft-medium-directories.txt",
    "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/dirb/wordlists/common.txt",
];

const NAME_LISTS: [&str; 3] = [
    "/usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt",
    "/usr/share/SecLists/Discovery/DNS/subdomains-top1million-20000.txt",
    "/usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-20000.txt",
];

const USER_LISTS: [&str; 3] = [
    "/usr/share/seclists/Usernames/xato-net-10-million-usernames-dup.txt",
    "/usr/share/SecLists/Usernames/xato-net-10-million-usernames-dup.txt",
    "/usr/share/wordlists/seclists/Usernames/xato-net-10-million-usernames-dup.txt",
];

/// Product, page, user name, password. The page is seen from the product's own folder, or from the top
/// of the website when it starts with a slash.
type Login = (&'static str, &'static str, &'static str, &'static str);

/// The logins that products come with, from the makers' manuals, Metasploit's presets and SecLists.
const FIRST_LOGINS: &[Login] = &[
    ("Apache ActiveMQ", "/admin/", "admin", "admin"),
    ("Apache Airflow", "", "airflow", "airflow"),
    ("Apache Axis2", "/axis2/axis2-admin/", "admin", "axis2"),
    ("Apache Superset", "", "admin", "admin"),
    ("Apache Tomcat", "/manager/html", "tomcat", "s3cret"),
    ("Artifactory", "", "admin", "password"),
    ("Cacti", "", "admin", "admin"),
    ("Centreon", "", "admin", "Centreon!123"),
    ("FUEL CMS", "fuel", "admin", "admin"),
    ("GeoServer", "/geoserver/web/", "admin", "geoserver"),
    ("GLPI", "", "glpi", "glpi"),
    ("Grafana", "", "admin", "admin"),
    ("ISPConfig", "", "admin", "admin"),
    ("LimeSurvey", "admin", "admin", "password"),
    ("ManageEngine OpManager", "", "admin", "admin"),
    ("Mantis Bug Tracker", "", "administrator", "root"),
    ("MinIO", "", "minioadmin", "minioadmin"),
    ("Nagios Core", "/nagios/", "nagiosadmin", "nagiosadmin"),
    ("October CMS", "backend", "admin", "admin"),
    ("OpenEMR", "", "admin", "pass"),
    ("OpenNetAdmin", "", "admin", "admin"),
    ("OpenPLC", "", "openplc", "openplc"),
    ("OPNsense", "", "root", "opnsense"),
    ("Pandora FMS", "", "admin", "pandora"),
    ("pfSense", "", "admin", "pfsense"),
    ("PRTG Network Monitor", "", "prtgadmin", "prtgadmin"),
    ("Sonatype Nexus", "", "admin", "admin123"),
    ("SonarQube", "", "admin", "admin"),
    ("Splunk", "", "admin", "changeme"),
    ("Zabbix", "", "Admin", "zabbix"),
    ("ZoneMinder", "", "admin", "admin"),
];

/// The first list on this computer, or a name the reader will understand.
fn wordlist(places: &[&str]) -> String {
    places.iter().find(|p| Path::new(p).is_file()).map_or("wordlist.txt".into(), |p| p.to_string())
}

/// The address in the form that goes in front of ":80". IPv6 needs brackets there.
fn url_host(host: &Host) -> String {
    if host.addr.contains(':') { format!("[{}]", host.addr) } else { host.addr.clone() }
}

/// Address of a website as typed into a browser, with a slash at the end.
pub fn web_address(host: &Host, port: &Port) -> String {
    if port.url.is_empty() { address_by_ip(host, port) } else { port.url.clone() }
}

/// The same with the IP address, even if the website goes by a name.
fn address_by_ip(host: &Host, port: &Port) -> String {
    let ip = url_host(host);
    match (port.tls, port.number) {
        (false, 80) => format!("http://{ip}/"),
        (true, 443) => format!("https://{ip}/"),
        (false, number) => format!("http://{ip}:{number}/"),
        (true, number) => format!("https://{ip}:{number}/"),
    }
}

/// Address of an application on a web port, or of a page that belongs to it.
fn app_address(host: &Host, port: &Port, app: &Software, page: &str) -> String {
    let home = if app.url.is_empty() { web_address(host, port) } else { app.url.clone() };
    let site = home.match_indices('/').nth(2).map_or(home.len(), |(slash, _)| slash);
    shell_quote(&match page.starts_with('/') {
        true => format!("{}{page}", &home[..site]),
        false => format!("{home}{page}"),
    })
}

/// The domain a name belongs to: "demo.htb" for "www.demo.htb", "shop.co.uk" for "www.shop.co.uk".
fn base_domain(name: &str) -> String {
    const SECOND: [&str; 8] = ["ac", "co", "com", "edu", "gov", "net", "or", "org"];
    let labels: Vec<&str> = name.split('.').collect();
    let keep = match labels[..] {
        // In many countries, the second part from the end belongs to nobody either.
        [.., second, country] if country.len() == 2 && SECOND.contains(&second) => 3,
        _ => 2,
    };
    labels[labels.len().saturating_sub(keep)..].join(".")
}

/// The login a program comes with, if it is a well-known one.
fn first_login(app: &Software) -> Option<&'static Login> {
    FIRST_LOGINS.iter().find(|login| app.product == login.0)
}

/// True if the whole website is one program with an interface of its own, so it has no folders to find.
fn is_one_program(host: &Host, port: &Port) -> bool {
    let root = web_address(host, port);
    let starts_here = |s: &Software| first_login(s).is_some_and(|(_, page, ..)| !page.starts_with('/'));
    port.software.iter().any(|s| s.url == root && (has_checks(&s.product) || starts_here(s)))
}

/// Open a conversation with a port by hand. nc does not know TLS.
fn talk(host: &Host, port: &Port, tools: &Toolbox) -> String {
    if port.tls {
        let at = shell_quote(&format!("{}:{}", url_host(host), port.number));
        format!("openssl s_client -quiet -connect {at}")
    } else {
        format!("{} {} {}", tools.first(&["nc", "ncat"]), shell_quote(&host.addr), port.number)
    }
}

/// At most `max` suggestions, most useful first, for things the scan did not already do.
pub fn next_steps(host: &Host, tools: &Toolbox, max: usize) -> Vec<Command> {
    let ip = &shell_quote(&host.addr);
    let find = |service: &str| host.ports.iter().find(|p| p.service == service);
    let domain = host.ports.iter().find_map(|p| p.domain.clone());
    let controller = find("kerberos").or_else(|| host.ports.iter().find(|p| p.service == "kerberos?"));
    let web: Vec<&Port> = host.ports.iter().filter(|p| p.service == "http").collect();
    let mut out: Vec<Command> = Vec::new();
    let mut add = |run: String, why: String| out.push(Command::new(run, why));

    for port in &web {
        let app = port.software.iter().find_map(|s| Some((s, first_login(s)?)));
        if let Some((app, (product, page, user, password))) = app {
            let whose = match *product {
                // It comes without one. This is the example on the page that asks for it.
                "Apache Tomcat" => format!("a login that many people give {product}"),
                _ => format!("the login {product} comes with"),
            };
            add(
                format!("xdg-open {}", app_address(host, port, app, page)),
                format!("try {whose}: {user} / {password}"),
            );
        }
    }
    let blog = web.iter().find_map(|p| Some((p, p.software.iter().find(|s| s.product == "WordPress")?)));
    if let Some((port, blog)) = blog {
        let flags = if port.tls { " --disable-tls-checks" } else { "" };
        add(
            format!("wpscan --url {}{flags} --enumerate vp,vt,u", app_address(host, port, blog, "")),
            "list every WordPress plugin, theme and user".into(),
        );
    }
    for port in web.iter().filter(|port| !is_one_program(host, port)).take(2) {
        let (url, list) = (web_address(host, port), wordlist(&FOLDER_LISTS));
        let flags = if port.tls { " -k" } else { "" };
        let run = match tools.first(&["feroxbuster", "ffuf", "gobuster"]) {
            "feroxbuster" => format!("feroxbuster{flags} -u {} -w {list}", shell_quote(&url)),
            "ffuf" => format!("ffuf{flags} -ac -u {} -w {list}", shell_quote(&format!("{url}FUZZ"))),
            _ => format!("gobuster dir{flags} -u {} -w {list}", shell_quote(&url)),
        };
        add(run, format!("find hidden folders on port {}", port.number));
    }
    if let (Some(port), Some(name)) = (web.first(), useful_names(host).first()) {
        let (url, base) = (shell_quote(&address_by_ip(host, port)), base_domain(name));
        let flags = if port.tls { " -k" } else { "" };
        add(
            format!("ffuf{flags} -ac -u {url} -H \"Host: FUZZ.{base}\" -w {}", wordlist(&NAME_LISTS)),
            "find more web sites hiding behind other names".into(),
        );
    }
    if let (Some(domain), Some(_)) = (&domain, controller) {
        add(
            format!("kerbrute userenum -d {} --dc {ip} {}", shell_quote(domain), wordlist(&USER_LISTS)),
            "find user names, without trying any password".into(),
        );
        let tool = tools.first(&["GetNPUsers.py", "impacket-GetNPUsers"]);
        add(
            format!("{tool} {}/ -dc-ip {ip} -usersfile users.txt -no-pass", shell_quote(domain)),
            "then write those names to users.txt and see if one gives away its password hash".into(),
        );
    }
    // Our scan has tried the Guest account already. A port from an nmap file was not asked anything yet.
    let not_asked = |port: &&Port| port.software.iter().any(|s| s.source == "nmap");
    if let Some(smb) = find("smb").filter(not_asked) {
        let nxc = tools.first(&["nxc", "netexec"]);
        // It tries port 445 by itself, and no other.
        let is_usual = host.ports.iter().any(|p| p.number == 445);
        let option = if is_usual { String::new() } else { format!(" --port {}", smb.number) };
        add(
            format!("{nxc} smb {ip}{option} -u guest -p '' --shares --rid-brute"),
            "list shares and user names as guest".into(),
        );
    }
    if let Some(p) = find("winrm") {
        let tls = if p.tls { " -S" } else { "" };
        add(
            format!("evil-winrm{tls} -i {ip} -u USER -p 'PASSWORD'"),
            "get a shell, once you have found a user name and password".into(),
        );
    }
    if let Some(p) = find("svnserve") {
        let port = if p.number == 3690 { String::new() } else { format!(":{}", p.number) };
        add(
            format!("svn log --diff {} | less", shell_quote(&format!("svn://{}{port}/", url_host(host)))),
            "read every change on the Subversion server. Old passwords are often still in there".into(),
        );
    }
    if let Some(p) = find("git") {
        let port = if p.number == 9418 { String::new() } else { format!(":{}", p.number) };
        add(
            format!("git clone {}", shell_quote(&format!("git://{}{port}/NAME.git", url_host(host)))),
            "download a Git repository, once you know or guess its name".into(),
        );
    }
    if find("ike").is_some() {
        add(
            format!("sudo ike-scan -A -M {ip}"),
            "see if the VPN gives away a user name and password hash".into(),
        );
    }
    if let Some(p) =
        host.ports.iter().find(|p| p.proto == Proto::Tcp && p.service.is_empty() && !p.banner.is_empty())
    {
        add(talk(host, p, tools), format!("talk to the unknown service: it said \"{}\"", p.banner));
    } else if let Some(p) = host.ports.iter().find(|p| p.proto == Proto::Tcp && p.service.is_empty()) {
        add(talk(host, p, tools), "talk to the unknown service".into());
    }
    out.truncate(max);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Software;

    /// All suggested commands, each on a line of its own.
    fn runs(host: &Host) -> String {
        let steps = next_steps(host, &Toolbox::default(), usize::MAX);
        steps.iter().map(|c| format!("{}\n", c.run)).collect()
    }

    #[test]
    fn suggestions_fit_what_was_found() {
        let mut host = Host::new("10.10.10.3");
        let wordpress = Software::new("WordPress", "6.4", "x");
        let mut web = Port::new(8443, Proto::Tcp);
        (web.service, web.tls) = ("http".into(), true);
        web.url = "https://demo.lab:8443/".into();
        web.add_software(Software { url: "https://blog.demo.lab:8443/wp/".into(), ..wordpress });
        web.add_name("blog.demo.lab");
        host.names = web.names.clone();
        let mut dc = Port::new(88, Proto::Tcp);
        (dc.service, dc.domain) = ("kerberos".into(), Some("corp.local".into()));
        let mut files = Port::new(139, Proto::Tcp);
        files.service = "smb".into();
        files.add_software(Software::new("Samba", "", "nmap"));
        host.ports = vec![web, dc, files];
        host.ports[0].add_software(Software::new("Zabbix", "7.0", "x"));
        let steps = next_steps(&host, &Toolbox::default(), 2);
        assert_eq!((steps.len(), steps[0].run.as_str()), (2, "xdg-open https://demo.lab:8443/"));
        assert_eq!(steps[0].why, "try the login Zabbix comes with: Admin / zabbix");
        let all = runs(&host);
        for wanted in [
            "\nwpscan --url https://blog.demo.lab:8443/wp/ --disable-tls-checks ",
            "\nferoxbuster -k -u https://demo.lab:8443/ ",
            "\nffuf -k -ac -u https://10.10.10.3:8443/ -H \"Host: FUZZ.demo.lab\" ",
            "\nkerbrute userenum -d corp.local --dc 10.10.10.3 ",
            " smb 10.10.10.3 --port 139 -u guest ",
        ] {
            assert!(all.contains(wanted), "{wanted}\n{all}");
        }
        assert_eq!(runs(&Host::new("1.1.1.1")), "");
    }

    #[test]
    fn suggestions_do_not_promise_too_much() {
        let mut host = Host::new("10.10.10.3");
        let mut web = Port::new(8080, Proto::Tcp);
        web.service = "http".into();
        web.add_software(Software::new("Apache Tomcat", "9.0.30", "x"));
        host.ports = vec![web];
        // Tomcat has no login until somebody adds one.
        let steps = next_steps(&host, &Toolbox::default(), usize::MAX);
        assert_eq!(steps[0].why, "try a login that many people give Apache Tomcat: tomcat / s3cret");
        // Linux made up the first name, so no website has one like it.
        host.names = vec!["metasploitable.localdomain".into()];
        assert!(!runs(&host).contains("FUZZ."), "{}", runs(&host));
        host.names.push("www.demo.lab".into());
        assert!(runs(&host).contains("\"Host: FUZZ.demo.lab\""), "{}", runs(&host));
    }

    #[test]
    fn suggestions_work_for_ipv6_tls_and_country_domains() {
        let mut host = Host::new("2001:db8::5");
        host.names = vec!["www.shop.co.uk".into()];
        let mut web = Port::new(80, Proto::Tcp);
        web.service = "http".into();
        let mut odd = Port::new(9443, Proto::Tcp);
        odd.tls = true;
        host.ports = vec![web, odd];
        let all = runs(&host);
        assert!(all.contains("-u 'http://[2001:db8::5]/' -H \"Host: FUZZ.shop.co.uk\" "), "{all}");
        assert!(all.contains("\nopenssl s_client -quiet -connect '[2001:db8::5]:9443'\n"), "{all}");
        host.ports[1].tls = false;
        assert!(runs(&host).contains("\nnc 2001:db8::5 9443\n"));
        assert_eq!(
            (base_domain("demo.htb"), base_domain("a.b.demo.htb")),
            ("demo.htb".into(), "demo.htb".into())
        );
    }

    #[test]
    fn nothing_is_suggested_that_leads_nowhere() {
        let mut web = Port::new(3000, Proto::Tcp);
        web.service = "http".into();
        web.add_software(Software {
            url: "http://10.10.10.3:3000/".into(),
            ..Software::new("Grafana", "8", "x")
        });
        let mut smb = Port::new(445, Proto::Tcp);
        smb.service = "smb".into();
        smb.add_software(Software::new("Windows 10 SMB", "", "smb"));
        let mut host = Host::new("10.10.10.3");
        host.ports = vec![web, smb];
        assert_eq!(runs(&host), "xdg-open http://10.10.10.3:3000/\n");
        host.ports[1].software[0].source = "nmap".into();
        assert!(runs(&host).contains("\nnxc smb 10.10.10.3 -u guest "));
    }

    #[test]
    fn addresses_lead_to_the_application() {
        let host = Host::new("::1");
        let port = Port::new(8080, Proto::Tcp);
        let mut app = Software::new("FUEL CMS", "", "x");
        assert_eq!(app_address(&host, &port, &app, "/fuel"), "'http://[::1]:8080/fuel'");
        app.url = "http://a.htb/cms/".into();
        assert_eq!(app_address(&host, &port, &app, "fuel"), "http://a.htb/cms/fuel");
        assert_eq!(app_address(&host, &port, &app, "/manager/html"), "http://a.htb/manager/html");
        app.url = "http://a.htb/$(id)/".into();
        assert_eq!(app_address(&host, &port, &app, ""), "'http://a.htb/$(id)/'");
    }
}
