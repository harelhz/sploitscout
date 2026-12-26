//! Reads a web page the way an attacker does: links, forms, forgotten comments, e-mail addresses
//! and hostnames that belong to the target.

use super::http::{Response, unescape};
use super::site::{Page, Site, decode, folder};
use crate::model::clean_hostname;
use crate::net::printable;
use regex::Regex;
use std::sync::LazyLock;

macro_rules! regex {
    ($name:ident, $pattern:expr) => {
        static $name: LazyLock<Regex> = LazyLock::new(|| Regex::new($pattern).expect("built-in pattern"));
    };
}

regex!(LINK, r#"(?i)\b(?:href|src|action)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"']+))"#);
// Style sheets and scripts are matched too, without a group, to get past the comments in them.
regex!(COMMENT, r"(?is)<style\b.*?</style>|<script\b.*?</script>|<!--(.*?)-->");
regex!(COMMENT_PATH, r#"(?:^|[\s"'(=])(/[\w.~-]+(?:/[\w.~-]*)*)"#);
regex!(EMAIL, r"[A-Za-z0-9][\w.+-]{0,63}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}\b");
regex!(HOST, r"(?i)(?://|@)((?:[a-z0-9_-]{1,63}\.)+[a-z]{2,24})\b");
regex!(LAB_HOST, r"(?i)\b((?:[a-z0-9_-]{1,63}\.)+(?:htb|thm))\b");
// The status page of Apache shows which of its sites a visitor asked for.
regex!(STATUS_HOST, r"(?i)<td nowrap[^>]*>((?:[a-z0-9_-]{1,63}\.)+[a-z]{2,24}):\d+</td>");
regex!(PASSWORD_FIELD, r#"(?i)<input[^>]+type\s*=\s*["']?password"#);
regex!(FILE_FIELD, r#"(?i)<input[^>]+type\s*=\s*["']?file"#);
regex!(REFRESH, r#"(?i)<meta[^>]+refresh[^>]+content\s*=\s*["']?\s*\d\s*;\s*url\s*=\s*['"]?([^"'>\s]+)"#);
regex!(SCRIPT_JUMP, r#"\blocation(?:\.href)?\s*(?:=|\.(?:replace|assign)\()\s*["']([^"']+)["']"#);
// Apache, nginx, Python, Tomcat and Jetty say it in the title. The root folder of IIS is called
// "10.10.10.5 - /", and programs written in Go show nothing but the links.
regex!(
    LISTING,
    r"(?ix) <(?:title|h1)>\s*(?:index\ of|directory\ listing\ for|directory:)\s*\[?/ | \[to\ parent\ directory\]
    | <h1>[^<]*\ -\ /[^<]*</h1><hr> | ^(?:<!doctype\ html>\s*<meta[^>]*>\s*)?<pre>\n<a\ href="
);
regex!(
    STATIC,
    r"(?i)\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|bmp|woff2?|ttf|eot|mp[34]|webm|pdf|docx?|xlsx?|pptx?|zip|gz|exe|msi|iso|jar)$"
);
// Opening one of these could change something on the target. Some words are part of harmless ones,
// like "skills" and "information", so they count only at the start of a word or as a whole one. The
// last line is for buttons: "/pump/on", "/open-door".
regex!(
    RISKY,
    r"(?ix) (?:log|sign)[-_]?(?:out|off) | delete | remove | destroy | erase | purge | flush | [^u]clear | reset
    | wipe | truncate | migrate | subscribe | install | set[-_]?up | update | upgrade | restore | rebuild | reboot
    | restart | shut[-_]?down | power[-_]?(?:on|off|down|cycle) | factory | activate | approve | disable | enable
    | toggle | cancel | checkout | [^s]kill
    | (?:^|[^a-z])(?:empty|stop|halt|cron|send|submit|save|insert)
    | (?:^|[^a-z])(?:clean(?:up)?|drop(?:tables?|db|all)?|format|seed|(?:up|down)?vote|(?:un)?lock)(?:[^a-z]|$)
    | [^/]/(?:on|off|start|run|exec|open|close|trigger)/?(?:\?|$)
    | (?:^|/)(?:turn|switch|start|run|open|close|trigger)[-_]"
);

/// Every link, form target, image and script address on the page, in order.
pub fn links(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for found in LINK.captures_iter(text) {
        let link = found.iter().skip(1).flatten().next().map_or("", |m| m.as_str());
        let link = unescape(link.trim());
        if !link.is_empty() && !link.starts_with('#') && !out.contains(&link) && out.len() < 500 {
            out.push(link);
        }
    }
    out
}

/// Paths mentioned in HTML comments: "<!-- /nibbleblog/ directory. Nothing interesting here! -->".
pub fn comment_paths(text: &str) -> Vec<String> {
    let comments = COMMENT.captures_iter(text).filter_map(|c| c.get(1)).map(|c| c.as_str());
    comments.flat_map(|c| COMMENT_PATH.captures_iter(c)).map(|c| c[1].to_string()).take(20).collect()
}

/// Worth opening: a page rather than a picture, and certain not to change anything.
pub fn is_safe_page(path: &str) -> bool {
    path.len() < 200 && !STATIC.is_match(path) && !RISKY.is_match(path)
}

/// Where the page sends the visitor: `Location`, a meta refresh, or a page that is only a script.
pub fn redirect(res: &Response) -> Option<String> {
    if res.is_redirect() {
        return res.header("location").map(String::from);
    }
    if res.body.len() > 4096 {
        return None;
    }
    let text = res.text();
    let jump = REFRESH.captures(&text).or_else(|| {
        SCRIPT_JUMP.captures(&text).filter(|_| res.body.len() < 1500 && !PASSWORD_FIELD.is_match(&text))
    })?;
    Some(unescape(&jump[1])).filter(|to| !RISKY.is_match(to))
}

pub fn has_login(text: &str) -> bool {
    PASSWORD_FIELD.is_match(text)
}

pub fn has_upload(text: &str) -> bool {
    FILE_FIELD.is_match(text)
}

/// HTML comments that look like something the author forgot to remove, the most telling first. Ten
/// are plenty.
pub fn leaky_comments(text: &str) -> Vec<String> {
    regex!(
        TELLING,
        r"(?i)\b(?:pass(?:word|wd|phrase|code)?s?|pwd|cred(?:s|entials?)|secrets?|to-?do|fixme|backups?|api.?keys?|private key|ssh|hidden|vulnerable|hack(?:ed|er)?|user(?:name|s)?\s*[:=])\b"
    );
    regex!(
        HINTING,
        r"(?i)\b(?:users?|usernames?|keys?|logins?|admin\w*|tests?|temp(?:orary)?|debug|remove|disabled?|forg[eo]t|note)\b"
    );
    regex!(ENCODED, r"^[A-Za-z0-9+/_-]{16,}={0,2}$");
    regex!(
        BOILERPLATE,
        r"(?i)^\s*(?:\[if|<!\[|/?ko\b|google|#?(?:end|start|begin)\b)|[{;]\s*$|\bcopyright\b|\blicensed?\b"
    );
    let mut found: Vec<(u8, String)> = Vec::new();
    for comment in COMMENT.captures_iter(text).filter_map(|c| c.get(1)) {
        let comment = comment.as_str().trim();
        let words = comment.split_whitespace().count();
        if words == 0 || comment.len() > 2000 || BOILERPLATE.is_match(comment) {
            continue;
        }
        let encoded = ENCODED.is_match(comment) && comment.bytes().any(|b| b.is_ascii_digit() || b == b'=');
        let rank = if encoded || (words > 1 && TELLING.is_match(comment)) {
            0
        } else if words > 4 && !comment.contains('<') && HINTING.is_match(comment) {
            // Shorter ones are section markers: "user menu", "login form".
            1
        } else {
            continue;
        };
        found.push((rank, printable(comment.as_bytes(), 200)));
    }
    found.sort_by_key(|(rank, _)| *rank);
    found.into_iter().map(|(_, comment)| comment).take(10).collect()
}

/// E-mail addresses, without the ones every template ships with.
pub fn emails(text: &str) -> Vec<String> {
    regex!(
        FAKE,
        r"\.(?:png|jpe?g|gif|svg|webp|js|css)$|@(?:.*\.)?(?:example\.\w+|domain\.com|email\.com|yoursite\.com|w3\.org|sentry\.io)$"
    );
    let mut out: Vec<String> = Vec::new();
    // Looking at single words keeps this fast on a megabyte of anything.
    let words = text.split(|c: char| !c.is_ascii_alphanumeric() && !"@._+-".contains(c));
    for found in words.filter(|w| w.len() <= 320 && w.contains('@')).filter_map(|w| EMAIL.find(w)) {
        let email = found.as_str().to_ascii_lowercase();
        if !FAKE.is_match(&email) && !out.contains(&email) && out.len() < 50 {
            out.push(email);
        }
    }
    out
}

/// Hostnames on the page that belong to the target, or seem to.
pub fn local_names(text: &str, known: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mentioned = HOST.captures_iter(text).chain(LAB_HOST.captures_iter(text)).map(|c| (c, false));
    let served = STATUS_HOST.captures_iter(text).map(|c| (c, true));
    for (found, certain) in served.chain(mentioned) {
        if let Some(name) = clean_hostname(&found[1])
            && (certain || looks_local(&name, known))
            && !out.contains(&name)
            && out.len() < 50
        {
            out.push(name);
        }
    }
    out
}

/// A name from a lab or an internal network, or a neighbour of a name we already know.
pub fn looks_local(name: &str, known: &[String]) -> bool {
    const LOCAL: [&str; 9] = ["htb", "thm", "local", "lan", "lab", "corp", "internal", "box", "vl"];
    LOCAL.contains(&name.rsplit('.').next().unwrap_or("")) || known.iter().any(|k| parent(k) == parent(name))
}

/// "dev.shop.co.uk" belongs to "shop.co.uk".
fn parent(name: &str) -> String {
    let labels: Vec<&str> = name.rsplit('.').collect();
    let keep = match labels.as_slice() {
        [country, second, _, ..] if country.len() == 2 && second.len() <= 3 => 3,
        _ => 2,
    };
    labels.into_iter().take(keep).collect::<Vec<_>>().join(".")
}

/// The names in an open folder listing. `None` if the page is not one.
pub fn listing(site: &Site, page: &Page) -> Option<Vec<String>> {
    let text = page.res.text();
    if page.res.status != 200 || !LISTING.is_match(&text) {
        return None;
    }
    let here = folder(&page.path);
    let name = |link: &String| {
        let link = site.resolve(&page.path, link).filter(|l| l.here)?;
        let name = link.path.strip_prefix(here)?.split('?').next()?.to_string();
        (!name.is_empty()).then(|| printable(decode(&name).as_bytes(), 60))
    };
    let mut names: Vec<String> = links(&text).iter().filter_map(name).collect();
    names.dedup();
    Some(names)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::Target;
    use std::time::Duration;

    #[test]
    fn links_and_comment_paths_are_found() {
        let html = r##"<a href="/a?x=1&amp;y=2">x</a><IMG SRC=pic.png><form action='login.php'><a href="#top">
            <!-- /nibbleblog/ directory. Nothing interesting here! --><!-- see "/dev/x.php" or 1/2 -->"##;
        assert_eq!(links(html), ["/a?x=1&y=2", "pic.png", "login.php"]);
        assert_eq!(comment_paths(html), ["/nibbleblog/", "/dev/x.php"]);
        assert!(is_safe_page("/shop/") && !is_safe_page("/x.JPG"));
    }

    #[test]
    fn nothing_is_opened_that_could_do_something() {
        for path in [
            "/user/logout.php",
            "/set-up-database.php",
            "/pump/off",
            "/relay/1/on/",
            "/poweroff",
            "/halt",
            "/format",
            "/drop-tables.php",
            "/dropTables",
            "/factory-defaults",
            "/wipe",
            "/restore",
            "/flush",
            "/open-door",
            "/killall",
            "/dbclear.php",
            "/wp-cron.php",
            "/sendmail.php",
            "/migrate",
            "/post/5/upvote",
        ] {
            assert!(!is_safe_page(path), "{path}");
        }
        for path in [
            "/information.php",
            "/skills/",
            "/start.php",
            "/inhalt.html",
            "/nuclear/",
            "/backdrop/",
            "/dropbox/",
            "/open/",
            "/online/",
            "/cleaning/",
            "/blocks/",
            "/register.php",
            "/upload.php",
            "/exec.php",
        ] {
            assert!(is_safe_page(path), "{path}");
        }
    }

    #[test]
    fn only_telling_comments_are_kept() {
        let html = "<!-- user menu --><!-- Bootstrap core CSS --><!--[if lt IE 9]> password <![endif]-->\
            <!-- Note to self: the admin page moved again --><!-- TODO: remove test account john:hunter2 -->\
            <!-- end password form --><!-- dXNlcjpwYXNzd29yZDEyMw== --><!---->";
        let found = leaky_comments(html);
        assert_eq!(found.len(), 3, "{found:?}");
        assert!(found[0].starts_with("TODO") && found[1].starts_with("dXNl") && found[2].starts_with("Note"));
        assert_eq!(leaky_comments("<!-- my password \x1b[2J is \x07 x -->"), ["my password [2J is x"]);
        assert_eq!(leaky_comments(&"<!-- my password -->".repeat(999)).len(), 10);
    }

    #[test]
    fn addresses_and_names_that_belong_to_the_target() {
        let html = "admin@site.htb logo@2x.png you@example.com ADMIN@site.htb \
            <script src=//cdn.jquery.com/x.js></script> http://dev.site.htb/ visit old.site.htb. a.local x.box \
            https://portal.acme.co.uk/ https://other.co.uk/";
        assert_eq!(emails(html), ["admin@site.htb"]);
        assert_eq!(local_names(html, &[]), ["site.htb", "dev.site.htb", "old.site.htb"]);
        assert!(local_names(html, &["www.acme.co.uk".into()]).contains(&"portal.acme.co.uk".to_string()));
        assert_eq!(local_names("<td nowrap>shop.acme.com:80</td><td nowrap>GET", &[]), ["shop.acme.com"]);
        assert!(!looks_local("other.co.uk", &["acme.co.uk".into()]));
        assert!(looks_local("mail.acme.com", &["acme.com".into()]));
    }

    #[test]
    fn redirects_hide_in_pages_too() {
        let page = |body: &str| Response { status: 200, body: body.into(), ..Default::default() };
        let meta = r#"<META HTTP-EQUIV="Refresh" CONTENT="0; URL=/app/">"#;
        assert_eq!(redirect(&page(meta)).as_deref(), Some("/app/"));
        assert_eq!(redirect(&page("<script>window.location.href = '/x';</script>")).as_deref(), Some("/x"));
        assert_eq!(redirect(&page(r#"<meta http-equiv="refresh" content="30;url=/">"#)), None);
        assert_eq!(redirect(&page("<script>window.location='/logout'</script>")), None);
    }

    #[test]
    fn folder_listings_give_their_files() {
        let target = Target::new("10.10.10.5".parse().unwrap(), 80, Duration::from_secs(1));
        let site = Site::new(&target, false);
        let names = |path: &str, body: &str| {
            let res = Response { status: 200, body: body.into(), ..Default::default() };
            listing(&site, &Page { path: path.into(), res, ..Default::default() })
        };
        let apache = r#"<title>Index of /up</title><a href="?C=N;O=D">Name</a><a href="/">Parent</a>
            <a href="my%20notes.txt">x</a><a href="old/">old/</a>"#;
        assert_eq!(names("/up/", apache).unwrap(), ["my notes.txt", "old/"]);
        let iis = r#"<pre><A HREF="/">[To Parent Directory]</A><A HREF="/up/web.zip">web.zip</A>"#;
        assert_eq!(names("/up/", iis).unwrap(), ["web.zip"]);
        let root = r#"<title>10.0.0.1 - /</title></head><body><H1>10.0.0.1 - /</H1><hr>
            <pre> 1203 <A HREF="/it's%20me.txt">x</A><br></pre>"#;
        assert_eq!(names("/", root).unwrap(), ["it's me.txt"]);
        let tomcat = r#"<title>Directory Listing For [/]</title><a href="/x.war"><tt>x.war</tt></a>"#;
        assert_eq!(names("/", tomcat).unwrap(), ["x.war"]);
        let go = "<!doctype html>\n<meta name=\"viewport\" content=\"x\">\n<pre>\n<a href=\"a.sql\">a.sql</a>\n</pre>";
        assert_eq!(names("/", go).unwrap(), ["a.sql"]);
        for page in ["<title>Shop</title>", "<h1>News - / -</h1>", "<title>x</title><pre>\n<a href=/y>y</a>"]
        {
            assert_eq!(names("/up/", page), None);
        }
    }

    #[test]
    fn broken_html_is_harmless() {
        for junk in
            ["", "<!--", "<a href=", "<a href='", "<title", "@.@", "//", "<input type=", "\u{0}é<!-- é -->"]
        {
            links(junk);
            comment_paths(junk);
            leaky_comments(junk);
            emails(junk);
            local_names(junk, &[]);
            redirect(&Response { status: 302, body: junk.into(), ..Default::default() });
        }
    }
}
