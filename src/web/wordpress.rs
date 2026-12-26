//! WordPress in depth: its version, the plugins and themes its pages load, with their versions, and
//! the user names its API gives away.

use super::http::Response;
use super::page::{listing, looks_local};
use super::site::{Page, Site};
use crate::model::Software;
use crate::net::printable;
use regex::Regex;
use std::sync::LazyLock;

/// Every add-on costs a request or two.
const MAX_PLUGINS: usize = 12;
const MAX_THEMES: usize = 2;

macro_rules! regex {
    ($name:ident, $pattern:expr) => {
        static $name: LazyLock<Regex> = LazyLock::new(|| Regex::new($pattern).expect("built-in pattern"));
    };
}

// With the version from "?ver=1.2" behind one of its files.
regex!(
    ADDON,
    r#"/wp-content/(plugin|theme)s/([A-Za-z0-9_.-]{1,80})/(?:[^"'\s<>,]{0,200}?\?ver=(\d[\w.-]{0,40}))?"#
);
regex!(HOME, r#"([^"'\s(<>]*?/)wp-(?:content|includes)/"#);

#[derive(Debug, Default)]
pub struct Found {
    /// Version of WordPress itself, empty if it stays hidden.
    pub version: String,
    pub addons: Vec<Software>,
    pub users: Vec<String>,
    /// Pages seen on the way that deserve a closer look: the login page, open folders.
    pub pages: Vec<Page>,
}

/// The folder WordPress lives in, taken from the addresses of its files.
pub fn home(site: &Site, page: &Page) -> Option<String> {
    let text = page.res.text().replace("\\/", "/");
    let link = HOME.captures(&text)?[1].to_string();
    Some(site.resolve(&page.path, &link)?.path)
}

/// The page only shows files from a WordPress on somebody else's server.
pub fn is_foreign(site: &Site, page: &Page, names: &[String]) -> bool {
    let text = page.res.text().replace("\\/", "/");
    if text.contains("https://api.w.org/") || !core_version(&text).is_empty() {
        return false;
    }
    let mut links =
        HOME.captures_iter(&text).filter_map(|link| site.resolve(&page.path, &link[1])).peekable();
    links.peek().is_some() && links.all(|link| link.name.is_some_and(|name| !looks_local(&name, names)))
}

/// Learn all about the WordPress in the folder `base`. `pages` are the ones already seen.
pub async fn explore(site: &Site, base: &str, pages: &[&Page]) -> Found {
    let texts: Vec<String> = pages.iter().map(|p| p.res.text().replace("\\/", "/")).collect();
    let mut found = Found { version: core_version(&texts.join("\n")), ..Default::default() };

    let mut asked = vec!["wp-login.php", "wp-content/plugins/", "wp-content/uploads/"];
    if found.version.is_empty() {
        asked.extend(["wp-links-opml.php", "?feed=rss2", "readme.html"]);
    }
    let answers = site.fetch(asked.iter().map(|path| format!("{base}{path}"))).await;
    let versions = answers.iter().map(|p| core_version(&p.res.text()));
    found.version = [found.version].into_iter().chain(versions).max_by_key(String::len).unwrap_or_default();

    // An open plugin folder also shows the ones that are not used on any page.
    let open = answers.iter().filter(|p| p.asked.ends_with("/plugins/")).filter_map(|p| listing(site, p));
    let open = open.flatten().filter(|name| name.ends_with('/'));
    let open: Vec<String> = open.map(|name| format!("/wp-content/plugins/{name}")).collect();
    let addons = addons(&format!("{}\n{}", texts.join("\n"), open.join("\n")), &found.version);
    let (addons, users) = tokio::join!(read_addons(site, base, addons), users(site, base));
    found.addons = addons;
    found.users = users;
    found.pages = answers;
    found
}

/// "WordPress/5.2.3" in a feed, or the version glued to the address of WordPress' own files.
fn core_version(text: &str) -> String {
    regex!(
        EXACT,
        r#"generator="WordPress/(\d[\w.-]*)"|https?://wordpress\.org/\?v=(\d[\w.-]*)|content="WordPress (\d[\w.-]*)""#
    );
    regex!(
        FILES,
        r"/wp-(?:includes/js/wp-(?:emoji-release|embed)|admin/css/(?:login|forms))(?:\.min)?\.(?:js|css)\?ver=(\d[\w.-]*)"
    );
    regex!(README, r"(?s)wordpress-logo\.png.{0,100}?Version (\d[\w.-]*)");
    let seen = [&EXACT, &FILES, &README].into_iter().find_map(|r| r.captures(text));
    seen.and_then(|s| s.iter().skip(1).flatten().next().map(|v| v.as_str().to_string())).unwrap_or_default()
}

/// A plugin or theme that is in use.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Addon {
    theme: bool,
    /// The name of its folder.
    slug: String,
    /// From "?ver=1.2" behind one of its files. Often right, unless it is the version of WordPress.
    version: String,
}

/// The plugins and themes a page loads files from.
fn addons(text: &str, core: &str) -> Vec<Addon> {
    let mut out: Vec<Addon> = Vec::new();
    for seen in ADDON.captures_iter(text) {
        let theme = &seen[1] == "theme";
        let version = seen.get(3).map(|v| v.as_str()).filter(|v| *v != core).unwrap_or("");
        let max = if theme { MAX_THEMES } else { MAX_PLUGINS };
        if let Some(known) = out.iter_mut().find(|a| a.theme == theme && a.slug == seen[2]) {
            if known.version.is_empty() {
                known.version = version.into();
            }
        } else if out.iter().filter(|a| a.theme == theme).count() < max {
            out.push(Addon { theme, slug: seen[2].into(), version: version.into() });
        }
    }
    out
}

/// Every add-on ships a file with its name and version: readme.txt or style.css.
async fn read_addons(site: &Site, base: &str, addons: Vec<Addon>) -> Vec<Software> {
    let path = |a: &Addon, file: &str| {
        let kind = if a.theme { "themes" } else { "plugins" };
        format!("{base}wp-content/{kind}/{}/{file}", a.slug)
    };
    let file = |a: &Addon| path(a, if a.theme { "style.css" } else { "readme.txt" });
    let mut pages = site.fetch(addons.iter().map(file)).await;
    let read = |pages: &[Page], a: &Addon, path: String| {
        let page = pages.iter().find(|p| p.asked == path && p.res.status == 200)?;
        Some(if a.theme { read_style(&page.res) } else { read_readme(&page.res) })
            .filter(|(name, _)| !name.is_empty())
    };
    // Some authors write it in capitals.
    let unread = addons.iter().filter(|a| !a.theme && read(&pages, a, file(a)).is_none());
    pages.extend(site.fetch(unread.map(|a| path(a, "README.txt"))).await);

    let describe = |a: Addon| {
        let seen = read(&pages, &a, file(&a)).or_else(|| read(&pages, &a, path(&a, "README.txt")));
        let (name, version) = seen.unwrap_or_default();
        let kind = if a.theme { "Theme" } else { "Plugin" };
        let version = if version.is_empty() { a.version } else { version };
        Software::new(format!("WordPress {kind} {}", human_name(&a.slug, &name)), version, "page source")
    };
    addons.into_iter().map(describe).collect()
}

/// Name and version from a plugin's readme.txt.
fn read_readme(res: &Response) -> (String, String) {
    regex!(NAME, r"^\s*(?:\u{feff})?===?\s*(.+?)\s*=*\s*(?:\r|\n|$)");
    regex!(STABLE, r"(?im)^\s*stable tag:\s*v?(\d[\w.-]*)");
    regex!(CHANGE, r"(?im)^=+\s*(?:version\s*)?v?(\d+\.\d[\w.-]*)");
    let text = res.text();
    let first = |pattern: &Regex| pattern.captures(&text).map(|c| c[1].to_string());
    let Some(name) = first(&NAME) else { return Default::default() };
    // "Stable tag: trunk" says nothing, but the changelog starts with the newest version.
    (name, first(&STABLE).or_else(|| first(&CHANGE)).unwrap_or_default())
}

/// Name and version from the comment on top of a theme's style.css.
fn read_style(res: &Response) -> (String, String) {
    regex!(NAME, r"(?im)^[\s*]*theme name:\s*(.+?)\s*$");
    regex!(VERSION, r"(?im)^[\s*]*version:\s*v?(\d[\w.-]*)");
    let text = res.text();
    let first = |pattern: &Regex| pattern.captures(&text).map_or(String::new(), |c| c[1].to_string());
    (first(&NAME), first(&VERSION))
}

/// The name exploit titles use: without the advertising many authors put behind it.
///
/// "wpdiscuz", "Comments - wpDiscuz" is known as "wpDiscuz".
fn human_name(slug: &str, full: &str) -> String {
    let words: Vec<String> =
        slug.split(['-', '_', '.']).filter(|w| !w.is_empty()).map(String::from).collect();
    let pattern = words.iter().map(|w| regex::escape(w)).collect::<Vec<_>>().join(r"[\s_-]*");
    let inside = Regex::new(&format!(r"(?i)\b{pattern}\b")).ok().and_then(|r| r.find(full));
    if let Some(name) = inside.filter(|_| !words.is_empty()) {
        return printable(name.as_str().as_bytes(), 60);
    }
    let short = full.split([':', '|', '»', '–', '—', '(']).next().unwrap_or("");
    let short = printable(short.split(" - ").next().unwrap_or("").trim().as_bytes(), 60);
    if !short.is_empty() {
        return short;
    }
    let capital = |word: &String| {
        let mut letters = word.chars();
        letters.next().into_iter().flat_map(char::to_uppercase).chain(letters).collect::<String>()
    };
    words.iter().map(capital).collect::<Vec<_>>().join(" ")
}

/// Login names, from the API or from the addresses of the author pages.
async fn users(site: &Site, base: &str) -> Vec<String> {
    for api in ["wp-json/wp/v2/users", "?rest_route=/wp/v2/users"] {
        let users = site.open(&format!("{base}{api}")).await.map(|p| api_users(&p.res)).unwrap_or_default();
        if !users.is_empty() {
            return users;
        }
    }
    let pages = site.fetch((1..=3).map(|id| format!("{base}?author={id}"))).await;
    let mut users: Vec<String> = pages.iter().filter_map(author).collect();
    users.dedup();
    users
}

fn api_users(res: &Response) -> Vec<String> {
    let Ok(serde_json::Value::Array(users)) = serde_json::from_slice(&res.body) else { return vec![] };
    let login = |user: &serde_json::Value| Some(printable(user.get("slug")?.as_str()?.as_bytes(), 60));
    users.iter().filter_map(login).filter(|name| !name.is_empty()).take(20).collect()
}

/// "/?author=1" leads to "/author/admin/", or shows a page that carries the name.
fn author(page: &Page) -> Option<String> {
    regex!(IN_PATH, r"/author/([\w.@%-]{1,60})");
    regex!(IN_BODY, r#"<body[^>]*\bclass="[^"]*\bauthor-([a-z][\w.-]{0,59})"#);
    let place = IN_PATH.captures(page.res.header("location").unwrap_or(&page.path)).map(|c| c[1].to_string());
    let place = place.filter(|_| page.res.status < 400);
    let body = || IN_BODY.captures(&page.res.text()).map(|c| c[1].to_string());
    place.or_else(body).map(|name| printable(name.as_bytes(), 60))
}

#[cfg(test)]
mod tests {
    use super::super::site::mock::{missing, page, serve};
    use super::*;

    #[test]
    fn versions_hide_in_many_places() {
        for (text, version) in [
            (r#"<meta name="generator" content="WordPress 5.2.3" />"#, "5.2.3"),
            ("<generator>https://wordpress.org/?v=4.7.1</generator>", "4.7.1"),
            (r#"<!-- generator="WordPress/6.4.2" -->"#, "6.4.2"),
            ("<link href='http://x/wp-admin/css/login.min.css?ver=5.0'>", "5.0"),
            ("http://x/wp-includes/js/wp-emoji-release.min.js?ver=4.8.9", "4.8.9"),
            (r#"<img src="wp-admin/images/wordpress-logo.png" /></a><br /> Version 4.1"#, "4.1"),
            ("/wp-content/plugins/x/x.js?ver=1.0 Version 3", ""),
        ] {
            assert_eq!(core_version(text), version, "{text}");
        }
    }

    #[test]
    fn addons_are_read_from_the_page() {
        let html = r#"<script src="/wp-content/plugins/mail-masta/lib/a.js?ver=5.2"></script>
            <link href="/wp-content/themes/shop/style.css?ver=1.3"><img src="/wp-content/themes/shop/a.png">
            <script src="/wp-content/plugins/mail-masta/b.js?ver=1.0"></script>"#;
        let addon =
            |theme, slug: &str, version: &str| Addon { theme, slug: slug.into(), version: version.into() };
        assert_eq!(addons(html, "5.2"), [addon(false, "mail-masta", "1.0"), addon(true, "shop", "1.3")]);
        let many: String = (0..40).map(|i| format!("/wp-content/plugins/p{i}/x ")).collect();
        assert_eq!(addons(&many, "").len(), MAX_PLUGINS);
        let list = "/wp-content/plugins/a/x.css,/wp-content/plugins/b/y.css?ver=2";
        assert_eq!(addons(list, ""), [addon(false, "a", ""), addon(false, "b", "2")]);
        assert_eq!(addons("/wp-content/themes/été/style.css?ver=1", ""), []);
        // A hostile page must not keep us busy.
        let start = std::time::Instant::now();
        assert_eq!(addons(&"/wp-content/plugins/a/".repeat(45_000), "").len(), 1);
        assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
    }

    #[test]
    fn names_are_the_ones_exploits_use() {
        for (slug, full, name) in [
            ("mail-masta", "Mail Masta", "Mail Masta"),
            ("site-editor", "Site Editor - WordPress Site Builder", "Site Editor"),
            ("social-warfare", "WordPress Social Sharing Plugin - Social Warfare", "Social Warfare"),
            ("wpdiscuz", "Comments - wpDiscuz", "wpDiscuz"),
            ("elementor", "Elementor Website Builder – More than Just a Page Builder", "Elementor"),
            ("gwolle-gb", "Gwolle Guestbook", "Gwolle Guestbook"),
            ("reflex-gallery", "ReFlex Gallery » WordPress Photo Gallery", "ReFlex Gallery"),
            ("wordpress-seo", "Yoast SEO", "Yoast SEO"),
            ("revslider", "", "Revslider"),
            ("easy-wp-smtp", "", "Easy Wp Smtp"),
            ("---", "", ""),
            ("été", "", "Été"),
        ] {
            assert_eq!(human_name(slug, full), name, "{slug}");
        }
    }

    #[test]
    fn readme_files() {
        let read =
            |text: &str| read_readme(&Response { status: 200, body: text.into(), ..Default::default() });
        let pair = |name: &str, version: &str| (name.to_string(), version.to_string());
        assert_eq!(
            read("=== Mail Masta ===\r\nContributors: x\r\nStable tag: 1.0\r\n"),
            pair("Mail Masta", "1.0")
        );
        let trunk = "=== X ===\nStable tag: trunk\n== Changelog ==\n= 2.4.1 =\n* a\n= 2.4 =";
        assert_eq!(read(trunk), pair("X", "2.4.1"));
        assert_eq!(read("<html>=== nope ==="), pair("", ""));
        assert_eq!(read(""), pair("", ""));
        let style = "/*\nTheme Name: Twenty Seventeen\n * Version: 1.3\n*/";
        let res = Response { status: 200, body: style.into(), ..Default::default() };
        assert_eq!(read_style(&res), pair("Twenty Seventeen", "1.3"));
    }

    #[tokio::test]
    async fn a_whole_blog() {
        let mock = serve(|_, _, path| match path {
            "/blog/wp-login.php" => page(r#"<link href="/blog/wp-admin/css/login.min.css?ver=5.2.3"><input type="password">"#),
            "/blog/wp-content/plugins/" => {
                page(r#"<title>Index of /blog/wp-content/plugins</title><a href="ebook-download/">x</a><a href="hello.php">x</a>"#)
            }
            "/blog/wp-content/plugins/mail-masta/readme.txt" => (200, String::new(), b"=== Mail Masta ===\nStable tag: 1.0".to_vec()),
            "/blog/wp-content/plugins/ebook-download/README.txt" => (200, String::new(), b"=== eBook Download ===\nStable tag: 1.1".to_vec()),
            "/blog/wp-content/themes/shop/style.css" => (200, String::new(), b"/*\nTheme Name: Shop\nVersion: 2.0".to_vec()),
            "/blog/?rest_route=/wp/v2/users" => (200, String::new(), br#"[{"id":1,"name":"The Boss","slug":"admin"},{"slug":"c0ldd"}]"#.to_vec()),
            _ => missing(),
        })
        .await;
        let site = Site::new(&mock.target, false);
        let html = r#"<link href="http:\/\/blog.htb\/blog\/wp-content\/themes\/shop\/a.css">
            <script src="http://blog.htb/blog/wp-content/plugins/mail-masta/a.js">"#;
        let front = Page {
            path: "/blog/".into(),
            res: Response { status: 200, body: html.into(), ..Default::default() },
            ..Default::default()
        };
        assert_eq!(home(&site, &front).as_deref(), Some("/blog/"));
        let found = explore(&site, "/blog/", &[&front]).await;
        assert_eq!(found.version, "5.2.3");
        let labels: Vec<String> = found.addons.iter().map(Software::label).collect();
        assert_eq!(
            labels,
            [
                "WordPress Theme Shop 2.0",
                "WordPress Plugin Mail Masta 1.0",
                "WordPress Plugin eBook Download 1.1"
            ]
        );
        assert_eq!(found.users, ["admin", "c0ldd"]);
    }

    #[test]
    fn authors_are_found_without_the_api() {
        let page = |status, header: &str, path: &str, body: &str| Page {
            asked: "/?author=1".into(),
            path: path.into(),
            res: Response {
                status,
                headers: header.split_once(": ").map(|(k, v)| (k.into(), v.into())).into_iter().collect(),
                body: body.into(),
            },
        };
        let name = |p: Page| author(&p);
        assert_eq!(name(page(301, "Location: http://x.htb/author/bob/", "/", "")).as_deref(), Some("bob"));
        assert_eq!(name(page(200, "", "/author/bob/", "")).as_deref(), Some("bob"));
        assert_eq!(
            name(page(200, "", "/", r#"<body class="archive author author-bob author-1">"#)).as_deref(),
            Some("bob")
        );
        assert_eq!(name(page(404, "", "/author/x/", "")), None);
    }
}
