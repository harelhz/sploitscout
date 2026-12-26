//! The tour of a website, from the front page to the folders nobody links to.
//!
//! A slow server or a used-up budget can end it at any moment, so the most telling questions come
//! first: the front page, the versions of what it shows, WordPress, the pages it mentions, files
//! that should not be public, and last the folders where applications tend to live.

use super::http::Response;
use super::page;
use super::paths::{self, Hit, On, Plan};
use super::site::{Page, Site, folder, random_name, same_page, without_query};
use super::{tech, wordpress};
use crate::exploit::product::Query;
use crate::model::{Issue, Port, Software, clean_hostname};
use crate::net::{Target, printable};
use regex::Regex;
use std::collections::HashSet;
use std::sync::LazyLock;
use tokio::task::JoinSet;

const MAX_HOPS: usize = 4;
/// How many links of the front page, and how many paths it tries to hide, to follow.
const MAX_LINKS: usize = 14;
const MAX_HIDDEN: usize = 12;
const MAX_BLOGS: usize = 2;
/// Hostnames and products to collect. A page that mentions more is up to something.
const MAX_NAMES: usize = 40;
const MAX_SOFTWARE: usize = 40;
/// Requests kept back for the applications that turn up in the last folders.
const RESERVE: usize = 20;
/// Said of a page that exists, but not for us.
const CLOSED: &str = "closed";

macro_rules! regex {
    ($name:ident, $pattern:expr) => {
        static $name: LazyLock<Regex> = LazyLock::new(|| Regex::new($pattern).expect("built-in pattern"));
    };
}

/// Look around a web server and record everything useful on the port.
pub async fn explore(target: &Target, port: &mut Port) {
    let Some(entry) = enter(Site::new(target, port.tls)).await else { return };
    entry.names.iter().for_each(|name| port.add_name(name));
    match &entry.away {
        Some(to) => port.note("redirect", format!("sends visitors to {}", printable(to.as_bytes(), 100))),
        None => port.url = entry.site.url("/"),
    }
    Tour::new(entry, port).run().await;
}

/// Ask the same server for another hostname (virtual host). True if it serves a different site;
/// then that site is explored as well.
pub async fn explore_name(target: &Target, port: &mut Port, name: &str) -> bool {
    let done = toured(port);
    let Some(name) = clean_hostname(name).filter(|name| !done.contains(name)) else { return false };
    let server = Site::new(&Target { name: None, ..target.clone() }, port.tls);
    let Some(entry) = enter(server.named(&name)).await else { return false };
    entry.names.iter().for_each(|name| port.add_name(name));
    if entry.away.is_some() || entry.front.res.status == 0 {
        return false;
    }
    // Compare it with the sites already seen. An error may simply be what unknown names get.
    let mut others = done;
    if entry.front.res.status >= 400 {
        let parent = name.split_once('.').map(|(_, parent)| parent).filter(|p| p.contains('.'));
        others.push(format!("{}.{}", random_name(), parent.unwrap_or(&name)));
    }
    let others: JoinSet<Option<Entry>> = others.iter().map(|name| enter(server.named(name))).collect();
    let (main, others) = tokio::join!(enter(server), others.join_all());
    let same =
        |other: &Entry| other.site.name() == entry.site.name() || same_page(&other.front, &entry.front);
    if main.iter().chain(others.iter().flatten()).any(same) {
        return false;
    }
    port.add_name(&name);
    let mut tour = Tour::new(entry, port);
    tour.main = main.map(|main| main.site);
    tour.run().await;
    true
}

/// Hostnames whose site was explored before: their title is noted together with the name.
fn toured(port: &Port) -> Vec<String> {
    port.notes.iter().filter(|n| n.label == "title").filter_map(|n| site_name(&n.text)).collect()
}

/// "site.htb: Home" is the title of site.htb.
fn site_name(title: &str) -> Option<String> {
    clean_hostname(title.split_once(": ")?.0)
}

/// Where a visitor ends up who opens the front page.
struct Entry {
    site: Site,
    front: Page,
    /// Hostnames the server used on the way.
    names: Vec<String>,
    /// The address on another port or machine that visitors are sent to.
    away: Option<String>,
}

async fn enter(mut site: Site) -> Option<Entry> {
    // Login services of other companies are no names for this machine.
    regex!(
        PUBLIC,
        r"(?:^|\.)(?:microsoftonline|microsoft|google|okta|auth0|onelogin|duosecurity|github|facebook|apple)\.com$"
    );
    let mut front = site.open("/").await?;
    let (mut names, mut away) = (Vec::new(), None);
    for _ in 0..MAX_HOPS {
        let Some(to) = page::redirect(&front.res) else { break };
        let link = site.resolve(&front.path, &to);
        let link = link.filter(|link| !link.name.as_ref().is_some_and(|name| PUBLIC.is_match(name)));
        names.extend(link.iter().filter_map(|link| link.name.clone()));
        let Some(link) = link.filter(|link| link.here) else {
            away = to.contains("//").then_some(to);
            break;
        };
        if link.name.is_none() && link.path == front.path {
            break;
        }
        let next = link.name.map_or_else(|| site.clone(), |name| site.named(&name));
        let Some(page) = next.open(&link.path).await else { break };
        (site, front) = (next, page);
    }
    Some(Entry { site, front, names, away })
}

/// Everything seen on the way, sorted by what it will be reported as.
#[derive(Default)]
struct Seen {
    /// Paths that were asked for, without a slash at the end.
    asked: HashSet<String>,
    /// Those among them where a page that cannot exist looks the same.
    doubtful: HashSet<String>,
    software: Vec<Software>,
    /// Products that were asked for their secrets, and the folder they live in.
    questioned: HashSet<(String, String)>,
    blogs: Vec<String>,
    users: Vec<String>,
    hits: Vec<Hit>,
    /// Folders, and the open ones among them with their files.
    folders: Vec<String>,
    listings: Vec<(String, Vec<String>)>,
    /// A page that PHP made for us.
    php: Option<Page>,
    scripts: Vec<String>,
    logins: Vec<String>,
    uploads: Vec<String>,
    /// What a login window says, and where it opens.
    realms: Vec<(String, String)>,
    comments: Vec<String>,
    emails: Vec<String>,
    /// Pages nobody links to: the place, the products on it, or a few words about it.
    found: Vec<(String, Vec<String>, String)>,
}

struct Tour<'a> {
    site: Site,
    front: Page,
    port: &'a mut Port,
    /// The server's main site, when this is the tour of another one.
    main: Option<Site>,
    plan: Plan,
    /// Pages the front page links to, so finding them is no news.
    linked: Vec<String>,
    seen: Seen,
}

impl<'a> Tour<'a> {
    fn new(entry: Entry, port: &'a mut Port) -> Self {
        let Entry { site, front, .. } = entry;
        let asked = ["", "/robots.txt", "/sitemap.xml", front.path.trim_end_matches('/')].map(String::from);
        let seen = Seen { asked: HashSet::from(asked), ..Default::default() };
        Tour { site, front, port, main: None, plan: vec![], linked: vec![], seen }
    }

    async fn run(mut self) {
        let front = self.front.clone();
        if front.res.status == 0 {
            return;
        }
        self.note_title(&front.res);
        self.recognise(&front);
        // Windows' remote control has nothing else to show on its own ports.
        if matches!(self.port.number, 5985 | 5986 | 47001) && front.res.status == 404 {
            return self.report(None).await;
        }

        let links = self.links(&front);
        let kind = |tour: &Self| paths::kind_of(&tour.seen.software, &links, &front);
        let extension = match kind(&self) {
            On::Java => "jsp",
            On::Windows => "aspx",
            _ => "php",
        };
        let guides = ["/robots.txt", "/sitemap.xml"].into_iter().map(String::from).chain(scripts(&links));
        let early = self.site.clone();
        let (missing, guides, options) =
            tokio::join!(self.site.learn_missing(extension), early.fetch(guides), early.options("/"));
        guides.iter().for_each(|page| self.learn_names(page));
        let (hidden, more) = self.read_guides(&guides);
        let mut webdav = options.and_then(|res| paths::webdav_issue(&self.site, "/", &res));

        // Error pages often name the server, and tell whose site this is when the front page does not.
        let mut first: Vec<(&Page, Vec<String>)> = Vec::new();
        for page in &missing {
            self.learn_names(page);
            first.push((page, self.recognise(page)));
        }
        first.retain(|(page, _)| folder(&page.path) == "/");
        let kind = kind(&self);
        self.plan = paths::plan(kind);
        first.insert(0, (&front, self.examine(&front)));
        self.follow_up(first).await;
        // Everything is refused, or sent elsewhere: guessing is pointless.
        if self.site.is_missing(&front) && !matches!(front.res.status, 200 | 404) {
            return self.report(webdav).await;
        }

        self.linked = stops(&links);
        self.linked.extend(more);
        self.visit(hidden.into_iter().chain(self.linked.clone())).await;
        // A program's interface has pages of its own, but no website around it.
        if kind == On::Api && self.seen.software.iter().any(|s| paths::has_checks(&s.product)) {
            return self.report(webdav).await;
        }
        let (files, places): (Plan, Plan) =
            self.plan.clone().into_iter().partition(|(_, check)| check.is_some());
        self.visit(files.into_iter().map(|(path, _)| path)).await;
        let room = self.site.left().saturating_sub(RESERVE);
        self.visit(places.into_iter().map(|(path, _)| path).take(room)).await;

        if self.seen.folders.iter().any(|folder| folder == "/cgi-bin/") {
            self.visit(paths::CGI_SCRIPTS.map(|script| format!("/cgi-bin/{script}"))).await;
        }
        if webdav.is_none() {
            webdav = self.find_webdav().await;
        }
        self.ask_php().await;
        self.ask_werkzeug().await;
        self.report(webdav).await;
    }

    /// New versions show the console only to visitors who call the server "localhost", and take their
    /// word for it.
    async fn ask_werkzeug(&mut self) -> Option<()> {
        const CONSOLE: &str = "/console";
        self.seen.software.iter().find(|s| s.product == "Werkzeug").filter(|_| self.main.is_none())?;
        let local = self.site.named("localhost");
        let page = local.open(CONSOLE).await?;
        let hit = paths::judge(&local, &self.plan, &page).filter(|hit| !self.seen.hits.contains(hit))?;
        self.port.issue(paths::local_issue(&local, &hit));
        Some(())
    }

    /// When PHP runs as a program of its own, old versions take what follows the ? as options, and
    /// -s shows the source code of a page instead of running it (CVE-2012-1823). On Windows a soft
    /// hyphen still did that years later (CVE-2024-4577).
    async fn ask_php(&mut self) -> Option<()> {
        const DASH: &str = "CVE-2012-1823";
        const SOFT_HYPHEN: &str = "CVE-2024-4577";
        let page = self.seen.php.take().filter(|page| !shows_source(&page.res))?;
        let path = without_query(&page.path);
        // A firewall that refuses the question knows nothing about the answer.
        let usual = |res: &Response| (res.status, res.title()) == (page.res.status, page.res.title());
        let answer = self.site.get(&format!("{path}?-s")).await?;
        let dash = shows_source(&answer);
        if dash {
            self.port.issue(paths::php_issue(&self.site, path, "?-s"));
        }
        if dash || usual(&answer) {
            self.port.settled.push(DASH);
        }
        if self.port.os.as_ref().is_none_or(|os| !os.contains("Windows")) {
            return None;
        }
        let answer = self.site.get(&format!("{path}?%ADs")).await?;
        let soft = !dash && shows_source(&answer);
        if soft {
            self.port.issue(paths::php_issue(&self.site, path, "?%ADs"));
        }
        // XAMPP leaves the program itself open. Then it depends on the language of Windows.
        let program = "/php-cgi/php-cgi.exe";
        let open = self.site.get(program).await?.text().contains("PHP CGI cannot be accessed directly");
        if open {
            self.seen.found.push((self.place(program), vec![], "PHP itself, as XAMPP leaves it open".into()));
        }
        if soft || (!open && usual(&answer)) {
            self.port.settled.push(SOFT_HYPHEN);
        }
        Some(())
    }

    /// Open the pages that were not opened before, and learn from them.
    async fn visit(&mut self, paths: impl IntoIterator<Item = String>) {
        let mut new = paths.into_iter().collect::<Vec<_>>();
        new.retain(|path| self.seen.asked.insert(path.trim_end_matches('/').to_string()));
        let mut pages = self.site.fetch(new).await;
        let guesses = pages.iter().filter(|page| !self.linked.contains(&page.asked));
        self.seen.doubtful.extend(self.site.doubtful(guesses).await);
        let answered = self.answered(&pages);
        if let Some(main) = &self.main {
            // What every hostname shows belongs to the server and was reported with the first one.
            let real = pages.iter().filter(|p| self.site.is_real(p) && paths::is_web_page(&p.res.body));
            let same = main.fetch(real.map(|p| p.asked.clone())).await;
            let hit = |page: &Page| paths::judge(&self.site, &self.plan, page);
            let shared = |page: &Page, other: &Page| {
                same_page(page, other) || hit(page).is_some_and(|a| hit(other).is_some_and(|b| a.same_as(&b)))
            };
            pages.retain(|page| !same.iter().any(|other| other.asked == page.asked && shared(page, other)));
        }
        let mut products = Vec::new();
        for page in &pages {
            products.push((page, self.examine(page)));
            // A hundred big pages take seconds. Let the time limits and Ctrl-C have their say.
            tokio::task::yield_now().await;
        }
        self.port.settled.extend(paths::refuted(&self.plan, &answered, &self.seen.hits));
        self.follow_up(products).await;
    }

    /// The paths of pages that show if something is there. A firewall in between does not.
    fn answered(&self, pages: &[Page]) -> HashSet<String> {
        let clear = |page: &&Page| {
            !matches!(page.res.status, 429 | 500..) && !self.seen.doubtful.contains(&page.asked)
        };
        pages.iter().filter(clear).map(|page| page.asked.clone()).collect()
    }

    /// Question the applications on these pages in the folders they live in.
    async fn follow_up(&mut self, pages: Vec<(&Page, Vec<String>)>) {
        let mut apps: Vec<(String, String)> = Vec::new();
        for (page, products) in &pages {
            for product in products {
                apps.extend(homes(page).into_iter().map(|home| (product.clone(), home)));
            }
            let home = || wordpress::home(&self.site, page).unwrap_or_else(|| folder(&page.path).to_string());
            if let Some(home) = products.iter().any(|p| p == "WordPress").then(home)
                && self.seen.blogs.len() < MAX_BLOGS
                && !self.seen.blogs.contains(&home)
            {
                self.seen.blogs.push(home.clone());
                let own = pages.iter().map(|(page, _)| *page).filter(|p| p.path.starts_with(&home));
                self.explore_wordpress(&home, &own.collect::<Vec<_>>()).await;
            }
        }
        apps.retain(|app| self.seen.questioned.insert(app.clone()));
        self.question(&apps).await;
    }

    async fn explore_wordpress(&mut self, home: &str, pages: &[&Page]) {
        let found = wordpress::explore(&self.site, home, pages).await;
        let (source, url) = (self.source("page source", home), self.site.url(home));
        self.learn(Software { url: url.clone(), ..Software::new("WordPress", found.version, &source) });
        for blog in self.seen.software.iter_mut().filter(|s| s.product == "WordPress") {
            // It may have been recognised by a link on another page.
            blog.url.clone_from(&url);
        }
        for addon in found.addons {
            self.learn(Software { source: source.clone(), url: url.clone(), ..addon });
        }
        found.users.into_iter().for_each(|user| push(&mut self.seen.users, user));
        for page in &found.pages {
            self.seen.asked.insert(page.asked.trim_end_matches('/').to_string());
            self.examine(page);
        }
    }

    /// Ask applications for the pages that tell their version, and for what only they have.
    async fn question(&mut self, apps: &[(String, String)]) {
        let mut plan = Plan::new();
        let mut versions = Vec::new();
        for (product, home) in apps {
            plan.extend(paths::plan_for(product, home));
            // "Drupal 7" is not good enough either.
            if !self.seen.software.iter().any(|s| s.product == *product && s.version.contains('.')) {
                versions.extend(
                    tech::version_pages(product).map(|page| (product, page, format!("{home}{page}"))),
                );
            }
        }
        let mut wanted: Vec<String> = versions.iter().map(|(_, _, path)| path.clone()).collect();
        wanted.extend(plan.iter().map(|(path, _)| path.clone()));
        wanted.sort();
        wanted.dedup();
        let mut pages = self.site.fetch(wanted).await;
        let answered = self.answered(&pages);
        pages.retain(|page| !self.site.is_missing(page));
        for page in pages.iter().filter(|page| page.res.status == 200) {
            for (product, name, path) in versions.iter().filter(|(_, _, path)| *path == page.asked) {
                if let Some(version) = tech::read_version(product, name, &page.res) {
                    let url = self.site.url(path.strip_suffix(*name).unwrap_or("/"));
                    let app = Software::new(product.as_str(), version, &self.place(&page.path));
                    self.learn(Software { url, ..app });
                }
            }
        }
        let hits: Vec<Hit> = pages.iter().filter_map(|page| paths::judge(&self.site, &plan, page)).collect();
        self.port.settled.extend(paths::refuted(&plan, &answered, &hits));
        self.seen.hits.extend(hits);
    }

    /// Take in everything a page shows. Returns the products on it.
    fn examine(&mut self, page: &Page) -> Vec<String> {
        self.learn_names(page);
        let doubtful = self.seen.doubtful.contains(&page.asked);
        let hit = paths::judge(&self.site, &self.plan, page).filter(|_| !doubtful);
        let proven = hit.is_some();
        self.seen.hits.extend(hit);
        let front = page.asked == self.front.asked;
        let copy = page.res.status == 200 && same_page(page, &self.front);
        if !front && (copy || !self.site.is_real(page)) {
            return vec![];
        }
        let known: Vec<String> = self.seen.software.iter().map(|s| s.product.clone()).collect();
        let products = self.recognise(page);
        if self.seen.php.is_none() && made_by_php(page) {
            self.seen.php = Some(page.clone());
        }

        let (place, text) = (self.place(&page.path), page.res.text());
        let listing = page::listing(&self.site, page);
        let login = page::has_login(&text);
        let realm = page.res.header("www-authenticate").filter(|_| page.res.status == 401).map(realm);
        // Whether a file that is asked for by name exists says little if we may not see it.
        let file = self.plan.iter().any(|(path, check)| *path == page.asked && check.is_some());
        let script = is_script(&page.path) && matches!(page.res.status, 200 | 500) && !doubtful;
        let reported = proven || script || login || doubtful || listing.is_some() || realm.is_some();
        if script {
            push(&mut self.seen.scripts, page.path.clone());
        } else if page.path.ends_with('/') && !doubtful {
            push(&mut self.seen.folders, page.path.clone());
        }
        if login {
            push(&mut self.seen.logins, place.clone());
        }
        if page::has_upload(&text) {
            push(&mut self.seen.uploads, place.clone());
        }
        if let Some(realm) = realm
            && !self.seen.realms.iter().any(|(known, _)| *known == realm)
        {
            self.seen.realms.push((realm, place.clone()));
        }
        if let Some(files) = listing
            && !self.seen.listings.iter().any(|(path, _)| *path == page.path)
        {
            self.seen.listings.push((page.path.clone(), files));
        }
        // Status pages are full of addresses that have nothing to do with the site.
        if !proven {
            page::leaky_comments(&text)
                .into_iter()
                .for_each(|comment| push(&mut self.seen.comments, comment));
            page::emails(&text).into_iter().for_each(|email| push(&mut self.seen.emails, email));
        }

        let root = self.site.url("/");
        let everywhere =
            |name: &String| self.seen.software.iter().any(|s| s.product == *name && s.url == root);
        let new = |name: &&String| !known.contains(name) && !tech::is_plumbing(name) && !everywhere(name);
        let apps: Vec<String> = products.iter().filter(new).cloned().collect();
        let news = !proven && (!apps.is_empty() || !(reported || self.linked.contains(&page.asked)));
        let closed = page.res.status == 403;
        if !front && news && !(closed && (file || page.path == "/cgi-bin/")) {
            let about = if closed { CLOSED.into() } else { page.res.title().unwrap_or_default() };
            if !self.seen.found.iter().any(|(known, ..)| *known == place) {
                self.seen.found.push((place, apps, printable(about.as_bytes(), 40)));
            }
        }
        products
    }

    /// Add the software behind a page to the list. Returns the names of the products.
    fn recognise(&mut self, page: &Page) -> Vec<String> {
        if self.port.os.is_none() {
            self.port.os = tech::os_hint(&page.res).map(String::from);
        }
        let mut found = tech::identify(&page.res);
        // A picture from somebody else's blog does not make this one.
        if wordpress::is_foreign(&self.site, page, &self.names()) {
            found.retain(|s| s.product != "WordPress");
        }
        for software in &found {
            // Error pages often leave the name of the server out. It runs the whole site all the same.
            let whole = software.source == tech::SERVER && self.front.res.header("server").is_none();
            let home = if whole { "/" } else { folder(&page.path) };
            let source = self.source(&software.source, home);
            self.learn(Software { source, url: self.site.url(home), ..software.clone() });
        }
        found.into_iter().map(|s| s.product).collect()
    }

    fn learn(&mut self, new: Software) {
        let same = |old: &&mut Software| old.product == new.product && agree(&old.version, &new.version);
        let room = self.seen.software.len() < MAX_SOFTWARE;
        match self.seen.software.iter_mut().find(same) {
            Some(old) if new.version.len() > old.version.len() => *old = new,
            None if room => self.seen.software.push(new),
            _ => {}
        }
    }

    /// Remember hostnames that belong to the target, from headers, links and text.
    fn learn_names(&mut self, page: &Page) {
        let mut text: String = page.res.headers.iter().map(|(_, value)| format!("{value}\n")).collect();
        text += &page.res.text();
        for name in page::local_names(&text, &self.names()) {
            if self.port.names.len() < MAX_NAMES {
                self.port.add_name(&name);
            }
        }
        // Some proxies and frameworks name the machine behind them.
        if let Some(name) = page.res.header("x-backend-server") {
            self.port.add_name(name);
        }
    }

    fn names(&self) -> Vec<String> {
        self.port.names.iter().cloned().chain(self.site.name().map(String::from)).collect()
    }

    /// Paths on this site that a page links to.
    fn links(&self, page: &Page) -> Vec<String> {
        let names = self.names();
        let links = page::links(&page.res.text());
        let links =
            links.iter().filter_map(|link| self.site.resolve(&page.path, link)).filter(|link| link.here);
        links
            .filter(|l| l.name.as_ref().is_none_or(|n| page::looks_local(n, &names)))
            .map(|l| l.path)
            .collect()
    }

    /// Read robots.txt, the sitemap and the comments on the front page. Returns the paths they try to
    /// hide, and others worth a visit.
    fn read_guides(&mut self, guides: &[Page]) -> (Vec<String>, Vec<String>) {
        regex!(ENTRY, r"(?im)^\s*disallow:\s*(/[^\s#*$?]+)");
        regex!(DIRECTIVE, r"(?im)^\s*(?:user-agent|(?:dis)?allow|sitemap)\s*:");
        regex!(LOCATION, r"(?i)<loc>\s*([^<\s]+)");
        let mut hidden = page::comment_paths(&self.front.res.text());
        let mut more = Vec::new();
        for file in guides.iter().filter(|p| p.res.status == 200 && !self.site.is_missing(p)) {
            let text = file.res.text();
            if file.asked == "/sitemap.xml" {
                let links = LOCATION.captures_iter(&text).filter_map(|c| self.site.resolve("/", &c[1]));
                more.extend(stops(&links.filter(|l| l.here).map(|l| l.path).take(100).collect::<Vec<_>>()));
                more.truncate(5);
            } else if file.asked == "/robots.txt" && !paths::is_web_page(&file.res.body) {
                let mut known = HashSet::new();
                let entries = ENTRY.captures_iter(&text).map(|c| c[1].to_string());
                let entries: Vec<String> = entries.filter(|path| known.insert(path.clone())).collect();
                let words = printable(text.as_bytes(), 100);
                if !words.is_empty() && !DIRECTIVE.is_match(&text) {
                    self.port.hot("robots.txt", format!("says \"{words}\""));
                } else if !entries.is_empty() {
                    let list = entries.iter().map(|path| self.place(path)).collect::<Vec<_>>();
                    self.port.note("robots.txt", format!("hides {}", some_of(&list, 10)));
                }
                hidden.extend(entries);
            }
        }
        let hidden = hidden.iter().filter_map(|path| self.site.resolve("/", path));
        let hidden = hidden.filter(|link| link.here).map(|link| link.path);
        (hidden.filter(|path| page::is_safe_page(path)).take(MAX_HIDDEN).collect(), more)
    }

    /// WebDAV is usually switched on for one folder only.
    async fn find_webdav(&self) -> Option<Issue> {
        let able = self.front.res.header("server").is_some_and(|server| server.contains("DAV/"));
        for path in self.seen.folders.iter().filter(|path| able || path.contains("dav")).take(4) {
            let answer = self.site.options(path).await;
            if let Some(issue) = answer.and_then(|res| paths::webdav_issue(&self.site, path, &res)) {
                return Some(issue);
            }
        }
        None
    }

    /// A page as the reader should see it. The hostname matters when there is more than one site.
    fn place(&self, path: &str) -> String {
        let path = printable(without_query(path).as_bytes(), 80);
        format!("{}{path}", self.site.name().unwrap_or(""))
    }

    fn source(&self, source: &str, folder: &str) -> String {
        match self.place(folder).as_str() {
            "/" => source.to_string(),
            place => format!("{source} of {place}"),
        }
    }

    fn note_title(&mut self, res: &Response) {
        if res.is_redirect() {
            return;
        }
        regex!(
            DEFAULT,
            r"(?i)^(?:apache2? .*default page|welcome to nginx|iis windows|iis\d|test page for )|^it works"
        );
        let title = res.title().map(|title| printable(title.as_bytes(), 100));
        if DEFAULT.is_match(title.as_deref().unwrap_or("")) {
            self.port.note(
                "hint",
                "this is the first page of a new web server. A real site may be in a folder or behind a hostname",
            );
        }
        match (self.site.name(), title) {
            (Some(name), title) => {
                let text = format!("{name}: {}", title.as_deref().unwrap_or("(no title)"));
                self.port.note("title", text);
            }
            // This site has no name, whatever its title looks like.
            (None, Some(title)) if site_name(&title).is_some() => {
                self.port.note("title", format!("\"{title}\""));
            }
            (None, Some(title)) => self.port.note("title", title),
            (None, None) => {}
        }
    }

    /// Put everything on the port.
    async fn report(self, webdav: Option<Issue>) {
        let Tour { site, port, main, mut seen, .. } = self;
        let gone = site.is_gone().await;
        seen.hits.iter_mut().for_each(|hit| hit.forget_own_requests(&site));
        paths::issues(&site, &seen.hits).into_iter().for_each(|issue| port.issue(issue));
        // Most servers switch it on for all of their sites.
        let webdav = webdav.filter(|new| main.is_none() || port.issues.iter().all(|old| old.id != new.id));
        let others =
            [paths::listing_issue(&site, &seen.listings), paths::cgi_issue(&site, &seen.scripts), webdav];
        others.into_iter().flatten().for_each(|issue| port.issue(issue));

        if site.fed_up || gone {
            let now = if site.fed_up { "refuses everything" } else { "does not answer any more" };
            port.note("behaviour", format!("{now} after many requests, so there may be more to find"));
        }
        port.hot("users", some_of(&seen.users, 10));
        for comment in seen.comments.iter().take(3) {
            port.hot("comment", comment);
        }
        port.hot("upload form", some_of(&seen.uploads, 3));
        port.note("login", some_of(&seen.logins, 5));
        for (realm, place) in seen.realms.iter().take(3) {
            port.note("login", format!("{place} asks for a password{realm}"));
        }
        let describe = |(place, apps, about): &(String, Vec<String>, String)| {
            let app = |name: &String| seen.software.iter().find(|s| s.product == *name).map(Software::label);
            let apps: Vec<String> = apps.iter().filter_map(app).collect();
            match (apps.is_empty(), about.is_empty()) {
                (false, _) => format!("{place} ({})", apps.join(", ")),
                (true, false) => format!("{place} ({about})"),
                (true, true) => place.clone(),
            }
        };
        seen.found.sort_by_key(|(_, apps, about)| (apps.is_empty(), about == CLOSED));
        port.note("found", some_of(&seen.found.iter().map(describe).collect::<Vec<_>>(), 12));
        port.note("e-mail", some_of(&seen.emails, 5));

        let (plumbing, products): (Vec<_>, Vec<_>) =
            seen.software.into_iter().partition(|s| s.version.is_empty() && tech::is_plumbing(&s.product));
        add_software(port, products);
        let known = |s: &Software| port.software.iter().any(|have| have.product == s.product);
        let built: Vec<String> = plumbing.into_iter().filter(|s| !known(s)).map(|s| s.product).collect();
        port.note("built with", built.join(", "));
    }
}

/// Add products to the port, and merge them with what is known from the service's greeting:
/// "Microsoft IIS httpd" and "Microsoft IIS" lead to the same exploits.
fn add_software(port: &mut Port, mut new: Vec<Software>) {
    let names = |s: &Software| {
        let query = Query::new(s)?;
        Some(query.keywords.iter().map(|k| k.as_str().to_string()).collect::<Vec<_>>())
    };
    for old in &mut port.software {
        // The greeting of Tomcat shows the version of its connector, which is always 1.1.
        let connector = old.product.contains("Coyote");
        let same = |new: &Software| {
            let name = old.product.eq_ignore_ascii_case(&new.product)
                || names(old).is_some_and(|name| Some(name) == names(new));
            name && (connector || agree(&old.version, &new.version))
        };
        let Some(new) = new.iter().position(same).map(|i| new.remove(i)) else { continue };
        if connector || new.version.len() > old.version.len() {
            *old = new;
        } else {
            old.product = new.product;
            if old.url.is_empty() {
                old.url = new.url;
            }
        }
    }
    port.software.extend(new);
}

/// One version says the same as the other, only in more detail: "7" and "7.54", but not "7.5" and "7.54".
fn agree(a: &str, b: &str) -> bool {
    let (short, long) = if a.len() < b.len() { (a, b) } else { (b, a) };
    let rest = long.strip_prefix(short);
    rest.is_some_and(|rest| short.is_empty() || !rest.starts_with(|c: char| c.is_ascii_digit()))
}

/// The folders an application may live in, judging by one of its pages.
fn homes(page: &Page) -> Vec<String> {
    let own = folder(&page.path);
    let top = own.split('/').nth(1).filter(|name| !name.is_empty());
    let mut homes = vec![own.to_string(), top.map_or("/".into(), |name| format!("/{name}/"))];
    if page.asked == "/" {
        homes.push("/".into());
    }
    homes.dedup();
    homes
}

/// The links worth following: every top folder once with the first page in it, and pages in the root.
fn stops(links: &[String]) -> Vec<String> {
    regex!(
        ASSETS,
        r"(?i)^(?:css|js|img|images?|fonts?|assets?|static|icons?|media|vendor|dist|build|scripts?|styles?)$"
    );
    let (mut pages, mut folders) = (Vec::new(), Vec::new());
    for path in links.iter().map(|link| without_query(link)) {
        let mut parts = path.split('/').skip(1);
        let top = parts.next().filter(|_| parts.next().is_some()).map(|name| (name, format!("/{name}/")));
        let page = page::is_safe_page(path);
        match top {
            Some((_, top)) if page && !pages.contains(&top) => pages.extend([top, path.to_string()]),
            Some((name, top)) if !page && !ASSETS.is_match(name) => push(&mut folders, top),
            None if page => push(&mut pages, path.to_string()),
            _ => {}
        }
    }
    folders.into_iter().for_each(|folder| push(&mut pages, folder));
    pages.retain(|path| page::is_safe_page(path) && path != "/");
    pages.dedup();
    pages.truncate(MAX_LINKS);
    pages
}

/// The site's own scripts, which often name other hosts. Libraries never do.
fn scripts(links: &[String]) -> Vec<String> {
    regex!(LIBRARY, r"(?i)jquery|bootstrap|popper|modernizr|polyfill|fontawesome|/wp-(?:includes|content)/");
    let own =
        links.iter().map(|link| without_query(link)).filter(|l| l.ends_with(".js") && !LIBRARY.is_match(l));
    own.take(4).map(String::from).collect()
}

/// Started by the server for every visitor.
fn is_script(path: &str) -> bool {
    (path.contains("/cgi-bin/") && !path.ends_with('/')) || path.ends_with(".cgi")
}

fn made_by_php(page: &Page) -> bool {
    let signed = page.res.header("x-powered-by").is_some_and(|by| by.contains("PHP/"));
    page.res.status < 400 && (signed || without_query(&page.path).ends_with(".php"))
}

/// PHP's own way of showing source code: every word in a colour.
fn shows_source(res: &Response) -> bool {
    regex!(SOURCE, r#"^\s*(?:<pre>)?<code(?:>\s*<span)? style="color: ?#\w+">"#);
    SOURCE.is_match(&res.text())
}

/// What the login window of a page says.
fn realm(header: &str) -> String {
    regex!(REALM, r#"(?i)\brealm="?([^",]+)"#);
    match REALM.captures(header) {
        Some(realm) => format!(": \"{}\"", printable(realm[1].as_bytes(), 60)),
        None if header.starts_with("NTLM") || header.starts_with("Negotiate") => {
            " (a Windows account)".into()
        }
        None => String::new(),
    }
}

fn push(list: &mut Vec<String>, item: String) {
    if !list.contains(&item) {
        list.push(item);
    }
}

/// The first `max` of a list in one line.
fn some_of(list: &[String], max: usize) -> String {
    let more = if list.len() > max { format!(" and {} more", list.len() - max) } else { String::new() };
    list.iter().take(max).cloned().collect::<Vec<_>>().join(", ") + &more
}

#[cfg(test)]
mod tests {
    use super::super::site::mock::{Mock, Reply, missing, page, serve};
    use super::*;
    use crate::model::Proto;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    use std::time::{Duration, Instant};

    fn empty_port(mock: &Mock) -> Port {
        let url = format!("http://127.0.0.1:{}/", mock.target.port);
        Port { service: "http".into(), url, ..Port::new(mock.target.port, Proto::Tcp) }
    }

    async fn toured_port(mock: &Mock) -> Port {
        let mut port = empty_port(mock);
        explore(&mock.target, &mut port).await;
        port
    }

    fn software(port: &Port) -> Vec<String> {
        port.software.iter().map(Software::label).collect()
    }

    fn notes<'a>(port: &'a Port, label: &str) -> Vec<&'a str> {
        port.notes.iter().filter(|n| n.label == label).map(|n| n.text.as_str()).collect()
    }

    fn issues(port: &Port) -> Vec<&str> {
        port.issues.iter().map(|i| i.id.as_str()).collect()
    }

    fn with(header: &str, body: &str) -> Reply {
        (200, format!("{header}\r\n"), body.into())
    }

    fn redirect(to: &str) -> Reply {
        (302, format!("Location: {to}\r\n"), vec![])
    }

    #[tokio::test]
    async fn a_blog_in_a_folder_nobody_links_to() {
        let mock = serve(|_, _, path| match path {
            "/" => with("Server: Apache/2.4.18 (Ubuntu)", "<title>Apache2 Ubuntu Default Page: It works</title>"),
            "/robots.txt" => page("User-agent: *\nDisallow: /secret/ # x\nDisallow: /*.bak$\nDisallow: /\n"),
            "/secret/" => page("<title>Index of /secret</title><a href=\"/\">Up</a><a href=\"creds.txt\">x</a>"),
            "/blog" => redirect("/blog/"),
            "/blog/" => page(
                r#"<title>My blog</title><link href="http://blog.htb/blog/wp-content/plugins/mail-masta/a.css">
                   <meta name="generator" content="WordPress 4.8.1"> bob@blog.htb"#,
            ),
            "/blog/wp-content/plugins/mail-masta/readme.txt" => page("=== Mail Masta ===\nStable tag: 1.0\n"),
            "/blog/wp-login.php" => page(r#"<title>Log in</title><input type="password" name="pwd">"#),
            "/blog/wp-json/wp/v2/users" => page(r#"[{"slug":"bob"}]"#),
            _ => missing(),
        })
        .await;
        let port = toured_port(&mock).await;
        let expected = ["Apache httpd 2.4.18", "WordPress 4.8.1", "WordPress Plugin Mail Masta 1.0"];
        assert_eq!(software(&port), expected);
        assert_eq!(notes(&port, "found"), ["/blog/ (WordPress 4.8.1)"]);
        assert_eq!(notes(&port, "robots.txt"), ["hides /secret/"]);
        assert_eq!(notes(&port, "login"), ["/blog/wp-login.php"]);
        assert_eq!(notes(&port, "users"), ["bob"]);
        assert_eq!(notes(&port, "e-mail"), ["bob@blog.htb"]);
        assert_eq!(notes(&port, "hint").len(), 1);
        assert_eq!(issues(&port), ["web-listing"]);
        assert_eq!((port.names, port.os.as_deref()), (vec!["blog.htb".to_string()], Some("Ubuntu")));
    }

    #[tokio::test]
    async fn versions_hidden_in_extra_pages() {
        let mock = serve(|_, _, path| match path {
            "/" => page(r#"<meta name="Generator" content="Drupal 7 (http://drupal.org)"> <a href="/shop/x.php">x</a>"#),
            "/CHANGELOG.txt" => page("\nDrupal 7.54, 2017-02-01\n----"),
            "/shop/" => page(r#"<script src="/shop/media/jui/js/x.js"></script>"#),
            "/shop/administrator/manifests/files/joomla.xml" => page("<extension><version>3.7.0</version>"),
            _ => missing(),
        })
        .await;
        let port = toured_port(&mock).await;
        assert_eq!(software(&port), ["Drupal 7.54", "Joomla 3.7.0"]);
        assert_eq!(notes(&port, "found"), ["/shop/ (Joomla 3.7.0)"]);
    }

    #[tokio::test]
    async fn a_site_that_says_yes_to_everything() {
        let mock =
            serve(|_, _, _| page("<title>Portal</title><div id=app>Loading</div><a href=/admin>x</a>")).await;
        let port = toured_port(&mock).await;
        let expected = Port { notes: port.notes.clone(), settled: port.settled.clone(), ..empty_port(&mock) };
        assert_eq!(port, expected, "nothing but the title");
        assert_eq!((notes(&port, "title"), port.notes.len()), (vec!["Portal"], 1));
    }

    #[tokio::test]
    async fn every_hostname_is_explored_once() {
        // The redirect has to name the port, which is only known once the server runs.
        let number = Arc::new(AtomicUsize::new(0));
        let own = number.clone();
        let mock = serve(move |_, host, path| match (host, path) {
            ("site.htb", "/") => page("<title>Shop</title> Buy our finest hand made widgets"),
            ("site.htb" | "dev.site.htb", "/server-status") => {
                page(&format!("<title>Apache Status</title> now {}", random_name()))
            }
            ("site.htb", _) => missing(),
            ("dev.site.htb", "/") => page("<title>Development</title> internal tools <input type=password>"),
            ("dev.site.htb", "/.git/HEAD") => page("ref: refs/heads/master\n"),
            ("dev.site.htb", _) => missing(),
            ("127.0.0.1" | "mail.site.htb", _) => {
                redirect(&format!("http://site.htb:{}/", own.load(Relaxed)))
            }
            _ => (503, String::new(), b"no such app".to_vec()),
        })
        .await;
        number.store(mock.target.port.into(), Relaxed);
        let mut port = toured_port(&mock).await;
        assert_eq!(port.names, ["site.htb"]);
        assert_eq!(notes(&port, "title"), ["site.htb: Shop"]);
        assert_eq!(port.issues[0].title, "Apache's status page is public: site.htb/server-status");

        let before = mock.requests.load(Relaxed);
        assert!(!explore_name(&mock.target, &mut port, "Site.htb").await);
        assert_eq!(mock.requests.load(Relaxed), before, "this one had its tour");
        assert!(!explore_name(&mock.target, &mut port, "mail.site.htb").await, "leads to the shop");
        assert!(!explore_name(&mock.target, &mut port, "gone.site.htb").await, "an error like any other");
        assert!(!explore_name(&mock.target, &mut port, "not a name").await);
        assert!(mock.requests.load(Relaxed) < before + 20);

        assert!(explore_name(&mock.target, &mut port, "dev.site.htb").await);
        assert_eq!(notes(&port, "title"), ["site.htb: Shop", "dev.site.htb: Development"]);
        assert_eq!(notes(&port, "login"), ["dev.site.htb/"]);
        assert_eq!(issues(&port), ["web-status", "web-git"], "the status page belongs to the server");
        assert!(port.issues[1].commands[0].run.contains("http://dev.site.htb:"));
        assert!(!explore_name(&mock.target, &mut port, "dev.site.htb").await);
    }

    #[tokio::test]
    async fn control_panels() {
        let mock = serve(|_, _, path| match path {
            "/" => with("X-Jenkins: 2.121.1", "<title>Dashboard [Jenkins]</title><a href='/job/x/'>x</a>"),
            "/script" => {
                with("X-Jenkins: 2.121.1", "<title>Jenkins</title> Type in an arbitrary Groovy script")
            }
            _ => (404, "X-Jenkins: 2.121.1\r\n".into(), b"<title>Error 404 Not Found</title>".to_vec()),
        })
        .await;
        let port = toured_port(&mock).await;
        assert_eq!(software(&port), ["Jenkins 2.121.1"]);
        assert_eq!((issues(&port), port.issues[0].score), (vec!["jenkins-script"], 97));

        let mock = serve(|_, _, path| match path {
            "/" => page("<title>Apache Tomcat</title><a href='/manager/html'>Manager</a>"),
            "/manager/html" | "/manager/" => {
                let ask = "WWW-Authenticate: Basic realm=\"Tomcat Manager\"\r\n";
                (401, ask.into(), b"<title>401 Unauthorized</title>".to_vec())
            }
            _ => (404, String::new(), b"<h1>HTTP Status 404</h1><h3>Apache Tomcat/9.0.30</h3>".to_vec()),
        })
        .await;
        let mut port = empty_port(&mock);
        port.add_software(Software::new("Apache Tomcat/Coyote JSP engine", "1.1", "banner"));
        explore(&mock.target, &mut port).await;
        assert_eq!(software(&port), ["Apache Tomcat 9.0.30"]);
        assert_eq!(notes(&port, "login"), ["/manager/ asks for a password: \"Tomcat Manager\""]);
        assert_eq!(issues(&port), ["tomcat-manager"]);
    }

    #[tokio::test]
    async fn a_program_is_not_searched_for_web_pages() {
        let mock = serve(|_, _, path| match path {
            "/" => page(r#"{"cluster_name":"x","version":{"number":"1.4.2"}}"#),
            "/_cat/indices" => page("yellow open quotes 5 1 253 0 262kb\n"),
            _ => (400, String::new(), br#"{"error":"no handler found"}"#.to_vec()),
        })
        .await;
        let port = toured_port(&mock).await;
        assert_eq!(software(&port), ["Elasticsearch 1.4.2"]);
        assert_eq!(issues(&port), ["elasticsearch-open"]);
        assert!(mock.requests.load(Relaxed) < 20, "{} requests", mock.requests.load(Relaxed));
    }

    #[tokio::test]
    async fn a_locked_door_is_not_rattled() {
        let mock = serve(|_, _, _| {
            let ask = "WWW-Authenticate: Basic realm=\"Staff \x1b[2J only\"\r\n";
            (401, ask.into(), b"<title>401</title> Authorization required".to_vec())
        })
        .await;
        let port = toured_port(&mock).await;
        assert_eq!(notes(&port, "login"), ["/ asks for a password: \"Staff [2J only\""]);
        assert!(mock.requests.load(Relaxed) < 10, "{} requests", mock.requests.load(Relaxed));
    }

    #[tokio::test]
    async fn a_server_that_dies_halfway() {
        let served = AtomicUsize::new(0);
        let mock = serve(move |_, _, path| match (served.fetch_add(1, Relaxed), path) {
            (40.., _) => (0, String::new(), vec![]),
            (_, "/") => page("<title>Alive</title>"),
            (_, "/.env") => page("DB_PASSWORD=hunter2"),
            _ => missing(),
        })
        .await;
        let port = toured_port(&mock).await;
        assert_eq!((notes(&port, "title"), issues(&port)), (vec!["Alive"], vec!["web-env"]));
        assert!(notes(&port, "behaviour")[0].starts_with("does not answer any more"), "{:?}", port.notes);
        assert!(mock.requests.load(Relaxed) < 80, "{} requests", mock.requests.load(Relaxed));
    }

    #[tokio::test]
    async fn servers_with_nothing_to_say() {
        let mute = serve(|_, _, _| (0, String::new(), vec![])).await;
        assert_eq!(toured_port(&mute).await, empty_port(&mute));
        let empty = serve(|_, _, _| (200, String::new(), vec![])).await;
        let port = toured_port(&empty).await;
        assert_eq!(Port { settled: vec![], ..port }, empty_port(&empty));
        assert!(!explore_name(&empty.target, &mut empty_port(&empty), "x.htb").await);
        let noise: Vec<u8> = (0..=255u8).cycle().take(9000).collect();
        let garbage = serve(move |_, _, _| (200, "Server: \x1b]0;x\x07\r\n".into(), noise.clone())).await;
        assert!(toured_port(&garbage).await.issues.is_empty());
    }

    #[tokio::test]
    async fn a_slow_server_does_not_hold_up_the_scan() {
        // It accepts connections and never answers.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let target = Target::new(addr.ip(), addr.port(), Duration::from_millis(100));
        let (mut port, start) = (Port::new(addr.port(), Proto::Tcp), Instant::now());
        explore(&target, &mut port).await;
        assert_eq!(port, Port::new(addr.port(), Proto::Tcp));
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn links_are_reduced_to_the_places_behind_them() {
        let links = [
            "/",
            "/about.php?x=1",
            "/dvwa/login.php",
            "/dvwa/x.php",
            "/img/a.png",
            "/cms/a.css",
            "/a/logout.php",
        ];
        let links: Vec<String> = links.map(String::from).into();
        assert_eq!(stops(&links), ["/about.php", "/dvwa/", "/dvwa/login.php", "/cms/", "/a/"]);
        let scripts = scripts(&["/js/jquery.js".into(), "/js/app.js?v=2".into(), "/x.php".into()]);
        assert_eq!(scripts, ["/js/app.js"]);
    }

    #[tokio::test]
    async fn refusing_us_is_not_a_finding() {
        let served = AtomicUsize::new(0);
        let mock = serve(move |_, _, path| match (served.fetch_add(1, Relaxed), path) {
            (30.., _) => (403, String::new(), b"<title>403 Forbidden</title>".to_vec()),
            (_, "/") => page("<title>Shop</title>"),
            _ => missing(),
        })
        .await;
        let port = toured_port(&mock).await;
        assert_eq!(
            (notes(&port, "found").len(), notes(&port, "behaviour").len()),
            (0, 1),
            "{:?}",
            port.notes
        );
    }

    #[tokio::test]
    async fn the_page_of_a_firewall_is_not_a_finding() {
        // It answers 200 to what it blocks, like F5's. Ordinary names pass.
        let mock = serve(|_, _, path| match path {
            "/" => page("<title>Shop</title>"),
            "/admin" => page("<title>Staff</title> Please log in <input type=password>"),
            "/cgi-bin/" => (403, String::new(), b"<title>403 Forbidden</title>".to_vec()),
            _ if path.starts_with("/.") || path.contains("cgi-bin") || path.contains("console") => {
                page("<title>Request Rejected</title> The requested address was rejected.")
            }
            _ => missing(),
        })
        .await;
        let port = toured_port(&mock).await;
        assert_eq!((issues(&port), notes(&port, "found")), (vec![], vec![]), "{:?}", port.notes);
        assert_eq!(notes(&port, "login"), ["/admin"]);
        assert!(port.settled.contains(&"tomcat-manager") && !port.settled.contains(&"python-console"));
    }

    #[tokio::test]
    async fn a_page_cannot_name_endless_products() {
        let count = AtomicUsize::new(0);
        let mock = serve(move |_, _, path| match count.fetch_add(1, Relaxed) {
            _ if path.starts_with("/q") => missing(),
            n => with(&format!("Server: Apache/{n}.{n}.{n}"), &random_name()),
        })
        .await;
        assert_eq!(toured_port(&mock).await.software.len(), MAX_SOFTWARE);
    }

    #[tokio::test]
    async fn a_title_is_not_a_hostname() {
        let mock = serve(|_, host, path| match (host, path) {
            ("site.htb", "/") => page("<title>Staff</title> Only for people who work here"),
            (_, "/") => page("<title>site.htb: Home</title> Welcome to our shop"),
            _ => missing(),
        })
        .await;
        let mut port = toured_port(&mock).await;
        assert!(explore_name(&mock.target, &mut port, "site.htb").await);
        assert_eq!(notes(&port, "title"), ["\"site.htb: Home\"", "site.htb: Staff"]);
    }

    #[tokio::test]
    async fn php_shows_its_source_when_it_takes_options() {
        const SOURCE: &str = "<code><span style=\"color: #000000\">\n<span style=\"color: #0000BB\">&lt;?php&nbsp;\
                              </span></span></code>";
        // Old PHP, PHP on a Japanese Windows, an untouched XAMPP, a server without the bug, and one with
        // a firewall that refuses to pass the question on.
        let cases = [
            ("Apache/2.2.8 (Ubuntu)", "-s", false, vec!["php-cgi"], vec!["CVE-2012-1823"]),
            ("Apache/2.4.58 (Win64)", "%ADs", false, vec!["php-cgi"], vec!["CVE-2012-1823", "CVE-2024-4577"]),
            ("Apache/2.4.58 (Win64)", "none", true, vec![], vec!["CVE-2012-1823"]),
            ("Apache/2.4.58 (Win64)", "none", false, vec![], vec!["CVE-2012-1823", "CVE-2024-4577"]),
            ("Apache/2.2.8 (Ubuntu)", "refused", false, vec![], vec![]),
        ];
        for (server, option, xampp, issue, settled) in cases {
            let mock = serve(move |_, _, path| match path.split_once('?').unwrap_or((path, "")) {
                ("/", query) if query == option => page(SOURCE),
                ("/", "-s") if option == "refused" => (403, String::new(), b"Forbidden".to_vec()),
                ("/", _) => with(&format!("Server: {server}\r\nX-Powered-By: PHP/5.2.4"), "<html>Hello"),
                ("/php-cgi/php-cgi.exe", _) if xampp => {
                    page("<b>Security Alert!</b> The PHP CGI cannot be accessed directly.")
                }
                _ => missing(),
            })
            .await;
            let port = toured_port(&mock).await;
            let bugs: Vec<&str> = port.settled.iter().copied().filter(|id| id.starts_with("CVE")).collect();
            assert_eq!((issues(&port), bugs), (issue, settled), "{server} {option}");
            assert_eq!(notes(&port, "found").iter().any(|n| n.contains("php-cgi.exe")), xampp);
        }
    }

    #[tokio::test]
    async fn a_console_for_localhost_is_a_console() {
        // As Werkzeug 3 answers with and without a PIN, and in a program without debug mode.
        for (secured, score) in [("EVALEX_TRUSTED = false", 45), ("EVALEX_TRUSTED = true", 97), ("", 0)] {
            let mock = serve(move |_, host, path| match (path, host.starts_with("localhost")) {
                ("/", _) => with("Server: Werkzeug/3.1.9 Python/3.14.10", "<title>Shop</title>"),
                ("/console", true) if score > 0 => page(&format!("<script>var EVALEX = true,\n {secured},")),
                ("/console", false) if score > 0 => (400, String::new(), b"<h1>Bad Request</h1>".to_vec()),
                _ => missing(),
            })
            .await;
            let port = toured_port(&mock).await;
            let found: Vec<u8> = port.issues.iter().map(|issue| issue.score).collect();
            assert_eq!(found, Vec::from_iter((score > 0).then_some(score)), "{secured}");
            assert!(port.settled.contains(&"python-console"));
            if let Some(issue) = port.issues.first() {
                assert!(issue.title.ends_with(": localhost/console"), "{}", issue.title);
                let tunnel =
                    format!("socat TCP-LISTEN:{0},bind=127.0.0.1,fork TCP:127.0.0.1:{0}", mock.target.port);
                assert_eq!(issue.commands[0].run, tunnel);
                assert!(issue.commands[1].run.contains("set VHOST localhost"), "{}", issue.commands[1].run);
            }
        }
    }

    #[tokio::test]
    async fn an_api_is_asked_for_its_debugger() {
        // Node.js says the same to everything else. Chrome's front page is empty.
        let node = || (400, String::new(), b"WebSockets request was expected".to_vec());
        for (browser, id, product) in [
            ("node.js/v26.15.1", "node-debugger", "Node.js 26.15.1"),
            ("Chrome/159.0.8154.112", "browser-debugger", "Google Chrome 159.0.8154.112"),
        ] {
            let about = format!(
                "{{\n  \"Browser\": \"{browser}\",\n  \"Protocol-Version\": \"1.1\",\n  \
                 \"webSocketDebuggerUrl\": \"ws://127.0.0.1/x\"\n}}"
            );
            let mock = serve(move |_, _, path| match path {
                "/json/version" => {
                    (200, "Content-Type: application/json\r\n".into(), about.clone().into_bytes())
                }
                _ if id == "node-debugger" => node(),
                "/" => (200, "Content-Type: text/html\r\n".into(), vec![]),
                _ => (404, String::new(), vec![]),
            })
            .await;
            let port = toured_port(&mock).await;
            assert_eq!((issues(&port), software(&port)), (vec![id], vec![product.to_string()]));
        }
    }

    #[tokio::test]
    async fn docker_is_one_program_on_the_whole_port() {
        // Its error page is the front page, and leaves the server's name out.
        let api =
            |body: &str| (200, "Server: Docker/29.10.2 (linux)\r\n".to_string(), body.as_bytes().to_vec());
        let mock = serve(move |_, _, path| match path {
            "/debug/pprof/" => api("<html><title>/debug/pprof/</title>Types of profiles available"),
            "/version" => api(r#"{"Version":"29.10.2","ApiVersion":"1.52"}"#),
            "/containers/json?all=1" => api("[]"),
            _ => (404, String::new(), br#"{"message":"page not found"}"#.to_vec()),
        })
        .await;
        let port = toured_port(&mock).await;
        assert_eq!(software(&port), ["Docker 29.10.2"]);
        assert_eq!(port.software[0].url, format!("http://127.0.0.1:{}/", mock.target.port));
        let docker: Vec<&str> = port.issues.iter().map(|i| i.title.as_str()).collect();
        assert!(docker.contains(&"Docker can be controlled by anyone: /containers/json"), "{docker:?}");
        assert!(notes(&port, "found").iter().all(|n| !n.contains("Docker")), "{:?}", notes(&port, "found"));
    }

    #[tokio::test]
    async fn only_names_of_the_target_are_kept() {
        let away = |to: &'static str| serve(move |_, _, _| redirect(to));
        for (to, name) in [
            ("https://login.microsoftonline.com/x", None),
            ("http://intranet/", None),
            ("https://portal.acme.com/", Some("portal.acme.com")),
        ] {
            let port = toured_port(&away(to).await).await;
            assert_eq!(notes(&port, "redirect"), [format!("sends visitors to {to}")]);
            assert_eq!(port.names.first().map(String::as_str), name);
        }
    }

    #[test]
    fn software_is_listed_once() {
        let mut port = Port::new(80, Proto::Tcp);
        port.add_software(Software::new("Microsoft IIS httpd", "7.5", "banner"));
        port.add_software(Software::new("Apache httpd", "2.4.49 (Unix)", "banner"));
        port.add_software(Software::new("PHP", "7", "banner"));
        let new = |product, version| Software::new(product, version, "x");
        add_software(
            &mut port,
            vec![new("PHP", "7.4.3"), new("Microsoft IIS", ""), new("Apache httpd", "2.4.49")],
        );
        add_software(&mut port, vec![new("PHP", "7.4.30"), new("PHP", "7.4.3")]);
        let expected = ["Microsoft IIS 7.5", "Apache httpd 2.4.49 (Unix)", "PHP 7.4.3", "PHP 7.4.30"];
        assert_eq!(software(&port), expected);
    }
}
