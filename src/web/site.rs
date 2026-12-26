//! One visit to one website: fetches pages within a fixed budget, follows redirects that stay on
//! the machine, and learns what "not found" looks like here so guesses can be trusted.

use super::http::{Request, Response, USER_AGENT, read_response};
use crate::model::clean_hostname;
use crate::net::{Target, within};
use std::collections::HashSet;
use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout_at};

/// Requests one visit may send, and how many of them at the same time.
pub const MAX_REQUESTS: usize = 170;
const PARALLEL: usize = 12;
/// After this many failures in a row, see if the server is still there.
const MAX_FAILURES: usize = 10;
/// How many pages that cannot exist to ask for, to check one batch of answers.
const MAX_DOUBTS: usize = 10;
/// A visit never takes longer than this, however slow the server is.
const MAX_TIME: Duration = Duration::from_secs(60);
const MAX_REDIRECTS: usize = 4;
/// Enough text to compare two pages.
const COMPARE: usize = 64 * 1024;
/// No ordinary site sends more in one visit. After that, the beginning of each page has to do.
const MAX_TOTAL: usize = 32 * 1024 * 1024;

/// An answer and the path it belongs to.
#[derive(Debug, Clone, Default)]
pub struct Page {
    /// The path we asked for.
    pub asked: String,
    /// Where it was in the end, after redirects.
    pub path: String,
    pub res: Response,
}

struct Budget {
    turns: Semaphore,
    /// The path of every request.
    sent: Mutex<Vec<String>>,
    received: AtomicUsize,
    /// How often to ask for a page that does not come.
    tries: AtomicUsize,
    failed: AtomicUsize,
    /// It answered at first, and now it does not even show its front page.
    gone: tokio::sync::Mutex<bool>,
    deadline: Instant,
}

/// A website: one server, one port, one hostname. Cheap to clone; clones share the budget.
#[derive(Clone)]
pub struct Site {
    target: Target,
    pub tls: bool,
    budget: Arc<Budget>,
    missing: Arc<Vec<Shape>>,
    /// Pages that claim success for some names that cannot exist: see [`Site::doubtful`].
    masks: Vec<Arc<Shape>>,
    /// Pages that do not exist look different every time, so existence cannot be judged.
    erratic: bool,
    /// It answered at first, and now refuses everything.
    pub fed_up: bool,
}

/// Where a link leads, seen from a page of a [`Site`].
#[derive(Debug, PartialEq, Eq)]
pub struct Link {
    /// The hostname, if it is not the one already in use.
    pub name: Option<String>,
    /// Served by this very port, so it can be followed.
    pub here: bool,
    pub path: String,
}

impl Site {
    pub fn new(target: &Target, tls: bool) -> Self {
        let budget = Budget {
            turns: Semaphore::new(PARALLEL),
            sent: Mutex::default(),
            received: AtomicUsize::new(0),
            tries: AtomicUsize::new(2),
            failed: AtomicUsize::new(0),
            gone: Default::default(),
            deadline: Instant::now() + MAX_TIME,
        };
        Site {
            target: target.clone(),
            tls,
            budget: Arc::new(budget),
            missing: Arc::default(),
            masks: vec![],
            erratic: false,
            fed_up: false,
        }
    }

    /// The same server, asked for another hostname. Shares the budget.
    pub fn named(&self, name: &str) -> Self {
        let target = Target { name: Some(name.to_string()), ..self.target.clone() };
        let budget = self.budget.clone();
        Site { target, budget, ..Site::new(&self.target, self.tls) }
    }

    pub fn name(&self) -> Option<&str> {
        self.target.name.as_deref()
    }

    pub fn target(&self) -> &Target {
        &self.target
    }

    /// The full address of a page, as typed into a browser.
    pub fn url(&self, path: &str) -> String {
        let (scheme, default_port) = if self.tls { ("https", 443) } else { ("http", 80) };
        let host = self.target.name.clone().unwrap_or_else(|| self.target.url_host());
        match self.target.port {
            port if port == default_port => format!("{scheme}://{host}{path}"),
            port => format!("{scheme}://{host}:{port}{path}"),
        }
    }

    fn sent(&self) -> MutexGuard<'_, Vec<String>> {
        self.budget.sent.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Count a request, if one more is allowed.
    fn spend(&self, path: &str) -> bool {
        let mut sent = self.sent();
        let allowed = sent.len() < MAX_REQUESTS && Instant::now() < self.budget.deadline;
        if allowed {
            sent.push(path.to_string());
        }
        allowed
    }

    /// Many failures in a row mean that the server is gone, or has had enough of us. But a firewall
    /// may also cut the line whenever a name looks suspicious. The front page shows which it is.
    pub async fn is_gone(&self) -> bool {
        let mut gone = self.budget.gone.lock().await;
        if !*gone && self.budget.failed.load(Relaxed) >= MAX_FAILURES && self.spend("/") {
            // When our own time is up, no answer means nothing.
            *gone = self.ask("/").await.is_none() && Instant::now() < self.budget.deadline;
            // Asking twice does not change the mind of a firewall.
            self.budget.tries.store(1, Relaxed);
        }
        *gone
    }

    /// Requests that may still be sent.
    pub fn left(&self) -> usize {
        MAX_REQUESTS.saturating_sub(self.sent().len())
    }

    /// This scan has asked for the path itself. Random names may come from any of its ports.
    pub fn is_ours(&self, path: &str) -> bool {
        let random = |name: &str| {
            let name = name.trim_start_matches('.').strip_prefix('q').and_then(|name| name.get(..11));
            name.is_some_and(|name| name.bytes().all(|b| b.is_ascii_hexdigit()))
        };
        path.split('/').any(random)
            || self.sent().iter().any(|sent| sent.trim_end_matches('/') == path.trim_end_matches('/'))
    }

    /// Fetch one page. A failed request is tried once more, since small servers choke on bursts.
    /// `None` when there is no answer or the budget is used up.
    pub async fn get(&self, path: &str) -> Option<Response> {
        let _turn = self.budget.turns.acquire().await.ok()?;
        for _ in 0..self.budget.tries.load(Relaxed) {
            if self.is_gone().await || !self.spend(path) {
                return None;
            }
            if let Some(res) = self.ask(path).await {
                return Some(res);
            }
        }
        None
    }

    /// Send one request, which is counted already.
    async fn ask(&self, path: &str) -> Option<Response> {
        let answer = timeout_at(self.patience(), Request::get(path).send(&self.target, self.tls)).await;
        let Ok(Ok(mut res)) = answer else {
            self.budget.failed.fetch_add(1, Relaxed);
            return None;
        };
        self.budget.failed.store(0, Relaxed);
        if self.budget.received.fetch_add(res.body.len(), Relaxed) > MAX_TOTAL {
            shorten(&mut res);
        }
        Some(res)
    }

    /// Ask which methods a path allows.
    pub async fn options(&self, path: &str) -> Option<Response> {
        let _turn = self.budget.turns.acquire().await.ok()?;
        if !path.bytes().all(|b| b.is_ascii_graphic()) || !self.spend(path) {
            return None;
        }
        let url = self.url("");
        let host = url.split_once("//")?.1;
        let head = format!(
            "OPTIONS {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\nConnection: close\r\n\r\n"
        );
        let limit = self.target.timeout;
        let mut conn = self.target.open(self.tls).await.ok()?;
        within(limit, conn.write_all(head.as_bytes())).await.ok()?;
        timeout_at(self.patience(), read_response(&mut conn, limit, 4096)).await.ok()?.ok()
    }

    /// When to give up on a request that starts now, even if a trickle of data still comes in.
    fn patience(&self) -> Instant {
        (Instant::now() + self.target.timeout * 5).min(self.budget.deadline)
    }

    /// Fetch a page and follow redirects for as long as they stay on this site, except the one that
    /// every unknown page gets, to a login page for example. A loop ends with its last redirect.
    pub async fn open(&self, path: &str) -> Option<Page> {
        let mut page = Page { asked: path.into(), path: path.into(), ..Default::default() };
        for hop in 0..=MAX_REDIRECTS {
            page.res = self.get(&page.path).await?;
            let next = page.res.header("location").filter(|_| page.res.is_redirect());
            match next.and_then(|to| self.resolve(&page.path, to)) {
                Some(link)
                    if hop < MAX_REDIRECTS
                        && link.here
                        && link.name.is_none()
                        && link.path != page.path
                        && !self.missing.iter().any(|m| m.path == without_query(&link.path)) =>
                {
                    page.path = link.path
                }
                _ => break,
            }
        }
        Some(page)
    }

    /// Open many pages at once. Returns the ones that answered, in the order they were asked for.
    pub async fn fetch(&self, paths: impl IntoIterator<Item = String>) -> Vec<Page> {
        let mut jobs = JoinSet::new();
        for (i, path) in paths.into_iter().enumerate() {
            let site = self.clone();
            jobs.spawn(async move {
                let mut page = site.open(&path).await;
                // Nobody reads on after "not found", so do not keep a megabyte of it.
                if let Some(page) = page.as_mut().filter(|page| site.is_missing(page)) {
                    shorten(&mut page.res);
                }
                (i, page)
            });
        }
        let mut pages = Vec::new();
        while let Some(done) = jobs.join_next().await {
            if let Ok((i, Some(page))) = done {
                pages.push((i, page));
            }
        }
        pages.sort_by_key(|(i, _)| *i);
        pages.into_iter().map(|(_, page)| page).collect()
    }

    /// Ask for pages that cannot exist and remember the answers, which are returned as well:
    /// error pages often name the server and its version.
    pub async fn learn_missing(&mut self, extension: &str) -> Vec<Page> {
        let paths = [
            format!("/{}", random_name()),
            format!("/{}", random_name()),
            format!("/{}/", random_name()),
            format!("/{}.{extension}", random_name()),
        ];
        let pages = self.fetch(paths).await;
        let shapes: Vec<Shape> = pages.iter().map(Shape::of).collect();
        self.erratic = match shapes.as_slice() {
            [a, b, ..] => a.status != 404 && !a.is_like(b),
            _ => true,
        };
        self.missing = Arc::new(shapes);
        pages
    }

    /// The answers that say nothing, by the path that was asked for. A firewall may show its own page
    /// for names like these, or for everything after many requests. So this asks for a neighbour of
    /// each that cannot exist, and compares.
    pub async fn doubtful<'a>(&mut self, pages: impl Iterator<Item = &'a Page>) -> HashSet<String> {
        let pages: Vec<&Page> = pages.filter(|page| self.is_real(page) || self.refuses(page)).collect();
        let name = random_name();
        let plain = format!("/{name}");
        let mut wanted: Vec<String> = Vec::new();
        for path in pages.iter().flat_map(|page| [plain.clone(), neighbour(&page.asked, &name)]) {
            if !wanted.contains(&path) && wanted.len() < MAX_DOUBTS {
                wanted.push(path);
            }
        }
        let others = self.fetch(wanted).await;
        self.fed_up |= others.iter().any(|other| other.asked == plain && self.refuses(other));
        let masks = others.iter().filter(|other| other.res.status < 300 && !self.is_missing(other));
        let masks: Vec<_> = masks.map(|other| Arc::new(Shape::of(other))).collect();
        self.masks.extend(masks);
        let doubtful = |page: &&Page| {
            let (shape, neighbour) = (Shape::of(page), neighbour(&page.asked, &name));
            // Many servers refuse some kinds of names, and all of their refusals look the same. So a
            // refusal only counts for its own kind.
            let mut near = others.iter().filter(|other| [&plain, &neighbour].contains(&&other.asked));
            self.masks.iter().any(|mask| mask.is_like(&shape))
                || near.any(|other| Shape::of(other).is_like(&shape))
        };
        pages.into_iter().filter(doubtful).map(|page| page.asked.clone()).collect()
    }

    /// Not even "not found": this server does not want to talk to us, or not about this page.
    fn refuses(&self, page: &Page) -> bool {
        matches!(page.res.status, 403 | 429 | 503) && !self.is_missing(page)
    }

    /// The answer looks like the one for pages that do not exist.
    pub fn is_missing(&self, page: &Page) -> bool {
        let shape = Shape::of(page);
        page.res.status == 404 || self.missing.iter().any(|m| m.is_like(&shape))
    }

    /// There is something at this path, even if we may not see it.
    pub fn is_real(&self, page: &Page) -> bool {
        matches!(page.res.status, 200..=299 | 401 | 403 | 405 | 500)
            && !self.erratic
            && !self.is_missing(page)
    }

    /// Work out where a link found on the page `from` leads. `None` for things like `mailto:`.
    pub fn resolve(&self, from: &str, link: &str) -> Option<Link> {
        let link = link.trim().split('#').next()?;
        let (tls, rest) = if let Some(rest) = strip_scheme(link, "https:") {
            (true, rest)
        } else if let Some(rest) = strip_scheme(link, "http:") {
            (false, rest)
        } else if let Some(rest) = link.strip_prefix("//") {
            (self.tls, rest)
        } else if link.split(['/', '?']).next()?.contains(':') {
            return None;
        } else {
            return Some(Link { name: None, here: true, path: join(from, link) });
        };
        let (authority, path) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
        let path = join("/", path);
        let (host, port) = split_port(authority.rsplit('@').next()?);
        let port = port.unwrap_or(if tls { 443 } else { 80 });
        let own = [&self.target.ip.to_string(), self.name().unwrap_or(""), "localhost", "127.0.0.1"]
            .iter()
            .any(|own| own.eq_ignore_ascii_case(host));
        let name = if own { None } else { Some(clean_hostname(host)?) };
        // Behind a port mapping, "/app" is redirected to "/app/" on a port that is not the real one.
        let only_slash = own && path.strip_suffix('/') == Some(from);
        Some(Link { name, here: only_slash || (tls == self.tls && port == self.target.port), path })
    }
}

/// Keep only the beginning of a page.
fn shorten(res: &mut Response) {
    res.body.truncate(COMPARE);
    res.body.shrink_to_fit();
}

/// A name that no page or host uses.
pub fn random_name() -> String {
    format!("q{:011x}", RandomState::new().hash_one(0) & 0xfff_ffff_ffff)
}

/// An address of the same kind that does not exist: "/up/x.sh" gives "/up/NAME.sh".
fn neighbour(path: &str, name: &str) -> String {
    let path = without_query(path);
    let (path, slash) = path.strip_suffix('/').map_or((path, ""), |path| (path, "/"));
    let file = path.rsplit('/').next().unwrap_or("");
    let folder = &path[..path.len() - file.len()];
    let (dot, file) = file.strip_prefix('.').map_or(("", file), |file| (".", file));
    let extension = file.rfind('.').map_or("", |i| &file[i..]);
    format!("{folder}{dot}{name}{extension}{slash}")
}

/// Everything up to and including the last slash: "/blog/index.php" is in "/blog/".
pub fn folder(path: &str) -> &str {
    let path = without_query(path);
    path.rfind('/').map_or("/", |i| &path[..=i])
}

pub fn without_query(path: &str) -> &str {
    path.split('?').next().unwrap_or("")
}

fn strip_scheme<'a>(link: &'a str, scheme: &str) -> Option<&'a str> {
    let (start, rest) = link.split_at_checked(scheme.len())?;
    rest.strip_prefix("//").filter(|_| start.eq_ignore_ascii_case(scheme))
}

fn split_port(authority: &str) -> (&str, Option<u16>) {
    match authority.rsplit_once(':') {
        Some((host, port)) if !port.contains(']') => (host.trim_matches(['[', ']']), port.parse().ok()),
        _ => (authority.trim_matches(['[', ']']), None),
    }
}

/// Resolve a relative link the way a browser does.
fn join(from: &str, link: &str) -> String {
    let (link, query) = link.split_at(link.find('?').unwrap_or(link.len()));
    let full = match link {
        "" => without_query(from).to_string(),
        _ if link.starts_with('/') => link.to_string(),
        _ => format!("{}{link}", folder(from)),
    };
    let mut parts: Vec<&str> = Vec::new();
    for part in full.split('/').skip(1) {
        // Java servers hang the number of the visit on: "/login.jsp;jsessionid=1F2E".
        match part.split(';').next().unwrap_or("") {
            "." => {}
            ".." => drop(parts.pop()),
            part => parts.push(part),
        }
    }
    format!("/{}{}", encode(&parts.join("/"), "/-._~%:@+"), encode(query, "/-._~%:@+?&=,;"))
}

/// The server chose this address, and it will go into requests, commands and onto the screen. So
/// quotes, control characters and whatever else is not `plain` are written as "%27", which means
/// the same to a server.
fn encode(text: &str, plain: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || plain.as_bytes().contains(&byte) {
            out.push(byte.into());
        } else {
            out += &format!("%{byte:02X}");
        }
    }
    out
}

/// "my%20notes.txt" as a person would write it.
pub fn decode(path: &str) -> String {
    let mut parts = path.split('%');
    let mut out = parts.next().unwrap_or("").as_bytes().to_vec();
    for part in parts {
        let byte = part.get(..2).and_then(|hex| u8::from_str_radix(hex, 16).ok());
        out.push(byte.unwrap_or(b'%'));
        out.extend_from_slice(&part.as_bytes()[if byte.is_some() { 2 } else { 0 }..]);
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// What a page looks like, ignoring its own address, which many error pages repeat.
#[derive(Debug, Default)]
struct Shape {
    path: String,
    status: u16,
    title: Vec<String>,
    words: HashSet<String>,
}

impl Shape {
    fn of(page: &Page) -> Shape {
        fn words(text: &str) -> impl Iterator<Item = &str> {
            text.split(|c: char| !c.is_alphanumeric()).filter(|word| !word.is_empty())
        }
        let own: HashSet<&str> = words(&page.asked).chain(words(&page.path)).collect();
        let other = |word: &&str| !own.contains(word);
        let body = String::from_utf8_lossy(&page.res.body[..page.res.body.len().min(COMPARE)]);
        let location = decode(page.res.header("location").unwrap_or(""));
        let text = words(&location).chain(words(&body));
        Shape {
            path: without_query(&page.path).to_string(),
            status: page.res.status,
            title: words(&page.res.title().unwrap_or_default()).filter(other).map(String::from).collect(),
            words: text.filter(other).map(String::from).collect(),
        }
    }

    /// Same answer, give or take a token or the time of day.
    fn is_like(&self, other: &Shape) -> bool {
        let common = self.words.intersection(&other.words).count();
        let all = self.words.len() + other.words.len() - common;
        // On a tiny page two random tokens weigh a lot, so a few odd words are always fine.
        let alike = common * 100 >= all * 80 || (common >= 4 && all - common <= 4);
        self.status == other.status && (common * 100 >= all * 95 || (self.title == other.title && alike))
    }
}

/// Two pages show the same thing.
pub fn same_page(a: &Page, b: &Page) -> bool {
    Shape::of(a).is_like(&Shape::of(b))
}

/// A tiny web server for tests: one function decides every answer.
#[cfg(test)]
pub mod mock {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    /// Status, extra header lines and body for a request. Status 0 hangs up without an answer.
    pub type Reply = (u16, String, Vec<u8>);

    pub struct Mock {
        pub target: Target,
        pub requests: Arc<AtomicUsize>,
    }

    pub fn page(body: &str) -> Reply {
        (200, "Content-Type: text/html\r\n".into(), body.into())
    }

    pub fn missing() -> Reply {
        (404, String::new(), b"<title>404 Not Found</title><h1>Not Found</h1>".to_vec())
    }

    /// `answer` gets the method, the Host header without its port, and the path.
    pub async fn serve(answer: impl Fn(&str, &str, &str) -> Reply + Send + Sync + 'static) -> Mock {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let (count, answer) = (requests.clone(), Arc::new(answer));
        tokio::spawn(async move {
            while let Ok((mut conn, _)) = listener.accept().await {
                count.fetch_add(1, Relaxed);
                let answer = answer.clone();
                tokio::spawn(async move {
                    let mut data = Vec::new();
                    while !data.ends_with(b"\r\n\r\n") {
                        let mut buf = [0u8; 2048];
                        match conn.read(&mut buf).await {
                            Ok(n) if n > 0 => data.extend_from_slice(&buf[..n]),
                            _ => return,
                        }
                    }
                    let text = String::from_utf8(data).unwrap();
                    let mut first = text.split(' ');
                    let (method, path) = (first.next().unwrap(), first.next().unwrap());
                    let host = text.lines().find_map(|l| l.strip_prefix("Host: ")).unwrap_or("");
                    let (status, headers, body) = answer(method, host.split(':').next().unwrap(), path);
                    if status == 0 {
                        return;
                    }
                    let head =
                        format!("HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\n\r\n", body.len());
                    conn.write_all(head.as_bytes()).await.ok();
                    conn.write_all(&body).await.ok();
                });
            }
        });
        let target = Target::new(addr.ip(), addr.port(), Duration::from_secs(2));
        Mock { target, requests }
    }
}

#[cfg(test)]
mod tests {
    use super::mock::{missing, page, serve};
    use super::*;

    fn site(port: u16, tls: bool) -> Site {
        let target = Target::new("10.10.10.5".parse().unwrap(), port, Duration::from_secs(1));
        Site::new(&target, tls)
    }

    #[test]
    fn links_are_resolved_like_a_browser_does() {
        let s = site(80, false).named("site.htb");
        let here = |link: &str| s.resolve("/blog/index.php?p=1", link).filter(|l| l.here && l.name.is_none());
        let path = |link: &str| here(link).map(|l| l.path);
        assert_eq!(path("post.php").as_deref(), Some("/blog/post.php"));
        assert_eq!(path("../a/./b/#top").as_deref(), Some("/a/b/"));
        assert_eq!(path("../../../../etc").as_deref(), Some("/etc"));
        assert_eq!(path("?p=2").as_deref(), Some("/blog/index.php?p=2"));
        assert_eq!(path("HTTP://Site.htb").as_deref(), Some("/"));
        assert_eq!(path("http://10.10.10.5/x?u=//y").as_deref(), Some("/x?u=//y"));
        assert_eq!(path("//site.htb:80/x").as_deref(), Some("/x"));
        for other in [
            "mailto:a@b.htb",
            "javascript:void(0)",
            "http://10.9.9.9/",
            "http://intranet/",
            "http://",
            "https://é",
        ] {
            assert_eq!(s.resolve("/", other), None, "{other}");
        }
        let dev = s.resolve("/", "http://dev.site.htb/x").unwrap();
        assert_eq!((dev.name.as_deref(), dev.here), (Some("dev.site.htb"), true));
        let tls = s.resolve("/", "https://site.htb/").unwrap();
        assert_eq!((tls.name, tls.here), (None, false));
    }

    #[test]
    fn a_port_mapping_does_not_lose_folders() {
        let s = site(8080, false);
        assert!(s.resolve("/admin", "http://10.10.10.5/admin/").unwrap().here);
        assert!(!s.resolve("/admin", "http://10.10.10.5/login").unwrap().here);
    }

    #[test]
    fn addresses_are_ready_to_use() {
        assert_eq!(site(80, false).url("/a"), "http://10.10.10.5/a");
        assert_eq!(site(8443, true).named("x.htb").url("/"), "https://x.htb:8443/");
        let v6 = Target::new("::1".parse().unwrap(), 80, Duration::from_secs(1));
        assert_eq!(Site::new(&v6, false).url("/"), "http://[::1]/");
        assert_eq!(folder("/a/b?x=/c/"), "/a/");
        assert_ne!(random_name(), random_name());
        assert!(site(80, false).is_ours(&format!("/{}.php", random_name())));
        assert!(!site(80, false).is_ours("/quarterly-report") && !site(80, false).is_ours("/q"));
    }

    #[test]
    fn addresses_from_the_server_are_harmless() {
        let path = |link: &str| site(80, false).resolve("/", link).unwrap().path;
        assert_eq!(path("/x';touch${IFS}a;'/i.php"), "/x%27/i.php");
        assert_eq!(
            path("/{url}|`id`\"$(id)/\x1b[2J é/"),
            "/%7Burl%7D%7C%60id%60%22%24%28id%29/%1B%5B2J%20%C3%A9/"
        );
        assert_eq!(path("/my%20files/?q='a'&x=1;2"), "/my%20files/?q=%27a%27&x=1;2");
        assert_eq!(path("/login.jsp;jsessionid=1F2E?a=b"), "/login.jsp?a=b");
        assert_eq!(decode("/my%20files/%C3%A9%zz%4"), "/my files/é%zz%4");
    }

    #[test]
    fn neighbours_are_of_the_same_kind() {
        for (path, expected) in [
            ("/up/x.sh?a=/b.c", "/up/NAME.sh"),
            ("/.git/HEAD", "/.git/NAME"),
            ("/.env", "/.NAME"),
            ("/.index.php.swp", "/.NAME.swp"),
            ("/cgi-bin/", "/NAME/"),
        ] {
            assert_eq!(neighbour(path, "NAME"), expected, "{path}");
        }
    }

    #[tokio::test]
    async fn a_site_cannot_fill_the_memory() {
        let mock = serve(|_, _, _| page(&"x ".repeat(512 * 1024))).await;
        let pages = Site::new(&mock.target, false).fetch((0..80).map(|i| format!("/{i}"))).await;
        let kept: usize = pages.iter().map(|page| page.res.body.capacity()).sum();
        assert_eq!(pages.len(), 80);
        assert!(kept < MAX_TOTAL + (PARALLEL + 4) * 1024 * 1024, "{kept}");
    }

    #[tokio::test]
    async fn friendly_not_found_pages_are_recognised() {
        let mock = serve(|_, _, path| match path {
            "/admin" => page("<title>Admin</title> user password sign in please"),
            _ => page(&format!("<title>Oops</title> we could not find {path} token {}", random_name())),
        })
        .await;
        let mut site = Site::new(&mock.target, false);
        assert_eq!(site.learn_missing("php").await.len(), 4);
        assert!(site.is_real(&site.open("/admin").await.unwrap()));
        assert!(!site.is_real(&site.open("/backup").await.unwrap()));
    }

    #[tokio::test]
    async fn random_answers_prove_nothing() {
        let words = || (0..30).map(|_| random_name()).collect::<Vec<_>>().join(" ");
        let mock = serve(move |_, _, _| page(&words())).await;
        let mut site = Site::new(&mock.target, false);
        site.learn_missing("php").await;
        assert!(!site.is_real(&site.open("/admin").await.unwrap()));
    }

    #[tokio::test]
    async fn redirects_are_followed_but_loops_end() {
        let mock = serve(|_, _, path| match path {
            "/admin" => (301, "Location: /admin/\r\n".into(), vec![]),
            "/admin/" => page("in"),
            "/loop" => (302, "Location: /loop2\r\n".into(), vec![]),
            "/loop2" => (302, "Location: /loop\r\n".into(), vec![]),
            "/away" => (302, "Location: https://elsewhere.htb/\r\n".into(), vec![]),
            _ => missing(),
        })
        .await;
        let site = Site::new(&mock.target, false);
        let page = site.open("/admin").await.unwrap();
        assert_eq!((page.asked.as_str(), page.path.as_str(), page.res.status), ("/admin", "/admin/", 200));
        assert_eq!(site.open("/loop").await.unwrap().res.status, 302);
        assert_eq!(site.open("/away").await.unwrap().res.status, 302);
    }

    #[tokio::test]
    async fn the_usual_redirect_is_not_followed_every_time() {
        let mock = serve(|_, _, path| match path {
            "/admin" => (302, "Location: /admin/login\r\n".into(), vec![]),
            "/login?next=/" | "/admin/login" => page("<title>Sign in</title>"),
            _ => (302, "Location: /login?next=/\r\n".into(), vec![]),
        })
        .await;
        let mut site = Site::new(&mock.target, false);
        site.learn_missing("php").await;
        let left = site.left();
        assert_eq!(site.open("/backup").await.unwrap().res.status, 302);
        assert_eq!(site.left(), left - 1);
        assert_eq!(site.open("/admin").await.unwrap().path, "/admin/login");
    }

    #[tokio::test]
    async fn the_budget_is_never_exceeded() {
        let mock = serve(|_, _, _| missing()).await;
        let site = Site::new(&mock.target, false);
        let got = site.fetch((0..MAX_REQUESTS + 50).map(|i| format!("/{i}"))).await;
        assert_eq!((got.len(), site.left()), (MAX_REQUESTS, 0));
        assert_eq!(got[7].path, "/7", "answers keep their order");
        assert_eq!(mock.requests.load(Relaxed), MAX_REQUESTS);
    }

    #[tokio::test]
    async fn a_firewall_that_cuts_the_line_is_not_the_end() {
        let mock = serve(|_, _, path| match path.starts_with("/.") {
            true => (0, String::new(), vec![]),
            false => page("hello"),
        })
        .await;
        let site = Site::new(&mock.target, false);
        let paths = (0..50).map(|i| format!("/.{i}")).chain(["/admin".to_string()]);
        assert_eq!(site.fetch(paths).await.len(), 1);
        assert!(!site.is_gone().await);
        assert!(site.sent().len() < 80, "{:?}", site.sent());
        // No request is left to find out, so there is nothing to say.
        site.fetch((0..MAX_REQUESTS).map(|i| format!("/.x{i}"))).await;
        assert_eq!((site.left(), site.is_gone().await), (0, false));
    }

    #[tokio::test]
    async fn a_dead_server_is_left_alone() {
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let site = Site::new(&Target::new(closed.ip(), closed.port(), Duration::from_secs(1)), false);
        assert!(site.fetch((0..100).map(|i| format!("/{i}"))).await.is_empty());
        assert!(site.sent().len() <= MAX_FAILURES + PARALLEL, "{:?}", site.sent());
        assert!(site.is_gone().await);
    }
}
