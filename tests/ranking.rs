//! An exam for the heart of the tool: 334 services with a known hole, and 126 that have none.
//!
//! `EXAM=1 cargo test --test ranking -- --nocapture` lists every case that is not perfect.
//! `EXAM=icecast …` shows the whole result list of the cases with that name.

use serde::Deserialize;
use sploitscout::exploit::commands::Toolbox;
use sploitscout::exploit::rank::{Online, WORTH_SHOWING, rank_host};
use sploitscout::exploit::sources::Databases;
use sploitscout::model::{Host, Lead, LeadKind, Port, Proto, Software};

#[derive(Deserialize)]
struct Exam {
    hits: Vec<Case>,
    quiet: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    service: String,
    os: Option<String>,
    software: Vec<(String, String)>,
    /// Any of these counts as the right answer.
    #[serde(default)]
    expect: Vec<String>,
}

impl Case {
    fn leads(&self, db: &Databases) -> Vec<Lead> {
        let mut port = Port::new(if self.service == "https" { 443 } else { 80 }, Proto::Tcp);
        port.tls = self.service == "https";
        port.service = self.service.replace("https", "http");
        let mut host = Host::new("10.10.10.3");
        for (product, version) in &self.software {
            let software = Software::new(product, version, "exam");
            if product == "Apache Jserv" {
                let ajp = Port { service: "ajp".into(), ..Port::new(8009, Proto::Tcp) };
                host.ports.push(Port { software: vec![software], ..ajp });
            } else {
                port.add_software(software);
            }
        }
        host.os = self.os.as_deref().map(|os| if os == "windows" { "Windows" } else { "Linux" }.into());
        host.ports.push(port);
        rank_host(&mut host, db, &Online::new(), &Toolbox::default());
        host.leads
    }

    fn accepts(&self, lead: &Lead) -> bool {
        let is = |id: &str| self.expect.iter().any(|e| e == id);
        lead.cves.iter().any(|c| is(c))
            || lead.sources.iter().any(|s| is(&s.id) || is(&format!("EDB-{}", s.id)))
    }
}

struct Marks {
    first: usize,
    top3: usize,
    shown: usize,
    /// Safe services with a finding that looks like a way in.
    false_alarms: usize,
}

fn sit(exam: &Exam, db: &Databases) -> Marks {
    let wish = std::env::var("EXAM").unwrap_or_default().to_lowercase();
    let line = |lead: &Lead| format!("{:>3}  {:<70.70}  {}", lead.score, lead.title, lead.why);
    let mut marks = Marks { first: 0, top3: 0, shown: 0, false_alarms: 0 };
    for (case, safe) in exam.hits.iter().map(|c| (c, false)).chain(exam.quiet.iter().map(|c| (c, true))) {
        let leads = case.leads(db);
        if wish.len() > 1 && case.name.to_lowercase().contains(&wish) {
            println!("\n{}  {:?}", case.name, case.software);
            for lead in leads.iter().take(400) {
                println!("  {} {}", if case.accepts(lead) { '*' } else { ' ' }, line(lead));
            }
        }
        // The report shows what needs a shell on the machine in a list of its own.
        let local = |lead: &Lead| lead.kind == LeadKind::Local;
        if safe {
            if let Some(alarm) = leads.iter().find(|l| !local(l)).filter(|l| l.score >= 60) {
                marks.false_alarms += 1;
                if wish == "1" {
                    println!("ALARM  {:<48.48} {}", case.name, line(alarm));
                }
            }
            continue;
        }
        let found = leads.iter().find(|l| case.accepts(l));
        let list: Vec<&Lead> = leads.iter().filter(|l| found.is_some_and(|f| local(f) == local(l))).collect();
        let place = list.iter().position(|l| case.accepts(l));
        marks.first += usize::from(place == Some(0));
        marks.top3 += usize::from(place.is_some_and(|p| p < 3));
        marks.shown += usize::from(place.is_some_and(|p| p < 8 && list[p].score >= WORTH_SHOWING));
        let hidden = found.is_some_and(|f| f.score < WORTH_SHOWING);
        if wish == "1" && (place != Some(0) || hidden) {
            let place = match place {
                Some(p) => format!("{:>4}{}", p + 1, if hidden { " hidden" } else { "" }),
                None => "none".into(),
            };
            println!("{place}   {:<48.48} {}", case.name, list.first().map(|l| line(l)).unwrap_or_default());
        }
    }
    println!(
        "{} hits: first {}, top three {}, shown {}. {} safe services: {} false alarms.",
        exam.hits.len(),
        marks.first,
        marks.top3,
        marks.shown,
        exam.quiet.len(),
        marks.false_alarms
    );
    marks
}

#[test]
fn the_right_exploit_comes_first() {
    let exam: Exam = serde_json::from_str(include_str!("data/ranking.json")).unwrap();
    let alone = sit(&exam, &Databases::default());
    assert!(alone.first >= 180 && alone.false_alarms == 0, "without any exploit database");

    let db = Databases::load();
    if db.edb.is_empty() || db.msf.is_empty() {
        return println!("Exploit-DB and Metasploit are not both installed, so that half is skipped.");
    }
    let marks = sit(&exam, &db);
    // The databases of every computer are a little different, so leave some room.
    assert!(marks.first >= 305 && marks.top3 >= 315 && marks.shown >= 312, "with the databases");
    assert!(marks.false_alarms <= 3, "with the databases");
}
