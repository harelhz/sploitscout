//! `--update`: fetch fresh exploit databases, for computers without Exploit-DB or Metasploit.

use crate::exploit::sources::data_dir;
use crate::web::http::Request;
use std::fs::File;
use std::io::{self, Write};
use std::path::Path;
use std::time::Duration;

/// Both files are many megabytes. Anything smaller is an error page.
const SMALLEST: usize = 1 << 20;

const CUT_OFF: &str = "the download stopped halfway, please try again";

struct Download {
    what: &'static str,
    host: &'static str,
    path: &'static str,
    file: &'static str,
    /// How a good file starts, so that an error page never replaces a database.
    starts: &'static str,
    /// How it ends, so that half a file does not either.
    ends: &'static str,
}

const DOWNLOADS: [Download; 2] = [
    Download {
        what: "Exploit-DB index",
        host: "gitlab.com",
        path: "/exploit-database/exploitdb/-/raw/main/files_exploits.csv",
        file: "files_exploits.csv",
        starts: "id,file,description",
        ends: "\n",
    },
    Download {
        what: "Metasploit module list",
        host: "raw.githubusercontent.com",
        path: "/rapid7/metasploit-framework/master/db/modules_metadata_base.json",
        file: "modules_metadata_base.json",
        starts: "{",
        ends: "}",
    },
];

/// Download both databases side by side. Returns false if any of them failed.
pub async fn run() -> bool {
    let dir = data_dir();
    if let Err(e) = std::fs::create_dir_all(&dir) {
        eprintln!("  Cannot create {}: {e}", dir.display());
        return false;
    }
    println!("  Downloading fresh exploit lists...");
    let results = tokio::join!(fetch(&DOWNLOADS[0], &dir), fetch(&DOWNLOADS[1], &dir));
    for (d, result) in DOWNLOADS.iter().zip([&results.0, &results.1]) {
        match result {
            Ok(size) => println!("  {}: {:.1} MB", d.what, *size as f64 / 1e6),
            Err(e) => println!("  {} failed: {e}", d.what),
        }
    }
    let good = results.0.is_ok() && results.1.is_ok();
    if good {
        println!("  Saved in {}", dir.display());
    }
    good
}

/// Fetch one database and put it in place. Returns its size.
async fn fetch(d: &Download, dir: &Path) -> Result<usize, String> {
    let request = Request::get(d.path);
    let answer = request.send_public(d.host, 443, Duration::from_secs(120), 100 << 20).await;
    let answer = answer.map_err(|e| format!("{}: {e}", d.host))?;
    if answer.status != 200 {
        return Err(format!("{} answered with status {}", d.host, answer.status));
    }
    let promised = answer.header("content-length").and_then(|n| n.parse().ok()).unwrap_or(0);
    if answer.body.len() < promised {
        return Err(CUT_OFF.into());
    }
    save(d, dir, &answer.body)
}

/// Written next to the old file and then swapped, so a bad or interrupted download breaks nothing.
fn save(d: &Download, dir: &Path, body: &[u8]) -> Result<usize, String> {
    if !body.starts_with(d.starts.as_bytes()) || body.len() < SMALLEST {
        return Err(format!("{} sent something else", d.host));
    }
    if !body.ends_with(d.ends.as_bytes()) && !body.trim_ascii_end().ends_with(d.ends.as_bytes()) {
        return Err(CUT_OFF.into());
    }
    let temp = dir.join(format!("{}.new", d.file));
    let swap = || -> io::Result<()> {
        let mut file = File::create(&temp)?;
        file.write_all(body)?;
        // Without this, a power cut could leave an empty file under the right name.
        file.sync_all()?;
        std::fs::rename(&temp, dir.join(d.file))
    };
    swap().map_err(|e| e.to_string())?;
    Ok(body.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_real_database_replaces_the_old_one() {
        let dir = std::env::temp_dir().join(format!("sploitscout-update-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (d, file) = (&DOWNLOADS[0], dir.join(DOWNLOADS[0].file));
        std::fs::write(&file, "old").unwrap();
        for bad in [&b""[..], b"<html>Sign in</html>", b"id,file,description"] {
            assert!(save(d, &dir, bad).is_err());
        }
        assert_eq!(std::fs::read(&file).unwrap(), b"old");
        // Half a list looks fine until its end.
        let mut good = d.starts.as_bytes().to_vec();
        good.resize(SMALLEST, b'x');
        assert_eq!(save(d, &dir, &good), Err(CUT_OFF.into()));
        assert_eq!(std::fs::read(&file).unwrap(), b"old");
        good.push(b'\n');
        assert_eq!(save(d, &dir, &good), Ok(SMALLEST + 1));
        assert_eq!(std::fs::read(&file).unwrap(), good);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Reads only the first lines of each file. Run with: cargo test -- --ignored
    #[tokio::test]
    #[ignore = "needs the internet"]
    async fn the_addresses_still_work() {
        for d in &DOWNLOADS {
            let start =
                Request::get(d.path).send_public(d.host, 443, Duration::from_secs(20), 4096).await.unwrap();
            assert_eq!(start.status, 200, "{}", d.what);
            assert!(start.body.starts_with(d.starts.as_bytes()), "{}", d.what);
        }
    }
}
