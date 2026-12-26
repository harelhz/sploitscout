//! AJP (port 8009), a side door into Tomcat meant only for the web server in front of it.
//!
//! All we send is CPing, the protocol's own "are you there?".

use super::dialog::{Wire, converse};
use crate::model::{Port, Software};
use crate::net::Target;

const CPING: &[u8] = b"\x12\x34\0\x01\x0a";
const CPONG: &[u8] = b"AB\0\x01\x09";

pub async fn check(target: &Target, port: &mut Port) {
    converse(target, talk(target, port)).await;
}

async fn talk(target: &Target, port: &mut Port) -> Option<()> {
    let mut wire = Wire::open(target, port.tls).await?;
    wire.send(CPING).await?;
    if wire.read(CPONG.len()).await? == CPONG {
        port.add_software(Software::new("Apache Jserv", "", "ajp"));
        port.hot("ajp", "answers anyone. Tomcats from before 2020 give away their files here (Ghostcat)");
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::dialog::mock::{Reply, learn, serve, torment};

    #[tokio::test]
    async fn an_answer_is_worth_a_note() {
        let server: Reply = |request| if request == CPING { CPONG.to_vec() } else { vec![] };
        let port = learn(&serve(b"", server).await, check).await;
        assert!(port.notes[0].hot && port.notes[0].text.contains("Ghostcat"));
        assert!(port.issues.is_empty(), "the bug itself was not tested");
        torment(b"", server, check).await;
    }
}
