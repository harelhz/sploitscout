//! Which ports to scan, and in which order.

/// Ports worth trying first, roughly by how often they matter in practice.
const FIRST: [u16; 48] = [
    80, 443, 22, 445, 21, 135, 139, 3389, 8080, 53, 25, 110, 111, 143, 23, 88, 389, 5985, 3306, 1433, 2049,
    8443, 8000, 5432, 6379, 993, 995, 587, 636, 3268, 464, 593, 3000, 5000, 8888, 9090, 10000, 27017, 5900,
    9200, 8009, 873, 1521, 2222, 9389, 47001, 49664, 49152,
];

/// Other well-known ports above 1024.
const KNOWN_HIGH: [u16; 261] = [
    1080, 1090, 1098, 1099, 1100, 1194, 1234, 1311, 1337, 1352, 1434, 1500, 1501, 1522, 1524, 1701, 1720,
    1723, 1812, 1883, 1900, 1935, 2000, 2001, 2082, 2083, 2086, 2087, 2095, 2096, 2100, 2121, 2181, 2200,
    2323, 2375, 2376, 2377, 2379, 2380, 2480, 2525, 3001, 3002, 3003, 3050, 3128, 3260, 3269, 3299, 3300,
    3310, 3333, 3388, 3632, 3690, 3780, 4000, 4001, 4040, 4242, 4369, 4443, 4444, 4445, 4505, 4506, 4567,
    4646, 4711, 4786, 4840, 4848, 4899, 4949, 5001, 5002, 5003, 5005, 5038, 5040, 5044, 5050, 5060, 5061,
    5080, 5151, 5222, 5269, 5280, 5353, 5357, 5433, 5500, 5555, 5601, 5666, 5671, 5672, 5800, 5801, 5901,
    5902, 5903, 5938, 5984, 5986, 6000, 6001, 6066, 6080, 6443, 6556, 6566, 6660, 6666, 6667, 6668, 6697,
    7000, 7001, 7002, 7070, 7071, 7077, 7443, 7474, 7547, 7680, 7681, 7687, 7777, 7778, 7990, 8001, 8002,
    8003, 8005, 8006, 8008, 8010, 8020, 8030, 8040, 8042, 8060, 8065, 8069, 8081, 8082, 8083, 8084, 8085,
    8086, 8087, 8088, 8089, 8090, 8091, 8096, 8099, 8100, 8111, 8123, 8140, 8153, 8161, 8172, 8180, 8181,
    8191, 8200, 8222, 8280, 8291, 8300, 8333, 8400, 8444, 8500, 8529, 8530, 8531, 8545, 8554, 8585, 8649,
    8686, 8761, 8765, 8787, 8800, 8834, 8880, 8883, 8889, 8983, 9000, 9001, 9002, 9042, 9043, 9060, 9080,
    9091, 9092, 9100, 9160, 9229, 9255, 9300, 9418, 9443, 9595, 9600, 9876, 9998, 9999, 10001, 10050, 10051,
    10250, 10255, 10443, 11211, 11434, 12345, 13337, 15672, 16010, 16379, 18080, 20000, 22222, 25565, 27018,
    28017, 30021, 31337, 32400, 32768, 33060, 40000, 47808, 49153, 49154, 49155, 49156, 49157, 49665, 49666,
    49667, 49668, 49669, 50000, 50051, 50070, 55555, 61613, 61616, 65535,
];

/// The ports where nearly everything lives: 1-1024 and the well-known high ones.
pub fn common() -> Vec<u16> {
    in_order(&(1..=1024).chain(FIRST).chain(KNOWN_HIGH).collect::<Vec<_>>())
}

pub fn all() -> Vec<u16> {
    in_order(&(1..=u16::MAX).collect::<Vec<_>>())
}

/// Most promising ports first, no duplicates.
fn in_order(ports: &[u16]) -> Vec<u16> {
    let mut wanted = vec![false; 65536];
    ports.iter().for_each(|p| wanted[usize::from(*p)] = true);
    let mut out = Vec::with_capacity(ports.len());
    for port in FIRST.into_iter().chain(KNOWN_HIGH).chain(1..=u16::MAX) {
        if std::mem::take(&mut wanted[usize::from(port)]) {
            out.push(port);
        }
    }
    out
}

/// Read "80", "22,80,8000-8100" or "-" (everything).
pub fn parse(text: &str) -> Result<Vec<u16>, String> {
    let mut out = Vec::new();
    for part in text.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let bad = || format!("\"{part}\" is not a port (try 80, 22,80 or 1-1000)");
        let (from, to) = part.split_once('-').unwrap_or((part, part));
        let number = |s: &str, default: u16| match s.trim() {
            "" if part.contains('-') => Ok(default),
            s => s.parse::<u16>().map_err(|_| bad()),
        };
        let (from, to) = (number(from, 1)?, number(to, u16::MAX)?);
        if from == 0 || from > to {
            return Err(bad());
        }
        out.extend(from..=to);
    }
    if out.is_empty() { Err("no ports given".into()) } else { Ok(in_order(&out)) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_lists() {
        assert_eq!(all().len(), 65535);
        assert_eq!(all()[..4], [80, 443, 22, 445]);
        assert!((1200..1400).contains(&common().len()), "{}", common().len());
        assert!(common().contains(&1524), "old practice machines have a root shell there");
        assert_eq!(parse("8000-8002, 22,80,22").unwrap(), [80, 22, 8000, 8001, 8002]);
        assert_eq!(parse("-").unwrap().len(), 65535);
        assert_eq!(parse("65000-").unwrap().len(), 536);
        for bad in ["", "0", "70000", "http", "10-5", "-0"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
