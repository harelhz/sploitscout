# A practice target

`lab.rs` is a fake vulnerable machine for trying sploitscout without a real target. It imitates more than thirty old
services, from vsftpd 2.3.4 to Grafana 8.3.0, closely enough that nmap names the same products and versions.

It is only an imitation. The answers are canned, nothing it receives is executed or saved, and no exploit works on it.

## The quick way

```bash
cargo run --example lab         # prints what runs where, Ctrl-C stops it
sploitscout 127.0.0.1           # in another terminal
```

Low port numbers need root rights, so every service sits 20000 higher: FTP is on 20021 instead of 21. Use `--offset`
if one of these ports is taken.

## The realistic way (Linux)

This puts the lab on the standard ports, inside a private network of its own. It needs no root rights, and no other
program or computer can reach it. UDP services such as SNMP are only found this way, because scanners look for them on
their standard ports. Some systems do not allow `unshare`; use the quick way there.

```bash
cargo build --example lab
unshare -Urn                    # a shell in an empty network
ip link set lo up
target/debug/examples/lab --offset 0 &
sploitscout 127.0.0.1           # there is no internet in here
kill %1; exit
```

## Good to know

- Keep it on 127.0.0.1. `--bind` can offer it to a whole network, where others will take it for a real vulnerable
  machine.
- Port 80 has a second website, for the name admin.demo.lab:
  `curl -H 'Host: admin.demo.lab' http://127.0.0.1:20080/`
- Some ports are awkward on purpose. 9001 never speaks, 9002 hangs up, 9003 sends endless garbage, 9004 is a home-made
  service that no scanner knows, 9443 goes silent after the TLS handshake, and 8081 says yes to every path.
- Tests can start it on free ports: see `tests/lab.rs`.
