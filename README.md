# pwnradar

**One command. Every open port, what runs on it, and the best way in.**

```bash
pwnradar 10.10.10.3
```

![pwnradar scanning a practice machine](docs/demo.svg)

pwnradar scans all 65,535 TCP ports, asks every service what it is, and searches Exploit-DB, Metasploit and GitHub
for exploits that fit. You get one list, best first: the exact name of the exploit, why it fits, and the command to use
it.

It is a single program that needs no root rights. It uses the exploit lists of Metasploit and Exploit-DB if they are
installed, as on Kali, and downloads them with one command if not. If nmap is installed, it recognises even more
services.

> **[!]** Only scan machines you own or are allowed to test. pwnradar looks, it does not attack: it never runs an
> exploit and never guesses a password.

## Why it is different

**It leaves out what is already fixed.** pwnradar reads the version numbers in the titles and descriptions of all
exploits and checks if yours is among them:

| The exploit says | Your version is `5.12.5` |
|---|---|
| `5.12.5` | the exact version |
| `< 5.13`, `5.12.0 < 5.12.9`, `5.12.6 and earlier` | in the affected range |
| `5.12.x`, `5.12` | the same release line |
| `5.12.3` | slightly older, maybe fixed since |
| `< 5.10`, `4.2.1` | not affected, so you never see it |

searchsploit reads such ranges too, but it counts the fixed version as affected. We took 100 random Exploit-DB titles
of the form "Product < version" and looked up both sides of the fix:

| Found out of 100 | pwnradar | `searchsploit` |
|---|---|---|
| the last vulnerable version | 84, or 99 with `--all` | 97 |
| the fixed version, where none should show up | **1** | 100 |

Without `--all`, attacks on visitors of a site (XSS and CSRF) are hidden, and that is most of the difference in the first
row.

**It asks instead of guessing.** Is Redis open to everyone? Which folders does NFS share? Does Windows still have
MS17-010? pwnradar asks the service and tells you what it said: `confirmed by asking the service`.

**It follows names.** A redirect to `git.demo.lab`, a name in a certificate, a leaked DNS list: such names often lead to
more web sites on the same machine, and pwnradar looks at those too.

**It is fast.** The time for all 65,535 ports, with versions. The exploits are already included on our side:

| | pwnradar | `nmap -sV -p- -T4` |
|---|---|---|
| 6 ordinary services: SSH, DNS, FTP, web | **4 s** | 6 s |
| 16 real programs, a few of them silent or unusual | **5 s** | 158 s |
| the practice machine below, 30 services | **7 s** | 178 s |
| the same machine through a VPN (40 ms) | **13 s** | 192 s |

nmap loses its time on ports that stay silent or speak something it does not know. It could not name 5 of the 16
real programs (Node.js, Chrome, OpenVPN, gdbserver). pwnradar recognised all of them.

## Install

Download the program. It runs on any Linux and needs nothing else (for ARM computers, write `aarch64` instead of
`x86_64`):

```bash
curl -L https://github.com/harelhz/pwnradar/releases/latest/download/pwnradar-linux-x86_64.tar.gz | tar xz
sudo mv pwnradar /usr/local/bin/
```

Or build it yourself with [Rust](https://rustup.rs) 1.88 or newer, a C compiler, make and Perl:

```bash
cargo install --git https://github.com/harelhz/pwnradar
```

Then download the exploit lists once. Skip this if Metasploit and Exploit-DB are installed, as on Kali:

```bash
pwnradar --update
```

### Or: clone it and use an alias

```bash
git clone https://github.com/harelhz/pwnradar ~/tools/pwnradar
echo "alias pwnradar='~/tools/pwnradar/pwnradar'" >> ~/.bashrc    # on Kali: ~/.zshrc
```

Open a new terminal. The program builds itself the first time you run it, and again after a `git pull`, so this way
needs Rust as well.

## Use

```bash
pwnradar 10.10.10.3                  # one machine
pwnradar 10.10.10.0/24               # a network
pwnradar targets.txt                 # every machine in a list, one per line
pwnradar 10.10.10.3 -o report.md     # save the results as well (.md, .json or .txt)
pwnradar report.json --all           # look at saved results again, without scanning
pwnradar "vsftpd 2.3.4"              # look up one product, without scanning
pwnradar CVE-2021-41773              # look up one CVE number
pwnradar old-scan.xml                # rank the results of an earlier nmap scan
```

| Option | What it does |
|---|---|
| `-p, --ports 80,443` | scan only these ports. The default is all of them, or about 1,300 common ones if there are more than 16 machines |
| `-a, --all` | show every match, even the unlikely ones |
| `-o, --output FILE` | save the results: `.json`, `.md` or `.txt` |
| `--json` | print JSON, for scripts |
| `--offline` | do not search GitHub: talk to nothing but the target |
| `--gentle` | go slowly, for fragile machines and bad connections |
| `--lhost IP` | your own IP, for reverse shells. Normally it is found for you |
| `--update` | download fresh Exploit-DB and Metasploit lists |

Press `Ctrl-C` once to stop early and see what was found so far, and twice to quit at once. For scripts: the exit code
is 0 if something was found, 1 if not, and 2 if the command was wrong or the results could not be saved.

## Read the results

Every way in has a score from 0 to 100. It means "look here first", not "this will work".

| Score | Meaning |
|---|---|
| 80 and up | start here: the service itself confirmed it, or a good exploit fits your version |
| 60 to 79 | worth a try |
| 35 to 59 | less likely, for example because the version is unknown |
| below 35 | a long shot, hidden unless you use `--all` |

```text
  2    97   vsftpd 2.3.4 backdoor                                                      port 21
            For a few days in 2011 the official download had a hidden backdoor. A user name
            that ends in ":)" opens a root shell on port 6200.
            exact version (2.3.4) · CVE-2011-2523 · metasploit (excellent) · exploit-db ×2
            (verified)
```

The last lines say **why** it is there, such as `exact version (2.3.4)`, `in affected range (before 2.3.3)` or
`confirmed by asking the service`, and where to find the exploit. `excellent` is Metasploit's own grade for how reliable
it is, and `verified` means that Exploit-DB has tested it. Exploits for another system, crashes that only stop the
service, and famous names that almost never work in practice are pushed down.

There can be three more parts. **NAMES** are other names of the machine: add them to your `/etc/hosts` first, because
some web sites need them. **NEXT** is what to try by hand. **LATER** lists exploits for when you already have a shell.

## What it asks

| | What pwnradar finds out |
|---|---|
| **Web** | products and versions, files left behind (`.git`, `.env`, backups, keys), admin pages and open consoles, WordPress plugins, themes and users, other sites on the same machine |
| **Windows** | version, name and domain, shared folders, user names, Guest access, MS17-010, signing, LDAP, RDP, Kerberos |
| **Files** | anonymous FTP, NFS, rsync, TFTP, Subversion |
| **Databases** | Redis, MongoDB, PostgreSQL, Memcached, Elasticsearch and CouchDB without a password. MySQL and SQL Server: the exact version |
| **Remote control** | VNC, X11, Telnet, Android and command shells without a password |
| **Debug ports** | Java (JMX, RMI, JDWP), Node.js, Chrome, gdbserver, Python consoles, Ruby DRb, QEMU |
| **Names** | DNS zone transfers, certificates, redirects, NetBIOS |
| **More** | SNMP, SMTP user names, Docker, Kubernetes, etcd, Consul, RabbitMQ, MQTT, ZooKeeper, IRC, OpenVPN |

For everything else it uses nmap's own collection of about 12,000 service signatures if nmap is installed, and a small
collection of its own if not.

## Good to know

- **It is not quiet.** Whoever watches the network will notice a scan of all ports.
- **It tries only doors that need no secret**, such as anonymous FTP, the SNMP password `public`, or Windows shares
  without a name or as Guest.
- **It sends nothing about your target to anyone.** Only product names and CVE numbers go to GitHub, and nothing at all
  with `--offline`.
- **Exploits from GitHub can be fake or contain malware.** Read them before you run them.
- **nmap is still the better tool** for guessing the operating system, for stealth scans and for its hundreds of scripts.
  Save its results with `-oX scan.xml`, and pwnradar ranks them.
- **Windows is the least tested part.** The checks for SMB, RDP, Kerberos and RPC have met Linux programs that speak the
  same language, but no real Windows machine yet. If something looks wrong, please open an issue.

## Similar tools

- **[searchsploit](https://www.exploit-db.com/searchsploit)** searches Exploit-DB on your computer. It shows everything,
  and it can copy an exploit to your folder. It does not scan or rank.
- **[SploitScan](https://github.com/xaitax/SploitScan)** starts from a CVE number and tells you how dangerous it is, with
  CVSS, EPSS and the list of bugs known to be used in attacks. It does not scan.
- **[Legion](https://www.kali.org/tools/legion/)** runs nmap and many other tools for you in a window.
- **pwnradar** starts from an address, and gives you one ranked list in the terminal.

## Practice

The repository contains a fake, very vulnerable machine for your own computer. It only answers questions, so it is safe:

```bash
git clone https://github.com/harelhz/pwnradar && cd pwnradar
cargo run --release --example lab       # leave it running
pwnradar 127.0.0.1                   # in a second terminal
```

[examples/README.md](examples/README.md) tells more about it.

## Credits

[Exploit-DB](https://www.exploit-db.com), [Metasploit](https://www.metasploit.com) and
[PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub) for the exploits, and [nmap](https://nmap.org) for
its service signatures. pwnradar reads those from your own nmap and does not include them, because they have
[their own licence](https://nmap.org/npsl/).

Until version 2.0.0 this tool was called sploitscout.

[MIT](LICENSE)
