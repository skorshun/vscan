# vscan

An educational network security scanner written in C.

The goal of the project is to learn network programming step by step: TCP sockets,
timeouts, multithreading, protocol parsing, service fingerprinting and, later,
raw packets and OS detection.

> **Legal notice.** Scan only hosts you own or have explicit permission to test.
> Good targets for experiments: `localhost`, your own VMs/containers and
> `scanme.nmap.org` (the Nmap project allows scanning it).

## Current features (v0.3.0)

- TCP connect scan of a single host (no root privileges required)
- Multithreaded scanning with a built-in thread pool (`-j`)
- Banner grabbing from open ports (`-b`), safe for any binary data
- Hostnames, IPv4 and IPv6 addresses
- Flexible port lists: `22`, `1-1024`, `22,80,443,8000-8100`
- Per-port connect timeout
- Port states: `open`, `closed`, `filtered`
- Service name hints from the system services database (`/etc/services`)

## Requirements

- macOS or Linux
- A C11 compiler (`clang` or `gcc`)
- `make`

## Build

```sh
make                  # release build -> build/vscan
make test             # run unit tests
make SANITIZE=1       # debug build with sanitizers (ASan+UBSan on Linux, UBSan on macOS)
make clean            # remove build/
```

When switching between normal and `SANITIZE=1` builds, run `make clean` first.

On macOS, AddressSanitizer is disabled because Apple's runtime hangs on recent
macOS versions (ThreadSanitizer is broken there as well). Check for memory leaks
with the built-in tool instead:

```sh
leaks --atExit -- build/vscan -p 1-100 localhost
```

## Usage

```
build/vscan [options] <target>
```

`<target>` is a hostname or an IP address (IPv4 or IPv6). If a hostname resolves
to both IPv4 and IPv6, IPv4 is used.

### Options

| Option | Argument | Default | Description |
|--------|----------|---------|-------------|
| `-p`, `--ports` | `<spec>` | `1-1024` | Ports to scan (see syntax below) |
| `-T`, `--timeout` | `<ms>` | `500` | Connect timeout per port in milliseconds (1–60000) |
| `-j`, `--threads` | `<n>` | `100` | Number of ports probed in parallel (1–2000) |
| `-b`, `--banners` | — | off | Read banners from open ports (see below) |
| `--banner-timeout` | `<ms>` | `1000` | How long each banner probe waits for an answer (1–60000), used with `-b` |
| `-v`, `--verbose` | — | off | Print debug output (state of every port) to stderr |
| `-h`, `--help` | — | — | Show help and exit |
| `-V`, `--version` | — | — | Show version and exit |

### Port specification syntax

| Spec | Meaning |
|------|---------|
| `80` | a single port |
| `1-1024` | an inclusive range |
| `22,80,443` | a list |
| `22,80,8000-8100` | a list mixing ports and ranges |

Duplicates are removed and ports are scanned in ascending order.
Valid ports are 1–65535.

### Examples

```sh
# Scan the default range (1-1024) on localhost
build/vscan localhost

# Scan specific ports
build/vscan -p 22,80,443 scanme.nmap.org

# Scan all ports with a shorter timeout and 500 threads
build/vscan -p 1-65535 -T 200 -j 500 192.168.1.10

# Gentle scan: one port at a time
build/vscan -j 1 -p 1-100 192.168.1.10

# Read banners, give slow services 3 seconds per probe
build/vscan -b --banner-timeout 3000 -p 21,22,25,80 192.168.1.10

# Debug output
build/vscan -v -p 20-25 127.0.0.1
```

### Example output

```
[*] Scanning localhost (127.0.0.1): 1025 port(s), 100 thread(s), timeout 500 ms

Scan report for localhost (127.0.0.1)
PORT         STATE      SERVICE
22/tcp       open       ssh
8080/tcp     open       http-alt

2 open, 1023 closed, 0 filtered. Scanned 1025 ports in 0.03 s.
```

Diagnostic messages (`[*]`, `[ERROR]`, `[DEBUG]`) go to **stderr**, the report goes to
**stdout**, so `build/vscan host > report.txt` saves only the report.

### Port states

| State | Meaning |
|-------|---------|
| `open` | TCP handshake completed: a service is listening |
| `closed` | The host answered with RST: reachable, but nothing is listening |
| `filtered` | No answer within the timeout or the host/network is unreachable — usually a firewall |
| `error` | A local error (e.g. too many open files) |

### Banner grabbing

With `-b`, vscan keeps the connection to every open port and tries to make the
service say something. Probes are sent one after another on the same connection:

| Probe | Sends | Works for |
|-------|-------|-----------|
| `null` | nothing, just listens | server-first protocols: SSH, FTP, SMTP, POP3, MySQL... |
| `http` | `HEAD / HTTP/1.0` | client-first protocols: HTTP and anything that replies to unknown input |

Each probe waits up to `--banner-timeout`, so a silent open port costs about
twice that. Banners are untrusted data: control characters and binary bytes are
shown as escapes (`\r`, `\n`, `\x1b`...), so a malicious service cannot mess with
your terminal. The report shows the first line of text banners and the beginning
of binary ones, cut to 60 characters.

```
PORT         STATE      SERVICE          BANNER
2222/tcp     open       rockwell-csp2    SSH-2.0-OpenSSH_10.3
8080/tcp     open       http-alt         HTTP/1.1 200 OK
13306/tcp    open       unknown          [\x00\x00\x00\n11.8.10-MariaDB-ubu2404\x00\x04\x00\x00...
16379/tcp    open       unknown          -ERR unknown command 'HEAD', with args beginning with: '/...
```

Banner grabbing sends data to the services, so it is more visible to the target
than a plain port scan; that is why it is off by default.

### Performance and threads

Every `filtered` port costs a full timeout, so the scan time is roughly:

```
time ≈ (filtered ports / threads) × timeout
```

For example, 1000 filtered ports with `-T 300`: about 5 minutes with `-j 1`,
about 3 seconds with the default `-j 100`.

Each thread keeps at most one socket open. vscan raises the process limit of open
files (`ulimit -n`) automatically when possible; if the hard limit is too low,
it uses fewer threads and prints a warning. Very high thread counts can overload
your router or trigger the target's intrusion detection — be reasonable.

## Test lab

`lab/` contains a Docker Compose setup with real services (nginx, Apache, OpenSSH,
FTP, SMTP, Redis, MariaDB) bound to `127.0.0.1`. See [lab/README.md](lab/README.md).

```sh
docker compose -f lab/docker-compose.yml up -d
build/vscan -b -p 1025,2121,2222,8025,8080,8081,13306,16379 localhost
```

## Project layout

```
src/
├── main.c           entry point, wires modules together
├── cli/             command-line parsing
├── core/            thread pool
├── net/             sockets, address resolution, port list parsing
├── scan/            scan techniques and result structures
├── service/         banner grabbing and probes
├── report/          output formatting
└── util/            logging, time, system limits, text escaping
tests/               unit tests
lab/                 Docker test lab
```

## Roadmap

- [x] Project skeleton, CLI, single-threaded TCP connect scan
- [x] Thread pool for parallel scanning
- [x] Banner grabbing and service probes
- [ ] JSON fingerprint databases (cJSON) + regex matching
- [ ] HTTP/HTTPS fingerprinting (server, frameworks, CDN/WAF)
- [ ] Version comparison and CVE lookup
- [ ] SYN scan and OS fingerprinting (libpcap)
- [ ] JSON report output
