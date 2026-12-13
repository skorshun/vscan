# vscan test lab

A set of real services in Docker to test vscan against, safely and legally.
All ports are bound to `127.0.0.1` only.

## Start and stop

```sh
docker compose -f lab/docker-compose.yml up -d     # start
docker compose -f lab/docker-compose.yml ps        # status
docker compose -f lab/docker-compose.yml down      # stop and remove
```

## Services

| Port  | Service | Talks first? | What to expect from `-b` |
|-------|---------|--------------|--------------------------|
| 1025  | SMTP (Mailpit) | yes | `220 ... ESMTP Mailpit` |
| 2121  | FTP (vsftpd) | yes | `220 Welcome Alpine ftp server ...` (generic `ftp`, see below) |
| 2222  | SSH (OpenSSH) | yes | `SSH-2.0-OpenSSH_...` |
| 8025  | HTTP (Mailpit web UI) | no | HTTP status line |
| 8080  | HTTP (nginx) | no | HTTP status line |
| 8081  | HTTP (Apache httpd) | no | HTTP status line |
| 13306 | MariaDB | yes | binary greeting with the server version |
| 16379 | Redis | no | error reply to the HTTP probe |

The FTP image runs vsftpd 3.0.5 but replaces its default `220 (vsFTPd 3.0.5)`
greeting with its own `ftpd_banner`. The banner no longer names the product, so
only the generic FTP rule matches: a real-world example of why banner
fingerprinting cannot see through a customized greeting.

## Scan the lab

```sh
build/vscan -b -p 1025,2121,2222,8025,8080,8081,13306,16379 localhost
```
