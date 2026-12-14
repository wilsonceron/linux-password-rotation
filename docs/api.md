# Code reference


## `generate_password(length: int=20)`

Cryptographically secure password with one of each character class.


## class `Server`


## `read_servers(path: Path)`

Read the input CSV, validating every row before any connection.


## `write_servers(path: Path, servers: list[Server])`

Write the output CSV with owner-only permissions.


## `rotate_one(server: Server, connect, length: int=20, dry_run: bool=False)`

Rotate both accounts on one server; keep old passwords on failure.


## `_chpasswd(ssh, user: str, password: str)`

Send user:password to sudo chpasswd over stdin, never in the command line.


## `paramiko_connect(server: Server, known_hosts: Path | None=None)`

SSH connection verifying the host key against known_hosts.


## `main(argv: list[str] | None=None)`
