#!/usr/bin/env python3
"""Rotate local account passwords on Linux servers over SSH.

Input CSV columns: name,host,port,admin_user,admin_password,root_user,root_password
Output CSV has the same columns with the new passwords. A server that
fails keeps its previous passwords in the output, so state is never lost.
Staff normally log in with SSH keys; these passwords are the fallback.
"""
from __future__ import annotations

import argparse
import csv
import os
import secrets
import string
import sys
from dataclasses import dataclass
from pathlib import Path

PUNCTUATION = "!#$%&*"
FIELDS = ["name", "host", "port", "admin_user", "admin_password",
          "root_user", "root_password"]


def generate_password(length: int = 20) -> str:
    """Cryptographically secure password with one of each character class."""
    if length < 12:
        raise ValueError("password length must be at least 12")
    alphabet = string.ascii_letters + string.digits + PUNCTUATION
    chars = [secrets.choice(string.ascii_lowercase),
             secrets.choice(string.ascii_uppercase),
             secrets.choice(string.digits),
             secrets.choice(PUNCTUATION)]
    chars += [secrets.choice(alphabet) for _ in range(length - 4)]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


@dataclass
class Server:
    name: str
    host: str
    port: int
    admin_user: str
    admin_password: str
    root_user: str
    root_password: str


def _fernet():
    """Fernet cipher from ROTATION_KEY, for encrypted CSV files."""
    import os as _os
    from cryptography.fernet import Fernet
    key = _os.environ.get("ROTATION_KEY")
    if not key:
        raise RuntimeError("set ROTATION_KEY to use encrypted CSV files")
    return Fernet(key.encode())


def read_servers(path: Path) -> list[Server]:
    """Read the input CSV (or .csv.enc), validating before connecting."""
    servers = []
    if path.suffix == ".enc":
        import io
        text = _fernet().decrypt(path.read_bytes()).decode()
        handle = io.StringIO(text)
    else:
        handle = path.open(newline="")
    with handle:
        for row in csv.DictReader(handle, fieldnames=FIELDS):
            if not row["name"] or row["name"] == "name":
                continue
            servers.append(Server(
                name=row["name"].strip(), host=row["host"].strip(),
                port=int(row["port"]), admin_user=row["admin_user"].strip(),
                admin_password=row["admin_password"],
                root_user=row["root_user"].strip(),
                root_password=row["root_password"]))
    return servers


def write_servers(path: Path, servers: list[Server]) -> None:
    """Atomically write the CSV, created owner-only from the first byte.

    The file is created with 0600 permissions before any password is
    written, then renamed over the target, so an interruption never
    leaves a half-written or world-readable output.
    """
    if path.suffix == ".enc":
        import io
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(FIELDS)
        for s in servers:
            writer.writerow([s.name, s.host, s.port, s.admin_user,
                             s.admin_password, s.root_user, s.root_password])
        temporary = path.with_suffix(path.suffix + ".tmp")
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(_fernet().encrypt(buffer.getvalue().encode()))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        return
    temporary = path.with_suffix(path.suffix + ".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(FIELDS)
        for s in servers:
            writer.writerow([s.name, s.host, s.port, s.admin_user,
                             s.admin_password, s.root_user, s.root_password])
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)


def rotate_one(server: Server, connect, length: int = 20,
               dry_run: bool = False) -> Server:
    """Rotate both accounts on one server; keep old passwords on failure."""
    if dry_run:
        print(f"[dry-run] would rotate {server.name} ({server.host})")
        return server
    ssh = connect(server)
    try:
        new_root = generate_password(length)
        _chpasswd(ssh, server.root_user, new_root)
        server.root_password = new_root
        new_admin = generate_password(length)
        _chpasswd(ssh, server.admin_user, new_admin)
        server.admin_password = new_admin
        print(f"rotated {server.name} ({server.host})")
    finally:
        ssh.close()
    return server


def _chpasswd(ssh, user: str, password: str) -> None:
    """Send user:password to sudo chpasswd over stdin, never in the command line."""
    stdin, _stdout, stderr = ssh.exec_command("sudo -n chpasswd")
    stdin.write(f"{user}:{password}\n")
    stdin.channel.shutdown_write()
    errors = stderr.read().decode().strip()
    if errors:
        raise RuntimeError(f"chpasswd failed for {user}: {errors}")


def paramiko_connect(server: Server, known_hosts: Path | None = None):
    """SSH connection verifying the host key against known_hosts."""
    import paramiko

    ssh = paramiko.SSHClient()
    if known_hosts is not None:
        ssh.load_host_keys(str(known_hosts))
        ssh.set_missing_host_key_policy(paramiko.RejectPolicy())
    else:
        ssh.load_system_host_keys()
        ssh.set_missing_host_key_policy(paramiko.RejectPolicy())
    ssh.connect(server.host, port=server.port, username=server.admin_user,
                password=server.admin_password, timeout=15,
                allow_agent=False, look_for_keys=False)
    return ssh


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-i", "--input", required=True, help="input CSV")
    parser.add_argument("-o", "--output", help="output CSV (default: input_NEW.csv)")
    parser.add_argument("--length", type=int, default=20, help="new password length")
    parser.add_argument("--dry-run", action="store_true",
                        help="validate and list servers without connecting")
    parser.add_argument("--known-hosts", help="known_hosts file for host key verification")
    args = parser.parse_args(argv)

    source = Path(args.input)
    servers = read_servers(source)
    known = Path(args.known_hosts) if args.known_hosts else None
    target = Path(args.output) if args.output else source.with_name(
        source.stem + "_NEW.csv")
    # Persist after every server: if the run is interrupted, passwords
    # already changed are already recorded in the output file.
    write_servers(target, servers)
    for server in servers:
        try:
            rotate_one(server, lambda s: paramiko_connect(s, known),
                       length=args.length, dry_run=args.dry_run)
        except Exception as error:  # keep previous passwords, never lose state
            print(f"keeping previous passwords for {server.name}: {error}",
                  file=sys.stderr)
        write_servers(target, servers)
    print(f"wrote {target} ({len(servers)} servers)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
