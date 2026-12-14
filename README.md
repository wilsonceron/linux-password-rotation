# Linux Password Rotation

A small utility that periodically rotates local account passwords on
Linux servers over SSH: it reads a CSV with the current passwords,
generates new ones, applies them with `chpasswd`, and writes a new CSV.

Staff normally log in with SSH keys, and root login over SSH is
disabled. The tool connects as the admin account and runs
`chpasswd` through sudo. The root password is rotated so it cannot be
used by someone sitting at the physical console either; the admin
password is the emergency fallback, kept from going stale by rotation.

Originally written in 2019 for internal infrastructure; this public
version is cleaned, genericized and hardened.

## How it works

```text
hosts.csv (current passwords)
    |
    v
for each server: SSH as admin account -> sudo chpasswd (root + admin)
    |
    v
hosts_NEW.csv (new passwords, owner-only permissions)
```

A server that fails keeps its previous passwords in the output file,
so the recorded state is never lost.

## Usage

```bash
pip install paramiko
python3 src/rotate_passwords.py -i hosts.csv --dry-run   # validate first
python3 src/rotate_passwords.py -i hosts.csv             # rotate
```

Input columns: `name,host,port,admin_user,admin_password,root_user,root_password`.
See `examples/hosts.example.csv` — a fictional example with invented
server names, documentation IP addresses and placeholder passwords.
No real host or credential is included anywhere in this repository.

## Security notes

- New passwords are generated with the `secrets` module, 20 characters
  by default, one of each character class guaranteed.
- Passwords go to `chpasswd` over stdin, never in the command line,
  and are never printed.
- SSH host keys are verified against `known_hosts` and unknown hosts
  are rejected.
- The output is persisted after every server, atomically, and created
  with owner-only (`0600`) permissions before any password is written,
  so an interruption never loses already-rotated passwords.
- Plain CSV is still plaintext. For encrypted files, name them
  `hosts.csv.enc` and set `ROTATION_KEY` to a Fernet key
  (`python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`),
  kept in a password manager. Never commit either form to git.

Documentation site: https://wilsonceron.github.io/linux-password-rotation/

## License

MIT
