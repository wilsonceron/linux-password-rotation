# Security model

- `secrets`-generated passwords, 20 characters by default.
- Passwords sent to `chpasswd` over stdin, never in the command line,
  never printed.
- Host key verification with rejection of unknown hosts.
- Output CSV with owner-only permissions; keep it in a vault.
- Failure keeps the previous recorded passwords, so state is never lost.
- Root SSH login is disabled; connection is as the admin account,
  with `sudo chpasswd`. Root password rotation protects the console.
- Output persisted after each server, atomically, `0600` from creation.
- Optional Fernet-encrypted CSV (`.csv.enc`, key in `ROTATION_KEY`).
