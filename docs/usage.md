# Usage

```bash
pip install paramiko
python3 src/rotate_passwords.py -i hosts.csv --dry-run
python3 src/rotate_passwords.py -i hosts.csv --length 24
python3 src/rotate_passwords.py -i hosts.csv --known-hosts ~/.ssh/known_hosts
```

The output defaults to `hosts_NEW.csv` next to the input. Servers that
fail keep their previous passwords in the output.
