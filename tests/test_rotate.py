import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from rotate_passwords import Server, generate_password, read_servers, rotate_one


def test_password_classes_and_length():
    password = generate_password(20)
    assert len(password) == 20
    assert any(c.islower() for c in password)
    assert any(c.isupper() for c in password)
    assert any(c.isdigit() for c in password)


def test_short_password_rejected():
    try:
        generate_password(8)
        raise AssertionError("should reject")
    except ValueError:
        pass


def test_read_example():
    servers = read_servers(Path(__file__).resolve().parents[1] / "examples" / "hosts.example.csv")
    assert len(servers) == 4
    assert servers[0].admin_user == "opsadmin"


class FakeStdin:
    def __init__(self): self.data = ""; self.channel = self
    def write(self, text): self.data += text
    def shutdown_write(self): pass


class FakeSSH:
    def __init__(self): self.sent = []
    def exec_command(self, command):
        stdin = FakeStdin(); self.sent.append((command, stdin))
        class Empty:
            def read(self): return b""
        return stdin, Empty(), Empty()
    def close(self): pass


def test_rotate_sends_via_stdin_not_command():
    server = Server("s", "192.0.2.10", 22, "opsadmin", "old2", "root", "old")
    fake = FakeSSH()
    rotate_one(server, lambda s: fake)
    assert server.root_password != "old"
    assert all(command == "sudo -n chpasswd" for command, _ in fake.sent)
    assert "root:" in fake.sent[0][1].data
