"""Black-box tests: the real binary over HTTPS with mTLS, the way EMQX calls it.

    AGENT_BINARY=build/emqx-auth-agent python3 -m unittest discover -s tests/http

Needs only Python and the openssl command.
"""
import http.client
import json
import os
import pathlib
import signal
import socket
import ssl
import subprocess
import tempfile
import time
import unittest

BINARY = str(pathlib.Path(os.environ.get("AGENT_BINARY", "build/emqx-auth-agent")).resolve())
SHIPPED_RULES = pathlib.Path(__file__).parents[2] / "config" / "rules.yaml"
TOKEN = "test-token"
DEVICE = {"cert_dn": "CN=aabbccddeeff,OU=0001-0001,O=aabbccdd", "cert_cn": "aabbccddeeff"}


def make_certificates(directory):
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=directory, check=True, capture_output=True)

    for ca in ("ca", "other-ca"):
        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                "-keyout", f"{ca}.key", "-out", f"{ca}.pem", "-subj", f"/CN={ca}", "-days", "2",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    (directory / "san").write_text("subjectAltName=IP:127.0.0.1\nauthorityKeyIdentifier=keyid\n")
    for name, ca in (("server", "ca"), ("client", "ca"), ("stranger", "other-ca")):
        openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN={name}")
        openssl("x509", "-req", "-in", f"{name}.csr", "-CA", f"{ca}.pem", "-CAkey", f"{ca}.key", "-CAcreateserial",
                "-out", f"{name}.pem", "-days", "2", "-extfile", "san")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class AgentTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.dir = pathlib.Path(tmp.name)
        make_certificates(cls.dir)
        cls.rules = cls.dir / "rules.yaml"
        cls.rules.write_text(SHIPPED_RULES.read_text())
        cls.port = free_port()
        cls.agent = subprocess.Popen([BINARY], env=cls.environment(), stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL)
        cls.addClassCleanup(cls.stop)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", cls.port), 1).close()
                return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("the agent does not listen")

    @classmethod
    def environment(cls, **changes):
        env = {"PATH": os.environ["PATH"], "PORT": str(cls.port), "RULES_CONFIG": str(cls.rules),
               "SSL_CERT": str(cls.dir / "server.pem"), "SSL_KEY": str(cls.dir / "server.key"),
               "SSL_CA": str(cls.dir / "ca.pem"), "ADMIN_TOKEN": TOKEN}
        env.update(changes)
        return {k: v for k, v in env.items() if v is not None}

    @classmethod
    def stop(cls):
        cls.agent.send_signal(signal.SIGTERM)
        cls.agent.wait(10)

    def setUp(self):
        self.rules.write_text(SHIPPED_RULES.read_text())

    def tearDown(self):
        self.assertIsNone(self.agent.poll(), "the agent has crashed")

    def connect(self, certificate="client"):
        context = ssl.create_default_context(cafile=self.dir / "ca.pem")
        if certificate:
            context.load_cert_chain(self.dir / f"{certificate}.pem", self.dir / f"{certificate}.key")
        connection = http.client.HTTPSConnection("127.0.0.1", self.port, context=context, timeout=5)
        self.addCleanup(connection.close)
        return connection

    def request(self, method, path, body=None, headers=None, connection=None):
        connection = connection or self.connect()
        connection.request(method, path, body, headers or {})
        response = connection.getresponse()
        return response.status, response.read()

    def authorize(self, connection=None, **fields):
        query = {**DEVICE, "action": "publish", "topic": "/aabbccdd/0001-0001/temp", **fields}
        status, body = self.request("POST", "/mqtt/authz", json.dumps(query), connection=connection)
        self.assertEqual(status, 200)
        return json.loads(body)["result"]


class Authorization(AgentTest):
    def test_device_is_kept_to_its_own_branch(self):
        for action in ("publish", "subscribe"):
            with self.subTest(action):
                self.assertEqual(self.authorize(action=action), "allow")
                self.assertEqual(self.authorize(action=action, topic="/aabbccdd/0001-0002/temp"), "deny")
                self.assertEqual(self.authorize(action=action, topic="/deadbeef/0001-0001/temp"), "deny")

    def test_what_cannot_be_decided_is_denied(self):
        for fields in ({"action": "delete"}, {"action": ""}, {"topic": ""}, {"cert_dn": "", "cert_cn": ""},
                       {"cert_dn": "garbage"}, {"topic": 5}, {"cert_dn": None}):
            with self.subTest(fields):
                self.assertEqual(self.authorize(**fields), "deny")

    def test_broken_json_is_denied_with_status_200(self):
        for body in ("", "{", "[]", "null", '"text"', b"\xff\xfe"):
            with self.subTest(body):
                status, answer = self.request("POST", "/mqtt/authz", body, {"Content-Length": str(len(body))})
                self.assertEqual((status, json.loads(answer)), (200, {"result": "deny"}))

    def test_requests_on_one_connection_do_not_mix(self):
        connection = self.connect()
        for _ in range(3):
            self.assertEqual(self.authorize(connection), "allow")
            self.assertEqual(self.authorize(connection, topic="/deadbeef/0001-0001/temp"), "deny")

    def test_memory_does_not_grow_with_the_requests(self):
        connection = self.connect()

        def memory_after(requests):
            for _ in range(requests):
                self.authorize(connection, username="x" * 4000)
            status = pathlib.Path(f"/proc/{self.agent.pid}/status").read_text()
            return int(status.split("VmRSS:")[1].split()[0])

        before = memory_after(500)
        self.assertLess(memory_after(1500) - before, 2000, "kB")

    def test_large_body_is_refused(self):
        try:
            status, _ = self.request("POST", "/mqtt/authz", json.dumps({**DEVICE, "topic": "x" * 20000}))
            self.assertEqual(status, 413)
        except (ConnectionError, ssl.SSLError, http.client.HTTPException):
            pass  # closed before everything was read
        self.assertEqual(self.authorize(), "allow")


class Endpoints(AgentTest):
    def test_health(self):
        self.assertEqual(self.request("GET", "/health"), (204, b""))

    def test_unknown_paths_and_methods(self):
        self.assertEqual(self.request("GET", "/")[0], 404)
        self.assertEqual(self.request("GET", "/mqtt/authz")[0], 404)
        self.assertEqual(self.request("GET", "/admin/reload")[0], 404)


class ClientCertificates(AgentTest):
    def assert_refused(self, certificate):
        with self.assertRaises((ssl.SSLError, ConnectionError, http.client.HTTPException)):
            self.request("GET", "/health", connection=self.connect(certificate))

    def test_a_certificate_is_required(self):
        self.assert_refused(None)

    def test_a_certificate_of_another_ca_is_refused(self):
        self.assert_refused("stranger")


class Reload(AgentTest):
    def reload(self, authorization=f"Bearer {TOKEN}"):
        headers = {"Authorization": authorization} if authorization else {}
        return self.request("POST", "/admin/reload", "{}", headers)

    def test_new_rules_apply_without_a_restart(self):
        self.addCleanup(self.reload)
        self.addCleanup(self.setUp)
        self.rules.write_text('rules:\n  - id: closed\n  - id: closed-too\n')
        self.assertEqual(self.authorize(), "allow")

        status, body = self.reload()

        self.assertEqual((status, json.loads(body)), (200, {"status": "reloaded", "rules_count": 2}))
        self.assertEqual(self.authorize(), "deny")

    def test_works_without_a_body(self):
        for length in ({}, {"Content-Length": "0"}):  # curl -X POST sends no length
            with self.subTest(length):
                connection = self.connect()
                connection.putrequest("POST", "/admin/reload")
                for name, value in {"Authorization": f"Bearer {TOKEN}", **length}.items():
                    connection.putheader(name, value)
                connection.endheaders()
                self.assertEqual(connection.getresponse().status, 200)

    def test_the_token_is_required(self):
        for authorization in (None, "Bearer ", "Bearer wrong", TOKEN, f"Bearer {TOKEN}x"):
            with self.subTest(authorization):
                self.assertEqual(self.reload(authorization)[0], 403)

    def test_broken_rules_leave_the_old_ones_in_place(self):
        for rules in ("rules: nonsense", "rules:\n  - match: {o: x}\n", "a: [",
                      'rules:\n  - id: x\n    allow: {publish: ["a/#/b"]}\n'):
            with self.subTest(rules):
                self.rules.write_text(rules)
                self.assertEqual(self.reload()[0], 500)
                self.assertEqual(self.authorize(), "allow")


class Start(AgentTest):
    def run_agent(self, **changes):
        return subprocess.run([BINARY], env=self.environment(PORT=str(free_port()), **changes),
                              capture_output=True, text=True, timeout=10)

    def test_refuses_to_start_without_tls_or_rules(self):
        for changes in ({"SSL_CERT": None}, {"SSL_KEY": None}, {"SSL_CA": None}, {"RULES_CONFIG": "/missing.yaml"}):
            with self.subTest(changes):
                result = self.run_agent(**changes)
                self.assertEqual(result.returncode, 1)
                self.assertIn("[FATAL]", result.stderr)


if __name__ == "__main__":
    unittest.main()
