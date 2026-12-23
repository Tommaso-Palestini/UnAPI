"""python3 -m unittest   (le chiavi finte sono spezzate per non far scattare gli scanner di segreti)"""
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import unapi

TOOL = Path(__file__).with_name("unapi.py")
AWS = "AKIA" + "Z7Q2M4N8P1R5T9W3"
OPENAI = "sk-" + "proj-a8Bf93kLmN02pQrStUv7"
STRIPE = "sk_" + "live_9aB8cD7eF6gH5iJ4kL3m"
PEM = "-----BEGIN " + "PRIVATE KEY-----\nMIIabc123\nzzz\n-----END " + "PRIVATE KEY-----"

FILES = {
    "app.py": f'''import os
KEY = "{AWS}"
token = os.environ["TOKEN"]

class Client:
    def connect(self, password="hunter2!"):
        return dict(
            api_key="{OPENAI}",
        )

def other():
    log("{OPENAI}")
    pem = """{PEM}"""
''',
    "src/pay.js": f'''const charge = async (x) => {{
  const t = "{STRIPE}";
  if (x) {{
    fetch(u, {{ headers: {{ Authorization: `Bearer ${{t}}` }} }});
    db("postgres://root:s3cr3tPw@db.local/x");
  }}
}};
''',
    "Main.java": 'class Main {\n    void login()\n    {\n        String password = "pa55 word".trim(), pwd = "Qwerty99";\n    }\n}\n',
    ".env": "DB_PASSWORD=abc#123xyz\r\nTOKEN=${OTHER}\r\nDEBUG=true\r\n",
    "conf.yaml": "db:\n  password: plainpw # nota\n  secret: ${VAR}\nmail: mario.rossi@azienda.it\n",
}
SECRETS = [AWS, OPENAI, STRIPE, "MIIabc123", "hunter2!", "s3cr3tPw", "Qwerty99", "abc#123xyz", "plainpw", "mario.rossi"]


def run(*args, stdin=b"", cwd=None):
    return subprocess.run([sys.executable, TOOL, *map(str, args)], input=stdin, capture_output=True, cwd=cwd)


class Test(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.src, self.home = self.tmp / "proj", self.tmp / "casa"
        home = patch.dict(os.environ, HOME=str(self.home))  # mai le parole e i segreti veri di chi lancia i test
        home.start()
        self.addCleanup(home.stop)
        for name, text in FILES.items():
            path = self.src / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(text.encode())
        (self.src / "latin.txt").write_bytes(b"citt\xe0 token='caff\xe8123'\n")
        (self.src / "store.p12").write_bytes(b"\0segreto")
        (self.src / "win.config").write_bytes("\ufeff<password>Zx81spectrum</password>\r\n".encode("utf-16-le"))
        (self.src / ".git").mkdir()
        (self.src / ".git" / "config").write_text("x")
        (self.src / "logo.png").write_bytes(b"\x89PNG\0")
        self.clean, self.txt = self.tmp / "proj_clean", self.tmp / "proj_secrets.txt"

    def store(self):
        return sorted((self.home / unapi.STORE).glob("*"))

    def test_project_roundtrip(self):
        r = run("extract", self.src)
        self.assertEqual(r.returncode, 0, r.stderr)
        everything = b"".join(p.read_bytes() for p in self.clean.rglob("*") if p.is_file()).decode("latin-1")
        for s in [*SECRETS, "Zx81spectrum", "Z\0x\08\x001\0"]:
            self.assertNotIn(s, everything)
        self.assertFalse((self.clean / ".git").exists())
        self.assertIn(b".git", r.stderr)
        for kept in ('os.environ["TOKEN"]', "Bearer ${t}", "TOKEN=${OTHER}", "secret: ${VAR}", "# nota"):
            self.assertIn(kept, everything)
        self.assertFalse((self.clean / "store.p12").exists())
        self.assertIn(b"store.p12", r.stderr)
        self.assertEqual(self.txt.stat().st_mode & 0o777, 0o600)

        where = {(v[0], v[3]): (v[1], v[2]) for v in unapi.load_secrets(self.txt).values()}
        self.assertEqual(where[AWS, "app.py"], ("2", "<globale>"))
        self.assertEqual(where["hunter2!", "app.py"], ("6", "connect"))
        self.assertEqual(where[PEM, "app.py"], ("13", "other"))
        self.assertEqual(where[STRIPE, "src/pay.js"], ("2", "charge"))
        self.assertEqual(where["Qwerty99", "Main.java"], ("4", "login"))

        # le righe si spostano, le chiavi tornano comunque al loro posto
        app = self.clean / "app.py"
        app.write_text("# nuova riga\n" + app.read_text())
        r = run("apialize", self.clean, self.txt)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(app.read_text(), "# nuova riga\n" + FILES["app.py"])
        self.assertFalse(self.txt.exists())
        for p in self.src.rglob("*"):
            if p.is_file() and p.name not in ("app.py", "store.p12") and ".git" not in p.parts:
                self.assertEqual((self.clean / p.relative_to(self.src)).read_bytes(), p.read_bytes(), p)

    def test_never_overwrites(self):
        self.txt.write_text("prezioso")
        self.assertNotEqual(run("extract", self.src).returncode, 0)
        self.assertEqual(self.txt.read_text(), "prezioso")
        self.assertFalse(self.clean.exists())

    def test_snippet_and_missing_placeholder(self):
        code = f'function f() {{\n  return "{OPENAI}";\n}}\n'.encode()
        clean = run("-", stdin=code, cwd=self.tmp).stdout
        self.assertNotIn(OPENAI.encode(), clean)
        txt, = self.store()
        self.assertEqual(run("apialize", "-", txt, stdin=clean).stdout, code)
        r = run("apialize", "-", txt, stdin=b"vuoto")
        self.assertEqual(r.returncode, 1)
        self.assertIn(b"riga 2, funzione f", r.stderr)

    def snapshot(self):
        return {p: p.read_bytes() for p in self.src.rglob("*") if p.is_file() and p.name != unapi.LISTING}

    def test_in_place(self):
        before = self.snapshot()
        (self.src / "app.py").chmod(0o755)
        for _ in range(2):
            r = run(cwd=self.src)
            self.assertEqual(r.returncode, 0, r.stderr)
            txt, = self.store()
            self.assertFalse((self.src / unapi.LISTING).exists())
            self.assertEqual((txt.stat().st_mode & 0o777, txt.parent.stat().st_mode & 0o777), (0o600, 0o700))
            dirty = b"".join(b for p, b in self.snapshot().items()).decode("latin-1")
            for s in SECRETS:
                self.assertNotIn(s, dirty)
            rows = txt.read_bytes()
            self.assertIn(b"0 segreti", run(cwd=self.src).stdout)  # gia' pulito: il .txt resta intatto
            self.assertEqual(txt.read_bytes(), rows)
            r = run("apialize", cwd=self.src)
            self.assertEqual((r.returncode, self.snapshot()), (0, before), r.stderr)
            self.assertEqual(self.store(), [])  # rimesso tutto: i segreti non restano in giro
            self.assertEqual(rows.count(b"\n"), len({m for m in re.findall(rb"(?m)^__UNAPI_\w+", rows)}) + 1)
        self.assertEqual((self.src / "app.py").stat().st_mode & 0o777, 0o755)
        self.assertEqual(run("apialize", cwd=self.src).returncode, 1)  # niente da rimettere
        self.assertEqual(self.snapshot(), before)

    def test_in_place_one_file_at_a_time(self):
        before = self.snapshot()
        run("app.py", cwd=self.src)
        self.assertEqual((self.src / ".env").read_bytes(), before[self.src / ".env"])
        run("src/pay.js", cwd=self.src)
        r = run("apialize", "app.py", cwd=self.src)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn(STRIPE, (self.src / "src/pay.js").read_text())
        run("apialize", cwd=self.src)
        self.assertEqual(self.snapshot(), before)

    def test_same_key_added_after_cleaning(self):
        path, line = self.src / "app.py", f'KEY = "{AWS}"\n'
        run(cwd=self.src)
        path.write_text(path.read_text() + line)
        r = run(cwd=self.src)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn(AWS, path.read_text())
        self.assertEqual(run("apialize", cwd=self.src).returncode, 0)
        self.assertEqual(path.read_text(), FILES["app.py"] + line)

    def test_refuses_home_and_missing_list(self):
        before = self.snapshot()
        r = subprocess.run([sys.executable, TOOL], capture_output=True, cwd=self.src, env={**os.environ, "HOME": str(self.src)})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(b"home", r.stderr)
        self.assertNotEqual(run("apialize", cwd=self.src).returncode, 0)
        self.assertEqual(self.snapshot(), before)

    def test_install(self):
        env = {**os.environ, "HOME": str(self.tmp)}
        for _ in range(2):  # reinstallare aggiorna
            r = subprocess.run([sys.executable, TOOL, "install"], capture_output=True, env=env)
            self.assertEqual(r.returncode, 0, r.stderr)
        before, bin_ = self.snapshot(), self.tmp / ".local/bin"
        subprocess.run([bin_ / "unapi"], capture_output=True, cwd=self.src)
        self.assertNotEqual(self.snapshot(), before)
        subprocess.run([bin_ / "apialize"], capture_output=True, cwd=self.src)
        self.assertEqual(self.snapshot(), before)
        (bin_ / "unapi").write_text("altro programma")
        self.assertNotEqual(subprocess.run([sys.executable, TOOL, "install"], capture_output=True, env=env).returncode, 0)

    def test_single_file_of_project(self):
        run("extract", self.src)
        r = run("apialize", self.clean / "app.py", self.txt)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.clean / "app.py").read_text(), FILES["app.py"])
        self.assertNotIn(STRIPE, (self.clean / "src/pay.js").read_text())

    def test_function_name_minified(self):
        js = "function a(b){if(b){return 1}}var pay=async(x)=>{if(x){k='HERE'}};function z(){}" + ";" * 500
        self.assertEqual(unapi.function_name([js], 0, js.index("HERE")), "pay")
        self.assertEqual(unapi.function_name([js], 0, len(js)), "<globale>")

    def test_detection_by_file(self):
        """Ogni riga nasconde abcd1234 in un formato reale diverso."""
        cases = [
            ("a.ipynb", r'"password = \"abcd1234\"\n"'), ("a.py", 'password = "correct horse 9 abcd1234"'),
            ("a.yaml", "password: |\n  abcd1234\n"), (".npmrc", "//registry.npmjs.org/:_authToken=abcd1234"),
            (".netrc", "machine x login y password abcd1234"), ("credentials", "aws_secret_access_key = abcd1234"),
            ("kube.yaml", "client-key-data: abcd1234"), ("a.txt", "password: abcd1234"), ("stdin", "db_password: abcd1234"),
            ("a.yaml", "password: abcd1234 # nota"), ("a.yaml", "secret: " + "k" * 9000 + "abcd1234"), ("a.txt", "La password è abcd1234"), ("Dockerfile", "ENV DB_PASSWORD abcd1234"),
            ("a.sh", "mysql --password abcd1234 db"), ("a.sh", "mysql --password='abcd1234' db"), ("a.sh", "mysql -u root -pabcd1234 db"),
            ("a.sh", "curl -u mario:abcd1234 https://x.it"), ("a.sh", 'curl -H "X-Api-Key: abcd1234" x'), ("a.sh", "sshpass -p abcd1234 ssh x"),
            ("a.sql", "CREATE USER x WITH PASSWORD 'abcd1234';"), ("a.sql", "CREATE USER x IDENTIFIED BY 'abcd1234';"),
            ("a.java", 'new Credentials("mario", "abcd1234")'), ("a.py", 'auth=("mario", "abcd1234")'),
            ("a.py", "amqp://u:ab/abcd1234@h"), ("a.py", "amqp://u:p@abcd1234@h"), ("a.py", 'password = os.getenv("X") or "abcd1234"'),
            ("a.js", 'password: process.env.X || "abcd1234"'), ("a.js", 'const token = cond ? "abcd1234" : ""'),
            ("a.kt", 'val apiKey by lazy { "abcd1234" }'), ("a.tf", 'variable "db_password" {\n  default = "abcd1234"\n}'),
            ("a.ps1", 'ConvertTo-SecureString "abcd1234" -AsPlainText'), ("a.py", 'api_keys = ["x", "abcd1234"]'),
            ("a.ts", 'const secrets = { stripe: "abcd1234" }'), ("a.js", 'parola_chiave = "abcd1234"'),
            ("a.xml", '<setting name="Password"><value>abcd1234</value></setting>'), ("a.py", 'DB_PASSWD_ROOT = "abcd1234"'),
        ]
        for name, text in cases:
            covered = [text[s:e] for s, e, _ in unapi.find(text, name)]
            self.assertTrue(any("abcd1234" in c for c in covered), (name, text, covered))
            clean, rows = unapi.redact({name: text})
            self.assertEqual(unapi.redact(clean)[1], {}, (name, text))  # niente di sospetto rimasto

    def test_services_people_and_infrastructure(self):
        """(file, testo, parte che deve sparire)"""
        hex_, b64 = "0a1b2c3d4e5f6789" * 4, "aB3dE5fG7hJ9kL1mN2pQ4rS6"
        cases = [
            # servizi e cloud
            ("a.py", 'DATADOG_X = "k3j4h5g6f7d8s9a0"', "k3j4h5g6f7d8s9a0"), ("a.py", 'os.environ["DEEPL_KEY"] = "abcd1234"', "abcd1234"),
            ("a.py", 'tenant_id = "0a1b2c3d-1111-2222-3333-444455556666"', "0a1b2c3d-1111-2222-3333-444455556666"),
            ("a.tf", '"arn:aws:iam::123412341234:role/x"', "123412341234"), ("a.py", 'x = "k9f3h2v8q1w7e6r5t4y3u2"', "k9f3h2v8q1w7e6r5t4y3u2"),
            ("a.yaml", f"foo: {b64}", b64), ("a.txt", f"https://b.s3.amazonaws.com/k?X-Amz-Signature={hex_}", hex_),
            ("a.env", "STRIPE=abcd1234", "abcd1234"), ("a.txt", f"https://{hex_[:32]}@o1.ingest.sentry.io/5", None),
            # password scritte in modi strani
            ("a.py", 'password = "aaaa" + "abcd1234"', "abcd1234"), ("a.py", 'token = ("aaaa"\n  "abcd1234")', "abcd1234"),
            ("a.py", 'secret = """\naaaa\nabcd1234\n"""', "abcd1234"), ("a.md", "**Password**: `abcd1234`", "abcd1234"),
            ("a.md", "| password | abcd1234 |", "abcd1234"), ("a.php", 'mysqli_connect("h", "u", "abcd1234")', "abcd1234"),
            ("a.py", 'passwort = "abcd1234"', "abcd1234"), ("a.py", 'contraseña = "abcd1234"', "abcd1234"), ("a.py", 'session_id = "abcd1234"', "abcd1234"),
            # chiavi, hash e portafogli
            ("shadow", f"root:$6$saltsalt${b64}:19000:0", b64), ("a.py", f'"$2b$12${(b64 * 3)[:53]}"', b64), ("a.js", f'"0x{hex_}"', hex_),
            ("a.pub", f"ssh-rsa AAAA{b64} mario@pc", b64), ("a.pem", "-----BEGIN CERTIFICATE-----\nabcd1234\n-----END CERTIFICATE-----", "abcd1234"),
            ("a.pem", "-----BEGIN RSA " + "PRIVATE KEY-----\nabcd1234\n", "abcd1234"), ("id.json", str(list(range(100, 164))), "100, 101"),
            # rete e computer
            ("a.txt", "http://db1.prod.internal:80/", "db1.prod.internal"), ("a.txt", "2a00:1450:4002:1234::200e", "2a00:1450:4002:1234::200e"),
            ("a.txt", "00:1A:2B:3C:4D:5E", "00:1A:2B:3C:4D:5E"), ("a.py", 'p = "/home/mrossi/dev/x"', "mrossi"), ("a.py", r'p = "C:\\Users\\mrossi\\x"', "mrossi"),
            # persone
            ("a.py", 'first_name = "Mario"', "Mario"), ("a.json", '{"username": "mrossi85"}', "mrossi85"), ("a.py", 'indirizzo = "Via Roma 12, Milano"', "Via Roma 12, Milano"),
            ("a.txt", "data di nascita: 12/04/1985", "12/04/1985"), ("a.py", 'passport_number = "YA1234567"', "YA1234567"), ("a.txt", "SSN: 123-45-6789", "123-45-6789"),
            ("a.txt", "P.IVA 12345678903", "12345678903"), ("a.json", '{"latitude": 41.123456}', "41.123456"), ("a.txt", "333 1234567", "333 1234567"),
        ]
        for name, text, secret in cases:
            clean, rows = unapi.redact({name: text})
            self.assertTrue(rows, (name, text))
            self.assertNotIn(secret or hex_[:32], clean[name], (name, text))
            self.assertEqual(unapi.redact(clean)[1], {}, (name, text))

    def test_kubernetes_cloud_hosts_and_url_tokens(self):
        yaml = "kind: ConfigMap\ndata:\n  tema: scuro\n---\napiVersion: v1\nkind: Secret\ndata:\n  qualsiasi: YWJj\n  altro: |\n    riga-uno\ntype: Opaque\n"
        clean, rows = unapi.redact({"a.yaml": yaml})
        self.assertEqual({v[0] for v in rows.values()}, {"YWJj", "riga-uno"})
        self.assertIn("tema: scuro", clean["a.yaml"])
        for text, secret in [("h = 'clienti.c9akz.eu-west-1.rds.amazonaws.com'", "clienti"), ("s3://backup-clienti/x", "backup-clienti"),
                             ("https://k3j4h5g6f7d8:x-oauth-basic@github.com/a", "k3j4h5g6f7d8"), ('BUNDLE_GEMS__ACME__COM: "0a1b2c3d:4e5f6a7b"', "4e5f6a7b"),
                             ("curl \\\n  --user='ab:abcd1234' x", "abcd1234"), ('access = "Ug7bgVnHZ-Nm"', "Ug7bgVnHZ-Nm")]:
            self.assertNotIn(secret, unapi.redact({"a.sh": text})[0]["a.sh"], text)

    def test_progress_line(self):
        p = unapi.Progress()
        self.assertEqual(p.line(), "")
        p.phase("2/4 analisi", 200)
        self.assertEqual(p.line(), "2/4 analisi   [--------]   0%")
        p.step(100)
        p.start -= 65
        self.assertEqual(p.line(), "2/4 analisi   [####----]  50% ancora 1m 05s")
        p.step(100)
        self.assertEqual(p.line(), "2/4 analisi   [########] 100% ancora 0s")
        with patch.object(unapi, "PROGRESS", p):  # ogni file conta per intero, una volta sola
            p.phase("x", 1)
            unapi.find("a" * 1000, "a.py")
        self.assertAlmostEqual(p.done, 1000)

    def test_interrupt(self):
        """Ctrl+C si ferma tra un file e l'altro, dice a che punto era e il rilancio completa."""
        before, cwd = self.snapshot(), os.getcwd()
        self.addCleanup(os.chdir, cwd)
        os.chdir(self.src)

        class StopAfterTwo(unapi.Progress):
            def step(self, n=1):
                super().step(n)
                self.stop = self.label in ("4/4 scrittura", "ripristino") and self.done == 2

        for command, note in ((lambda: unapi.unapi("."), "puliti 3 file su"), (lambda: unapi.apialize("."), "controllati 2 file su")):
            start = self.snapshot()
            with patch.object(unapi, "PROGRESS", StopAfterTwo()) as p:
                self.assertRaises(KeyboardInterrupt, command)
            self.assertIn(note, p.note)
            now = self.snapshot()
            self.assertTrue(0 < sum(now[f] != start[f] for f in start) < len(start))
            run(cwd=self.src)  # il rilancio finisce la pulizia
            for s in SECRETS:
                self.assertNotIn(s, b"".join(self.snapshot().values()).decode("latin-1"))
        self.assertEqual(run("apialize", cwd=self.src).returncode, 0)
        self.assertEqual(self.snapshot(), before)

    def test_secrets_file_is_deleted_only_when_everything_is_back(self):
        before = self.snapshot()
        keeps = lambda *args: (run("apialize", *args, cwd=self.src), self.assertEqual(len(self.store()), 1, args))
        run(cwd=self.src)
        keeps("app.py")  # un file solo
        keeps("src")  # una sottocartella
        keeps("-")
        # un file portato fuori: il suo placeholder non e' tornato, anche se lo stesso valore e' altrove
        (self.src / "copia.py").write_text(f'KEY = "{AWS}"\n')
        run(cwd=self.src)
        (self.src / "copia.py").rename(self.tmp / "copia.py")
        keeps()
        (self.tmp / "copia.py").rename(self.src / "copia.py")
        if os.getuid():
            (self.src / "copia.py").chmod(0)
            self.assertIn(b"copia.py", run("apialize", cwd=self.src).stderr)
            self.assertEqual(len(self.store()), 1)
            (self.src / "copia.py").chmod(0o644)
        run("apialize", cwd=self.src)
        self.assertEqual(self.store(), [])
        self.assertEqual((self.src / "copia.py").read_text(), f'KEY = "{AWS}"\n')
        (self.src / "copia.py").unlink()
        self.assertEqual(self.snapshot(), before)

        empty = self.tmp / "appunti.txt"  # un file qualsiasi indicato per sbaglio non va cancellato
        empty.write_text("# appunti\n")
        run("apialize", ".", empty, cwd=self.src)
        self.assertTrue(empty.exists())

    def test_old_listing_and_moved_folder(self):
        before = self.snapshot()
        run(cwd=self.src)
        local = self.src / unapi.LISTING
        self.store()[0].rename(local)  # progetto pulito con la versione precedente
        (self.src / "nuovo.py").write_text('password = "abcd1234"')
        run(cwd=self.src)
        self.assertFalse(local.exists())
        self.assertIn(b"hunter2!", self.store()[0].read_bytes())
        self.store()[0].rename(local)
        self.assertEqual(run("apialize", cwd=self.src).returncode, 0)  # apialize lo legge anche li'
        self.assertFalse(local.exists())
        self.assertEqual((self.src / "nuovo.py").read_text(), 'password = "abcd1234"')
        (self.src / "nuovo.py").unlink()
        self.assertEqual(self.snapshot(), before)

        run(cwd=self.src)
        moved = self.src.rename(self.tmp / "rinominata")
        r = run("apialize", cwd=moved)
        self.assertEqual(r.returncode, 1)
        self.assertIn(str(self.store()[0]).encode(), r.stderr)  # dice dove cercare
        self.assertEqual(run("apialize", ".", self.store()[0], cwd=moved).returncode, 0)
        self.assertEqual((moved / "app.py").read_text(), FILES["app.py"])
        self.assertEqual(self.store(), [])

    def test_check(self):
        before = self.snapshot()
        r = run("--check", cwd=self.src)
        self.assertEqual((r.returncode, self.snapshot(), self.store()), (1, before, []))
        self.assertIn(b"app.py, riga 2: AWS_KEY", r.stdout)
        for s in SECRETS:
            self.assertNotIn(s.encode(), r.stdout + r.stderr)
        self.assertEqual(run("--check", "-", stdin=b'password = "abcd1234"').returncode, 1)
        run(cwd=self.src)
        r = run("--check", cwd=self.src)
        self.assertEqual((r.returncode, r.stdout), (0, b""), r.stderr)

    def test_select(self):
        n = lambda *kinds: " ".join(str(i) for i, (_, k) in enumerate(unapi.CATEGORIES, 1) if k & set(kinds)).encode() + b"\n"
        (self.src / "build").mkdir()
        (self.src / "build/out.js").write_text('password = "abcd1234"')
        before = self.snapshot()
        for args, stdin in ((["--select"], b"99\n"), (["--select"], b"email\n"), (["-", "--select"], b"1\n"), (["--spec", "x", "-s", "--select"], b"\n")):
            self.assertNotEqual(run(*args, cwd=self.src, stdin=stdin).returncode, 0)
            self.assertEqual(self.snapshot(), before)

        r = run("--select", cwd=self.src, stdin=n("EMAIL", "BUILD"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(b"build/", r.stderr)  # dichiarata tra i NON controllati
        self.assertEqual((self.src / "build/out.js").read_text(), 'password = "abcd1234"')
        self.assertIn("mario.rossi@azienda.it", (self.src / "conf.yaml").read_text())
        dirty = b"".join(b for p, b in self.snapshot().items() if p.parent.name != "build").decode("latin-1")
        for s in SECRETS[:-1]:
            self.assertNotIn(s, dirty)
        r = run("--select", cwd=self.src, stdin=b"\n")  # invio: toglie anche il resto
        self.assertNotIn(b"mario.rossi", b"".join(self.snapshot().values()))
        self.assertNotIn("abcd1234", (self.src / "build/out.js").read_text())
        run("apialize", cwd=self.src)
        self.assertEqual(self.snapshot(), before)

        run("extract", self.src, "--select", stdin=n("EMAIL", "BUILD"))
        self.assertFalse((self.clean / "build").exists())
        self.assertIn("mario.rossi@azienda.it", (self.clean / "conf.yaml").read_text())

    def test_select_never_uncovers_other_kinds(self):
        # l'email lasciata si sovrappone alla password, che va tolta comunque
        text = 'password = "a.b@azienda.it"\nx = "c.d@azienda.it"\n'
        clean = unapi.redact({"a.py": text}, keep={"EMAIL"})[0]["a.py"]
        self.assertNotIn("a.b@", clean)
        self.assertIn("c.d@azienda.it", clean)
        # anche con l'analisi in piu' processi
        texts = {f"{i}.py": text + "# riga\n" * 40_000 for i in range(2)}
        for clean in unapi.redact(texts, keep={"EMAIL"})[0].values():
            self.assertTrue("a.b@" not in clean and "c.d@azienda.it" in clean)
        # ogni tipo sta in una voce sola: nessuno resta fuori dall'elenco
        kinds = {k for k, _ in unapi.TOKENS + unapi.CONTEXT} | set(re.findall(r', "([A-Z_]+)"\)', TOOL.read_text())) | {"SERVICE_ID", "PERSONALE", "SECRET", "BUILD"}
        self.assertEqual(sorted(kinds - {"PAROLA"}), sorted(k for _, c in unapi.CATEGORIES for k in c))

    def test_split_words(self):
        for spec, words in [("a/ b/c d", ["a", " b", "c d"]), ("/ cappero/", [" cappero"]), (r"x\/y/z", ["x/y", "z"]), ("a//a/", ["a"])]:
            self.assertEqual(unapi.split_words(spec), words)
        self.assertRaises(SystemExit, unapi.split_words, "/ /")

    def test_spec(self):
        text = "il cappero e il(cappero)\nAcme = AcmeClient()\nx = ACME + UNAPI\n"
        for path in ("a.txt", "b.txt"):
            (self.src / path).write_text(text)
        before = self.snapshot()
        r = run("--spec", "/ cappero/acme/unapi/assente", cwd=self.src)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('" cappero" x2, "acme" x6, "unapi" x2, "assente" x0'.encode(), r.stdout)
        clean = (self.src / "a.txt").read_text()
        self.assertIn("(cappero)", clean)  # senza lo spazio davanti non conta
        name = clean.split("\n")[1].split(" = ")[0]
        self.assertEqual(clean.split("\n")[1], f"{name} = {name}Client()")  # stesso nome, stesso placeholder
        self.assertIn(name, (self.src / "b.txt").read_text())
        for s in ("acme", "unapi +"):
            self.assertNotIn(s, clean.lower())

        # un secondo giro con altre parole non rompe i placeholder gia' presenti
        (self.src / "a.txt").write_text(clean + "Acme di nuovo, e 1\n")
        r = run("--spec", "acme/1/_", cwd=self.src)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(run("apialize", "b.txt", cwd=self.src).returncode, 0)
        self.assertEqual((self.src / "b.txt").read_text(), text)
        r = run("apialize", cwd=self.src)
        self.assertEqual((r.returncode, b"mancante" in r.stderr), (0, False), r.stderr)
        self.assertEqual((self.src / "a.txt").read_text(), text + "Acme di nuovo, e 1\n")
        self.assertEqual({p: b for p, b in self.snapshot().items() if p.name != "a.txt"}, {p: b for p, b in before.items() if p.name != "a.txt"})

    def test_spec_without_quotes_prompt_and_extract(self):
        path = self.src / "a.txt"
        for args, stdin in ((["--spec", "/", "cappero/"], b""), (["--spec"], b"/ cappero/\n")):
            path.write_text("un cappero, cappero")
            run("a.txt", *args, cwd=self.src, stdin=stdin)
            self.assertRegex(path.read_text(), "^un__UNAPI_.*__,__UNAPI_.*__$")
        self.assertEqual((self.src / "app.py").read_text(), FILES["app.py"])  # toccato solo il file indicato
        run("extract", self.src, "--spec", "charge")
        self.assertNotIn("charge", (self.clean / "src/pay.js").read_text())
        self.assertIn("charge", (self.src / "src/pay.js").read_text())
        before = self.snapshot()
        self.assertNotEqual(run("--spec", "/", cwd=self.src).returncode, 0)
        self.assertEqual(self.snapshot(), before)

    def test_saved_words(self):
        before = self.snapshot()
        go = lambda *args, **kw: run(*args, cwd=self.src, **kw)
        self.assertEqual(go("--spec", "-s", "/ charge/Client/").returncode, 0)
        self.assertEqual(go("--spec", "login", "-s").returncode, 0)  # si aggiungono, in qualsiasi ordine
        r = go("--spec", "-s", stdin=b"\n")  # senza parole le mostra; invio non cambia nulla
        self.assertIn(b'" charge", "Client", "login"', r.stdout)
        saved = self.home / unapi.SAVED
        self.assertEqual((saved.read_text(), saved.stat().st_mode & 0o777), (" charge\nClient\nlogin\n", 0o600))
        self.assertNotEqual(go("app.py", "--spec", "-s", "x").returncode, 0)
        self.assertEqual(self.snapshot(), before)  # salvare non tocca il progetto

        r = go("--spec", "other")  # quelle salvate valgono insieme a quelle del momento
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("Client", (self.src / "app.py").read_text())
        self.assertNotIn("other", (self.src / "app.py").read_text())
        self.assertNotIn("login", (self.src / "Main.java").read_text())
        go("apialize")
        self.assertEqual(self.snapshot(), before)
        self.assertNotIn(b"Client", go("-", stdin=b"class Client: pass").stdout)
        go("extract", self.src)
        self.assertNotIn("Client", (self.clean / "app.py").read_text())

    def test_help(self):
        before = self.snapshot()
        for args in (["--help"], ["-h"], ["apialize", "--help"], ["extract", "--help"]):
            r = run(*args, cwd=self.src)
            self.assertEqual(r.returncode, 0)
            for word in ("unapi extract", "--check", "--spec", "apialize app.py", "install"):
                self.assertIn(word.encode(), r.stdout)
        self.assertEqual(self.snapshot(), before)

    def test_csv_columns(self):
        text = 'id,Nome,password,"indirizzo",note\r\n1,Mario,abc,"Via Roma, 1",ok\r\n2,Anna,"x""y",Via Po,ciao\r\n'
        clean, rows = unapi.redact({"utenti.csv": text})
        self.assertEqual({v[0] for v in rows.values()}, {"Mario", "abc", "Via Roma, 1", "Anna", 'x""y', "Via Po"})
        self.assertTrue(clean["utenti.csv"].startswith('id,Nome,password,"indirizzo",note\r\n1,__UNAPI_'))

    def test_code_stays_readable(self):
        for name, text in [
            ("a.py", 'openai_model = "gpt-4o-2024-08-06"'), ("a.py", 'anthropic_model = "claude-3-5-sonnet-20241022"'),
            ("a.py", 'id = "0a1b2c3d-1111-2222-3333-444455556666"'), ("a.js", 'slug = "release-2024-12-03-new-login-page"'),
            ("a.js", 'key: "ArrowLeft"'), ("a.py", 'first_name = "First name"'), ("a.py", 'username = "admin"'), ("a.py", 'address = "0x1f"'),
            ("a.cpp", "std::vector<a::b> x;"), ("a.txt", "ore 12:30:45"), ("a.js", 'fetch("/users/profile")'), ("a.txt", "http://localhost:8080/x"),
            ("package-lock.json", '"integrity": "sha512-aB3dE5fG7hJ9kL1mN2pQ4rS6=="'), ("go.sum", "x v1 h1:aB3dE5fG7hJ9kL1mN2pQ4rS6="),
            ("a.json", '{"gitHead": "x", "checksum": "0a1b2c3d4e5f67890a1b2c3d4e5f6789"}'), ("a.ts", "type A = { token: string | null };"),
            ("a.py", 'github_url = "https://github.com/a/b2c3"'), ("a.css", "color: #a1b2c3;"),
        ]:
            self.assertEqual(unapi.redact({name: text})[1], {}, (name, text))

    def test_detection(self):
        yes = ['const char password[] = "abcd1234";', 'let apiKey: String = "abcd1234"', '{"client_secret": "abcd1234"}',
               "define('DB_PASSWORD', 'abcd1234');", 'os.getenv("API_KEY", "abcd1234")', "<password>abcd1234</password>",
               '<add key="ApiKey" value="abcd1234"/>', '"Server=x;Password=abcd1234;"', "https://x.it/?api_key=abcd1234",
               'cfg["token"] = "abcd1234"', 'b.withPassword("abcd1234")', "export MY_TOKEN=abcd1234",
               '#define WIFI_PASSWORD "abcd1234"', 'dbPass = "abcd1234"', "4111 1111 1111 1111", '{"pin": 98765432}', "+39 333 1234567", 'phone = "3331234567"', 'host = "85.42.17.9"',
               "IT60X0542811101000000123456", "RSSMRA85T10A562S", '"d41d8cd98f00b204e9800998ecf8427e"']
        no = ['token_url = "https://x.it/oauth"', "password = getPassword()", 'type="password"', "function f(token: string) {",
              '"password": "Password is required"', 'compass = "north"', "logo@2x.png", "git@github.com:a/b.git",
              'x = "getUserByEmailAddressHandlerV2"', 'api_key = "YOUR_API_KEY"', "4111 1111 1111 1112", "connect(password=pw)",
              "192.168.1.1", 'version = "1.2.3.4"', "1.3.6.1.5.5.7", "password: string;\nlet x;", '"max_token": 4096', "--token $TOKEN",
              "const { token } = useAuth();", '"js-tokens": "^4.0.0"', "auth: `${o.user}:${o.password}`", "x>=0?y:z+4294967296", "if (password) {", 'password = "${DB_PASSWORD}"']
        for s in yes:
            self.assertTrue(unapi.find(s, "a.py"), s)
        for s in no:
            self.assertFalse(unapi.find(s, "a.py"), s)


if __name__ == "__main__":
    unittest.main()
