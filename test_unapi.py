"""python3 -m unittest   (le chiavi finte sono spezzate per non far scattare gli scanner di segreti)"""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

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
        self.src = self.tmp / "proj"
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
        txt = self.tmp / unapi.LISTING
        self.assertEqual(run("apialize", "-", txt, stdin=clean).stdout, code)
        r = run("apialize", "-", txt, stdin=b"vuoto")
        self.assertEqual(r.returncode, 1)
        self.assertIn(b"riga 2, funzione f", r.stderr)

    def snapshot(self):
        return {p: p.read_bytes() for p in self.src.rglob("*") if p.is_file() and p.name != unapi.LISTING}

    def test_in_place(self):
        before, txt = self.snapshot(), self.src / unapi.LISTING
        (self.src / "app.py").chmod(0o755)
        for _ in range(2):  # il secondo giro riusa gli stessi placeholder
            r = run(cwd=self.src)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn(b".gitignore", r.stderr)
            dirty = b"".join(b for p, b in self.snapshot().items()).decode("latin-1")
            for s in SECRETS:
                self.assertNotIn(s, dirty)
            rows = txt.read_bytes()
            self.assertIn(b"0 segreti", run(cwd=self.src).stdout)  # gia' pulito: il .txt resta intatto
            self.assertEqual(txt.read_bytes(), rows)
            r = run("apialize", cwd=self.src)
            self.assertEqual((r.returncode, self.snapshot()), (0, before), r.stderr)
        self.assertEqual((self.src / "app.py").stat().st_mode & 0o777, 0o755)
        self.assertEqual(rows.count(b"\n"), len(unapi.load_secrets(txt)) + 1)
        r = run("apialize", cwd=self.src)  # gia' ripristinato: nessun falso avviso
        self.assertEqual((r.returncode, b"mancante" in r.stderr), (0, False))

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
