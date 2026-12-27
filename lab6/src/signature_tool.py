import ctypes as ct
import os
import re
import secrets
import subprocess
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from PyQt6 import uic
from PyQt6.QtCore import QThread, Qt
from PyQt6.QtGui import QFontDatabase
from PyQt6.QtWidgets import QApplication, QFileDialog, QMainWindow, QMessageBox


SRC = Path(__file__).resolve().parent
WINDOWS = sys.platform == "win32"
PUBLIC_SIZE = {44: 1312, 65: 1952, 87: 2592}
SIGNATURE_SIZE = {44: 2420, 65: 3309, 87: 4627}
DEMO_EXPORTS = {
    ("rsa", "nt_rsa_attack_crt_fault"),
    ("rsa", "nt_rsa_attack_bb06"),
    ("ec", "nt_nonce_reuse_attack"),
    ("ml", "nt_rejection_experiment"),
}

_NUMERIC_KEY_RE = re.compile(
    r"\b(tries|try|attempts?|min|max|avg|mean|median|count|total|"
    r"samples?|trials?|iterations?|bytes?|bits?|size|len|length|"
    r"message\s*\d*|msg\s*\d*|index|step|round|elapsed|time|ms|sec|seconds?|"
    r"num|number|ratio|rate|percent|pct)\b",
    re.IGNORECASE,
)
_NUMERIC_EXACT_KEYS = {"aborts", "rejects", "rejections", "failures", "errors", "warnings"}

DEMO_EXPLANATIONS = {
    "nt_rsa_attack_crt_fault": """\
[EXPLANATION — RSA CRT FAULT ATTACK (BELLCORE ATTACK / TASK E2)]
1. Boi canh & Lo hong:
   - Khi ky RSA bang CRT de tang toc (~4x), bo ky tinh rieng hai nhanh:
       s_p = m^(d_p) mod p,   s_q = m^(d_q) mod q
       s   = s_q + q * (q_inv * (s_p - s_q) mod p)
   - Neu xay ra loi phan cung du chi 1 bit o nhanh mod q (s'_q != s_q)
     trong khi s_p van dung, chu ky loi s' se lam lo khoa bi mat.
2. Co che toan hoc:
   - Theo mod p: s' == s_p (mod p)  =>  (s')^e - m chia het cho p.
   - Theo mod q: s' != s_q (mod q)  =>  (s')^e - m KHONG chia het cho q.
   - Chi can 1 chu ky loi s' va khoa cong khai (n, e), ke tan cong tinh:
       p = gcd((s')^e - m mod n, n)
       q = n / p  =>  phi(n) = (p - 1)(q - 1)  =>  d = e^(-1) mod phi(n)
3. Cach doc Output:
   - Thua so p khoi phuc bang gcd khop hoan toan voi p goc => n da bi phan tich.
4. Phong chong:
   - Verify-after-Sign: kiem tra s^e == m (mod n) truoc khi tra chu ky ra ngoai.
   - Dung RSA-PSS (padding ngau nhien) ket hop kiem tra nguoc sau CRT.""",

    "nt_rsa_attack_bb06": """\
[EXPLANATION — RSA BLEICHENBACHER '06 FORGERY (TASK E3)]
1. Boi canh & Lo hong:
   - RSASSA-PKCS1-v1_5 dinh dang khoi EM dai k byte (384B voi RSA-3072):
       EM = 0x00 || 0x01 || 0xFF ... 0xFF || 0x00 || DigestInfo(Hash(M))
   - Lo hong xay ra khi dung so mu nho e = 3 va bo xac minh long leo
     (Lax Verifier) chi kiem tra tu trai sang phai ma BO QUA cac byte rac
     nam sau DigestInfo.
2. Co che gia mao (KHONG can khoa bi mat d):
   - Ke tan cong xep phan dau hop le o cac byte cao, nhoi byte rac vao duoi:
       X = 0x00 || 0x01 || 0xFF...FF || 0x00 || DigestInfo || garbage  (< n)
       s_forge = ceil(cbrt(X))   (can bac 3 nguyen tren Z, khong can mod n)
   - Vi (s_forge)^3 < n, phep luy thua bac 3 khong bi tran modulo n; sai so
     lam tron chi anh huong vung garbage, giu nguyen ven 100% phan DigestInfo.
3. Cach doc Output:
   - Lax verifier    -> true (chap nhan chu ky gia mao).
   - Strict verifier -> false (phat hien thieu 0xFF va du byte rac).
4. Phong chong:
   - Strict Verification: tu dung lai toan bo khoi EM chuan dai du k byte roi
     so sanh tung byte bang ham hang thoi gian (CRYPTO_memcmp).
   - Dung e = 65537 va uu tien chuyen sang RSA-PSS.""",

    "nt_nonce_reuse_attack": """\
[EXPLANATION — ECDSA NONCE REUSE ATTACK (TASK E1)]
1. Boi canh & Lo hong (Wei25519 / SHA-256):
   - Khi ky hai thong diep khac nhau M1, M2 (bam z1 = H(M1), z2 = H(M2)):
       R  = k * G,   r = x_R mod n
       s1 = k^(-1) * (z1 + r * d) mod n
       s2 = k^(-1) * (z2 + r * d) mod n
   - Neu cung 1 nonce k bi dung lai, ca hai chu ky se co CHUNG gia tri r.
2. Co che toan hoc khoi phuc k va khoa bi mat d:
   - Tru hai phuong trinh de triet tieu (r * d):
       s1 - s2 == k^(-1) * (z1 - z2) (mod n)
   - Tinh lai nonce k:
       k = (z1 - z2) * (s1 - s2)^(-1) mod n
   - Thay k nguoc lai de giai ra khoa bi mat d:
       d = r^(-1) * (s1 * k - z1) mod n
3. Cach doc Output:
   - Chi tu 2 chu ky cong khai (r, s1), (r, s2) va M1, M2, ca k va d deu duoc
     khoi phuc chinh xac tung bit hex (luu y M1 phai khac M2 de s1 != s2).
4. Phong chong:
   - Dung Deterministic ECDSA (RFC 6979) dan xuat k tu (d, H(M)) qua HMAC-DRBG
     hoac hedged signing de tranh RNG yeu / trung lap nonce.""",

    "nt_mldsa_keygen": """\
[EXPLANATION — ML-DSA DETERMINISTIC KEYGEN FROM 32-BYTE SEED (FIPS 204)]
1. Co che dan xuat tat dinh:
   - Tu hat giong bi mat seed (xi) dung 32 byte:
       (rho, rho', K) = SHAKE256(xi || k || l)   (32B + 64B + 32B)
   - rho  -> ExpandA(rho) sinh ma tran cong khai A thuoc R_q^(k x l).
   - rho' -> sinh vector da thuc bi mat he so nho s1, s2.
   - Tinh t = A*s1 + s2, tach bit cao t1 = Power2Round(t) => pk = (rho || t1).
2. Kich thuoc khoa cong khai theo FIPS 204:
   - ML-DSA-44: 1,312 bytes | ML-DSA-65: 1,952 bytes | ML-DSA-87: 2,592 bytes.
3. Thu nghiem:
   - Bam Derive nhieu lan voi cung seed & parameter set => pk luon giong 100%.
   - Sua 1 ky tu hex trong seed => toan bo pk doi hoan toan (hieu ung tuyet lo).""",

    "nt_rejection_experiment": """\
[EXPLANATION — ML-DSA REJECTION SAMPLING EXPERIMENT (TASK E4)]
1. Mo hinh Fiat-Shamir with Aborts (ML-DSA-44):
   - Moi lan thu ky, bo ky chon mat na y ngau nhien trong [-gamma1 + 1, gamma1],
     tinh w = A*y, thach thuc c = H(mu || HighBits(w)) va vector phan hoi:
       z = y + c * s1
   - Bat buoc kiem tra dieu kien bien truoc khi xuat chu ky:
       ||z||_inf < gamma1 - beta   (voi beta = tau * eta; sai thi HUY & thu lai)
2. Hau qua neu BO QUA Rejection Sampling:
   - Mien gia tri cua z bi dich chuyen theo dung dau cua (c * s1).
   - Phan bo z KHONG con doc lap voi khoa bi mat s1 => thong ke dau/tuong quan
     tren nhieu chu ky se lam ro ri dan cac he so bi mat cua s1.
   - Khi BAT rejection, moi z duoc chap nhan nam trong mien giao doi xung,
     dam bao phan bo dong deu (statistical zero-knowledge).
3. Cach doc Output:
   - Rejection tries: so lan thu trung binh (~4-5 lan/chu ky tren ML-DSA-44).
   - Sign leakage: khi bo rejection, ty le trung dau vuot ro ret muc ngau nhien
     50%; khi bat rejection, ro ri bien mat va quay ve muc trung tinh.""",
}


def parse_hex(text):
    text = "".join(text.split())
    if text.startswith(("0x", "0X")):
        text = text[2:]
        if not text:
            raise ValueError("Enter hex digits after 0x.")
    if len(text) % 2:
        raise ValueError("Use two hex digits per byte.")
    try:
        return bytes.fromhex(text)
    except ValueError:
        raise ValueError("Hex input accepts only 0–9, A–F and spaces.") from None


def native_path(path):
    if not WINDOWS:
        return os.fsencode(path)
    raw = str(path).encode("mbcs")
    if raw.decode("mbcs") != str(path):
        raise ValueError("The DLL cannot read this path. Choose a folder with an ASCII name.")
    return raw


def library_dir():
    builds = ("window_gcc", "window_clang", "window_msvc") if WINDOWS else ("ubuntu_gcc", "ubuntu_clang")
    folders = [SRC.parent / "build" / build / "lib" for build in builds]
    if os.environ.get("LAB6_LIB_DIR"):
        folders = [Path(os.environ["LAB6_LIB_DIR"]).resolve()]
    names = ["nt_" + a + ".dll" if WINDOWS else "libnt_" + a + ".so"
             for a in ("rsa", "ecdsa", "mldsa")]
    for folder in folders:
        if all((folder / name).is_file() for name in names):
            return folder, names
    raise FileNotFoundError("Build nt_rsa, nt_ecdsa and nt_mldsa first, or set LAB6_LIB_DIR "
                            "to the folder containing all three libraries.")


def stage_input_path(path, tmp_dir, filename="input.key"):
    try:
        return native_path(path)
    except (UnicodeError, ValueError):
        copy = Path(tmp_dir) / filename
        copy.write_bytes(path.read_bytes())
        return native_path(copy)


def fixed_font():
    return QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)


def _convert_bool_line(line):
    """Convert trailing boolean flags ': 0' / ': 1' (with optional '(...)') to false / true."""
    match = re.match(r"^(.+?)(:\s+)([01])(\s+\([^)]*\))?\s*$", line)
    if not match:
        return line
    label, _, val, suffix = match.groups()
    low = label.strip().lower()
    if _NUMERIC_KEY_RE.search(low) or low in _NUMERIC_EXACT_KEYS:
        return line
    bool_str = "true" if val == "1" else "false"
    return f"{label.rstrip()}: {bool_str}{suffix or ''}"


def format_demo_output(text, func_name=""):
    """Put each demo field on its own line and convert boolean 0/1 flags to false/true."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    if func_name == "nt_nonce_reuse_attack":
        normalized = normalized.replace("Message 1: Message 2: ", "")

    rows = []
    for raw_line in normalized.split("\n"):
        line = raw_line.strip()
        if not line:
            continue
        # Split inline multi-item rows separated by ' | ', '; label:', or 2+ spaces before 'label:'.
        parts = re.split(r"\s+\|\s+", line)
        for part in parts:
            subparts = re.split(r";\s+(?=[A-Za-z][^:\n;()]{0,40}:)", part)
            for subpart in subparts:
                items = re.split(r"(?<!:)(?<=\S)\s{2,}(?=[A-Za-z][^:\n]{0,40}:)", subpart)
                for item in items:
                    cleaned = item.strip()
                    if cleaned:
                        rows.append(_convert_bool_line(cleaned))
    return "\n".join(rows)


def append_log(editor, block):
    """Append a demo log block and scroll to the start of the newly added block."""
    existing = editor.toPlainText().rstrip()
    separator = "\n\n" + ("-" * 74) + "\n\n"
    if existing:
        start_pos = len(existing) + len(separator)
        editor.setPlainText(existing + separator + block)
    else:
        start_pos = 0
        editor.setPlainText(block)
    cursor = editor.textCursor()
    cursor.setPosition(start_pos)
    editor.setTextCursor(cursor)
    editor.ensureCursorVisible()


class Libraries:
    def __init__(self):
        self.folder, names = library_dir()
        self.directories = []
        if WINDOWS:
            compiler = self.folder.parent.name.removeprefix("window_")
            openssl = SRC.parents[2] / "libs" / "openssl-4.0.2" / compiler
            cache = self.folder.parent / "CMakeCache.txt"
            if cache.is_file():
                for line in cache.read_text(encoding="utf-8").splitlines():
                    if line.startswith("OPENSSL_ROOT_DIR:"):
                        openssl = Path(line.split("=", 1)[1])
                        break
            for directory in (self.folder, openssl / "bin", Path("C:/msys64/mingw64/bin")):
                if directory.is_dir():
                    self.directories.append(os.add_dll_directory(str(directory)))
            crypto = openssl / "bin" / "libcrypto-4-x64.dll"
            if crypto.is_file():
                self.crypto = ct.CDLL(str(crypto))

        self.rsa, self.ec, self.ml = [ct.CDLL(str(self.folder / name)) for name in names]
        data, size, integer = ct.c_char_p, ct.c_size_t, ct.c_int
        out, length = ct.POINTER(ct.c_char), ct.POINTER(size)

        def bind(function, *args, restype=integer):
            function.argtypes = args
            function.restype = restype

        bind(self.rsa.nt_rsa_keygen, data, integer, ct.c_ulong)
        bind(self.ec.nt_ecdsa_keygen, data, data)
        bind(self.ml.nt_mldsa_keygen_file, integer, data)
        bind(self.ml.nt_mldsa_keygen, integer, data, out, length)
        for sign, verify in ((self.rsa.nt_rsa_sign, self.rsa.nt_rsa_verify),
                             (self.ec.nt_ecdsa_sign, self.ec.nt_ecdsa_verify)):
            bind(sign, data, data, data, size, out, length)
            bind(verify, data, data, data, size, data, size)
        bind(self.ml.nt_mldsa_sign, integer, data, data, size, data, size, integer, out, length)
        bind(self.ml.nt_mldsa_verify, integer, data, size, data, size, data, size, data, size)

        # Optional Task E / experiment exports
        for lib, name in ((self.rsa, "nt_rsa_attack_crt_fault"),
                          (self.rsa, "nt_rsa_attack_bb06"),
                          (self.ec, "nt_nonce_reuse_attack"),
                          (self.ml, "nt_rejection_experiment")):
            if hasattr(lib, name):
                bind(getattr(lib, name))

    def generate(self, algorithm, parameter, target):
        # Keep each DLL's native key files. Publish them only after generation succeeds.
        if algorithm == "rsa":
            targets = [target / "private.txt", target / "public.txt"]
        else:
            targets = [target]
        for path in targets:
            if path.exists():
                raise FileExistsError(f"{path.name} already exists. Choose a new location.")
        with TemporaryDirectory(prefix="lab6-") as tmp:
            folder = Path(tmp)
            key = folder / "key.txt"
            if algorithm == "rsa":
                ok = self.rsa.nt_rsa_keygen(native_path(folder), parameter, 65537)
                sources = [folder / "private.txt", folder / "public.txt"]
            elif algorithm == "ec":
                ok = self.ec.nt_ecdsa_keygen(parameter.encode(), native_path(key))
                sources = [key]
            else:
                ok = self.ml.nt_mldsa_keygen_file(parameter, native_path(key))
                sources = [key]
            if not ok:
                raise ValueError("Key generation failed.")
            contents = [source.read_bytes() for source in sources]
            created = []
            try:
                for path, content in zip(targets, contents):
                    with open(path, "xb", opener=lambda p, flags: os.open(p, flags, 0o600)) as f:
                        created.append(path)
                        f.write(content)
            except OSError:
                for path in created:
                    path.unlink(missing_ok=True)
                raise
        return targets

    def process(self, algorithm, parameter, option, key, message, signature, context, deterministic):
        # None means sign. A supplied signature always means verify.
        signing = signature is None
        buf = ct.create_string_buffer(4627)
        n = ct.c_size_t(len(buf))
        if not key.is_file():
            raise ValueError("Select a key file first.")
        if isinstance(message, Path):
            message = message.read_bytes()
        fields = {}
        for line in key.read_text(encoding="utf-8-sig").splitlines():
            name, sep, value = line.partition("=")
            if sep:
                fields[name.strip()] = value.strip()

        if algorithm == "ml":
            if fields.get("type") != f"ML-DSA-{parameter}":
                raise ValueError("Select the ML-DSA parameter set matching the key.")
            if len(context) > 255:
                raise ValueError("The context must be at most 255 UTF-8 bytes.")
            public = parse_hex(fields.get("pub", ""))
            if len(public) != PUBLIC_SIZE[parameter]:
                raise ValueError("Invalid ML-DSA public key.")
            if signing:
                seed = parse_hex(fields.get("seed", ""))
                if len(seed) != 32:
                    raise ValueError("Signing requires a key with a 32-byte secret seed.")
                ok = self.ml.nt_mldsa_keygen(parameter, seed, buf, ct.byref(n))
                if not ok or buf.raw[:n.value] != public:
                    raise ValueError("The public key does not match the seed.")
                n.value = len(buf)
                ok = self.ml.nt_mldsa_sign(parameter, seed, message, len(message), context,
                                           len(context), deterministic, buf, ct.byref(n))
            else:
                if len(signature) != SIGNATURE_SIZE[parameter]:
                    return False
                return self.ml.nt_mldsa_verify(parameter, public, len(public), message, len(message),
                                               context, len(context), signature, len(signature)) == 1
        else:
            if algorithm == "rsa":
                if not fields.get("n") or not fields.get("e"):
                    raise ValueError("Select an RSA key in Lab 6 text format.")
                if int(fields["n"], 16).bit_length() != parameter:
                    raise ValueError("Select the key size matching the RSA key.")
                sign, verify = self.rsa.nt_rsa_sign, self.rsa.nt_rsa_verify
            else:
                curve = fields.get("curve", "")
                aliases = {"explicit": "Wei25519", "secp384r1": "P-384"}
                if aliases.get(curve, curve) != parameter:
                    raise ValueError("Select the curve matching the ECDSA key.")
                sign, verify = self.ec.nt_ecdsa_sign, self.ec.nt_ecdsa_verify
            if signing and not fields.get("d"):
                raise ValueError("Signing requires a private key.")
            # C++ uses narrow file paths. Stage a copy if Windows cannot encode the name.
            with TemporaryDirectory(prefix="lab6-") as tmp:
                path = stage_input_path(key, tmp, "key.txt")
                args = (option, path, message, len(message))
                if not signing:
                    result = verify(*args, signature, len(signature))
                    if result < 0:
                        raise ValueError("Check the ECDSA key and DER signature format.")
                    return result == 1
                ok = sign(*args, buf, ct.byref(n))
        if not ok or not 0 < n.value <= len(buf):
            raise ValueError("Signing failed. Check the private key and settings.")
        return buf.raw[:n.value]

    def mldsa_keygen_from_seed(self, parameter, seed):
        if len(seed) != 32:
            raise ValueError("Seed must be exactly 32 bytes (64 hex digits).")
        buf = ct.create_string_buffer(PUBLIC_SIZE[parameter])
        n = ct.c_size_t(len(buf))
        start = time.perf_counter()
        ok = self.ml.nt_mldsa_keygen(parameter, seed, buf, ct.byref(n))
        elapsed = time.perf_counter() - start
        if not ok or n.value != PUBLIC_SIZE[parameter]:
            raise ValueError("nt_mldsa_keygen failed.")
        return ("pk", parameter, seed, buf.raw[:n.value], elapsed)

    def run_demo(self, lib_key, func_name, stdin_text=""):
        if (lib_key, func_name) not in DEMO_EXPORTS:
            raise ValueError(f"Unsupported demo API: {func_name}")
        lib = getattr(self, lib_key)
        if not hasattr(lib, func_name):
            raise ValueError(f"{func_name} is not exported by the loaded library.")
        env = os.environ.copy()
        env["LAB6_LIB_DIR"] = str(self.folder)
        cmd = [sys.executable, str(Path(__file__).resolve()), "--run-demo", lib_key, func_name]
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        start = time.perf_counter()
        proc = subprocess.run(
            cmd,
            input=stdin_text,
            text=True,
            encoding="utf-8",
            errors="replace",
            capture_output=True,
            env=env,
            timeout=180,
            creationflags=creationflags,
        )
        elapsed = time.perf_counter() - start
        output = proc.stdout or ""
        if proc.stderr:
            output = (output + "\n" + proc.stderr).strip()
        if proc.returncode != 0:
            raise ValueError(output or f"{func_name} returned exit code {proc.returncode}.")
        return ("demo", func_name, elapsed, output.strip())


class Job(QThread):
    """Run one DLL operation without blocking Qt's event loop."""

    def __init__(self, function, args):
        super().__init__()
        self.function = function
        self.args = args
        self.result = None
        self.error = ""

    def run(self):
        try:
            self.result = self.function(*self.args)
        except Exception as exc:
            self.error = str(exc) or "Operation failed."


class SignatureTab:
    def __init__(self, window, algorithm):
        self.window = window
        self.algorithm = algorithm
        ui = self.field
        ui("Generate").clicked.connect(self.generate)
        ui("BrowseKey").clicked.connect(lambda: self.browse("Key"))
        ui("BrowseFile").clicked.connect(lambda: self.browse("File"))
        if algorithm == "rsa":
            ui("BrowsePublic").clicked.connect(lambda: self.browse("Public"))
            ui("Public").textChanged.connect(self.reset)
        elif algorithm == "ec":
            ui("Parameter").currentIndexChanged.connect(ui("Option").setCurrentIndex)
        else:
            ui("Context").textChanged.connect(self.reset)
            ui("Deterministic").toggled.connect(self.reset)
        if algorithm != "ml":
            ui("Option").currentIndexChanged.connect(self.reset)
        ui("Key").textChanged.connect(self.reset)
        ui("Parameter").currentIndexChanged.connect(self.reset)
        ui("Mode").currentIndexChanged.connect(self.change_mode)
        ui("File").textChanged.connect(self.update_message)
        ui("Message").textChanged.connect(self.update_message)
        ui("Signature").textChanged.connect(self.update_signature)
        ui("Signature").setFont(fixed_font())
        ui("Load").clicked.connect(self.load_signature)
        ui("Save").clicked.connect(self.save_signature)
        ui("Copy").clicked.connect(self.copy_signature)
        ui("Clear").clicked.connect(ui("Signature").clear)
        ui("Sign").clicked.connect(lambda: self.process(True))
        ui("Verify").clicked.connect(lambda: self.process(False))
        self.change_mode()
        self.update_signature()
        self.status("Generate or select a key to get started.")

    def field(self, name):
        return getattr(self.window, self.algorithm + name)

    def status(self, text):
        self.field("Status").setText(text)

    def reset(self):
        self.status("")

    def parameter(self):
        value = self.field("Parameter").currentText()
        if self.algorithm == "rsa":
            return int(value.split()[0])
        if self.algorithm == "ml":
            return int(value.split("-")[-1])
        return value

    def browse(self, name):
        filters = "All files (*)" if name == "File" else "Lab 6 keys (*.txt);;All files (*)"
        path, _ = QFileDialog.getOpenFileName(self.window, "Open file", "", filters)
        if path:
            self.field(name).setText(path)

    def generate(self):
        if self.algorithm == "rsa":
            target = QFileDialog.getExistingDirectory(self.window, "Folder for private.txt and public.txt")
        else:
            target, _ = QFileDialog.getSaveFileName(
                self.window, "Create a new key file", f"{self.field('Parameter').currentText()}.txt",
                "Lab 6 key (*.txt)", options=QFileDialog.Option.DontConfirmOverwrite)
        if target:
            self.window.start(self, "Generating keys…", self.window.libs.generate,
                              self.algorithm, self.parameter(), Path(target))

    def change_mode(self):
        ui = self.field
        mode = ui("Mode").currentText()
        ui("File").setEnabled(mode == "File")
        ui("BrowseFile").setEnabled(mode == "File")
        ui("Message").setVisible(mode != "File")
        ui("Message").setPlaceholderText("Example: 00 ff 41 42 or 0x00ff4142" if mode == "Hex"
                                         else "Type or paste a message here.")
        self.update_message()

    def message(self):
        mode = self.field("Mode").currentText()
        if mode == "File":
            path = Path(self.field("File").text())
            if not path.is_file():
                raise ValueError("Select a message file.")
            return path
        text = self.field("Message").toPlainText()
        return parse_hex(text) if mode == "Hex" else text.encode("utf-8")

    def update_message(self):
        self.reset()
        try:
            message = self.message()
            count = message.stat().st_size if isinstance(message, Path) else len(message)
            self.field("Bytes").setText(f"{count:,} bytes")
        except (ValueError, OSError) as exc:
            self.field("Bytes").setText("—")
            self.status(str(exc))

    def update_signature(self):
        self.reset()
        try:
            size = len(parse_hex(self.field("Signature").toPlainText()))
            self.field("Size").setText(f"{size:,} bytes")
        except ValueError:
            size = 0
            self.field("Size").setText("Invalid hex")
        for name in ("Copy", "Save", "Verify"):
            self.field(name).setEnabled(size > 0)

    def load_signature(self):
        path, _ = QFileDialog.getOpenFileName(self.window, "Open signature", "",
                                               "Signatures (*.sig *.bin *.der *.hex);;All files (*)")
        if not path:
            return
        try:
            source = Path(path)
            if source.suffix.lower() == ".hex":
                data = parse_hex(source.read_text(encoding="utf-8-sig"))
            else:
                data = source.read_bytes()
            if not data or len(data) > 4627:
                raise ValueError("Choose a non-empty signature of at most 4627 bytes.")
            self.field("Signature").setPlainText(data.hex())
            self.status("Signature loaded. Click Verify to check it.")
        except (OSError, ValueError) as exc:
            self.status(str(exc))

    def save_signature(self):
        path, selected = QFileDialog.getSaveFileName(self.window, "Save signature", "signature",
                                                      "Binary signature (*.sig);;Hex text (*.hex)")
        if not path:
            return
        try:
            target = Path(path)
            if not target.suffix:
                target = target.with_suffix(".hex" if "*.hex" in selected else ".sig")
                if target.exists():
                    raise FileExistsError("Choose a new file name.")
            protected = ["Key", "Public"] if self.algorithm == "rsa" else ["Key"]
            if self.field("Mode").currentText() == "File":
                protected.append("File")
            for name in protected:
                value = self.field(name).text()
                if value and Path(value).resolve() == target.resolve():
                    raise ValueError("Choose a different file from the key or message.")
            data = parse_hex(self.field("Signature").toPlainText())
            if target.suffix.lower() == ".hex":
                target.write_text(data.hex(), encoding="ascii")
            else:
                target.write_bytes(data)
            self.status(f"Saved {target.name}.")
        except (OSError, ValueError) as exc:
            self.status(str(exc))

    def copy_signature(self):
        data = parse_hex(self.field("Signature").toPlainText())
        QApplication.clipboard().setText(data.hex())
        self.status("Signature copied as hex.")

    def process(self, signing):
        ui = self.field
        try:
            message = self.message()
            signature = None if signing else parse_hex(ui("Signature").toPlainText())
            key = ui("Public") if self.algorithm == "rsa" and not signing else ui("Key")
            option, context, deterministic = b"", b"", False
            if self.algorithm == "rsa":
                option = b"pss" if ui("Option").currentIndex() == 0 else b"pkcs1"
            elif self.algorithm == "ec":
                option = ui("Option").currentText().replace("-", "").encode("ascii")
            else:
                context = ui("Context").text().encode("utf-8")
                deterministic = ui("Deterministic").isChecked()
            self.window.start(self, "Signing…" if signing else "Verifying…",
                              self.window.libs.process, self.algorithm, self.parameter(), option,
                              Path(key.text()), message, signature, context, deterministic)
        except (ValueError, OSError) as exc:
            self.status(str(exc))

    def complete(self, result):
        if isinstance(result, list):
            self.field("Key").setText(str(result[0]))
            if self.algorithm == "rsa":
                self.field("Public").setText(str(result[1]))
            self.field("Signature").clear()
            self.status("Keys generated. Keep the private key file confidential.")
        elif isinstance(result, bytes):
            self.field("Signature").setPlainText(result.hex())
            self.status("Message signed. You can now verify or save the signature.")
        else:
            self.status("Signature VALID" if result else "Signature INVALID")


class RsaDemoTab:
    """Bind to rsaDemoTab widgets loaded from signature_tool.ui."""

    def __init__(self, window):
        self.window = window
        window.rsaDemoCrt.clicked.connect(lambda: self.run_attack("nt_rsa_attack_crt_fault"))
        window.rsaDemoBb06.clicked.connect(lambda: self.run_attack("nt_rsa_attack_bb06"))
        window.rsaDemoOutput.setFont(fixed_font())
        window.rsaDemoCopy.clicked.connect(self.copy_output)
        window.rsaDemoClear.clicked.connect(window.rsaDemoOutput.clear)

    def status(self, text):
        self.window.rsaDemoStatus.setText(text)

    def copy_output(self):
        QApplication.clipboard().setText(self.window.rsaDemoOutput.toPlainText())
        self.status("Output copied.")

    def run_attack(self, func_name):
        self.window.start(
            self,
            f"Running {func_name}()…",
            self.window.libs.run_demo,
            "rsa",
            func_name,
        )

    def complete(self, result):
        _, func_name, elapsed, text = result
        formatted = format_demo_output(text, func_name)
        explanation = DEMO_EXPLANATIONS.get(func_name, "")
        block = f"=== {func_name}() [{elapsed:.2f} s] ===\n{formatted}"
        if explanation:
            block += f"\n\n{explanation}"
        append_log(self.window.rsaDemoOutput, block)
        self.status(f"{func_name}() completed in {elapsed:.2f} s.")


class EcdsaDemoTab:
    """Bind to ecDemoTab widgets loaded from signature_tool.ui."""

    def __init__(self, window):
        self.window = window
        self._last_pair = ("", "")
        window.ecDemoRun.clicked.connect(self.run_attack)
        window.ecDemoOutput.setFont(fixed_font())
        window.ecDemoCopy.clicked.connect(self.copy_output)
        window.ecDemoClear.clicked.connect(window.ecDemoOutput.clear)

    def status(self, text):
        self.window.ecDemoStatus.setText(text)

    def copy_output(self):
        QApplication.clipboard().setText(self.window.ecDemoOutput.toPlainText())
        self.status("Output copied.")

    def run_attack(self):
        m1 = self.window.ecDemoMsg1.text().replace("\r", " ").replace("\n", " ")
        m2 = self.window.ecDemoMsg2.text().replace("\r", " ").replace("\n", " ")
        if not m1 or not m2:
            self.status("Enter both Message 1 and Message 2.")
            return
        if m1 == m2:
            self.status("Message 1 and Message 2 must be different (otherwise s1 == s2).")
            return
        self._last_pair = (m1, m2)
        # ecdsa::nonce_reuse_attack calls flush_line() before each getline(cin, ...).
        stdin_payload = f"\n{m1}\n\n{m2}\n"
        self.window.start(
            self,
            "Running nt_nonce_reuse_attack()…",
            self.window.libs.run_demo,
            "ec",
            "nt_nonce_reuse_attack",
            stdin_payload,
        )

    def complete(self, result):
        _, func_name, elapsed, text = result
        formatted = format_demo_output(text, func_name)
        m1, m2 = self._last_pair
        explanation = DEMO_EXPLANATIONS.get(func_name, "")
        block = (
            f"=== {func_name}() [{elapsed:.2f} s] ===\n"
            f"Message 1: {m1}\n"
            f"Message 2: {m2}\n"
            f"{formatted}"
        )
        if explanation:
            block += f"\n\n{explanation}"
        append_log(self.window.ecDemoOutput, block)
        self.status(f"{func_name}() completed in {elapsed:.2f} s.")


class MldsaDemoTab:
    """Bind to mlDemoTab widgets loaded from signature_tool.ui."""

    def __init__(self, window):
        self.window = window
        window.mlSeedInput.setFont(fixed_font())
        window.mlSeedInput.setText(secrets.token_hex(32))
        window.mlSeedPkOutput.setFont(fixed_font())
        window.mlDemoOutput.setFont(fixed_font())
        window.mlSeedRandom.clicked.connect(self.random_seed)
        window.mlSeedDerive.clicked.connect(self.derive_pk)
        window.mlSeedPkCopy.clicked.connect(self.copy_pk)
        window.mlExpRun.clicked.connect(self.run_experiment)
        window.mlDemoCopy.clicked.connect(self.copy_log)
        window.mlDemoClear.clicked.connect(window.mlDemoOutput.clear)

    def status(self, text):
        self.window.mlDemoStatus.setText(text)

    def random_seed(self):
        self.window.mlSeedInput.setText(secrets.token_hex(32))
        self.status("Generated random 32-byte seed.")

    def copy_pk(self):
        text = self.window.mlSeedPkOutput.toPlainText().strip()
        if text:
            QApplication.clipboard().setText(text)
            self.status("Public key hex copied.")

    def copy_log(self):
        QApplication.clipboard().setText(self.window.mlDemoOutput.toPlainText())
        self.status("Experiment output copied.")

    def derive_pk(self):
        try:
            seed = parse_hex(self.window.mlSeedInput.text())
            level = int(self.window.mlSeedParam.currentText().split("-")[-1])
            self.window.start(
                self,
                f"Deriving ML-DSA-{level} public key…",
                self.window.libs.mldsa_keygen_from_seed,
                level,
                seed,
            )
        except ValueError as exc:
            self.status(str(exc))

    def run_experiment(self):
        self.window.start(
            self,
            "Running nt_rejection_experiment() (may take a few seconds)…",
            self.window.libs.run_demo,
            "ml",
            "nt_rejection_experiment",
        )

    def complete(self, result):
        kind = result[0]
        if kind == "pk":
            _, level, seed, pk, elapsed = result
            pk_hex = pk.hex()
            self.window.mlSeedPkOutput.setPlainText(pk_hex)
            self.window.mlSeedPkSize.setText(f"{len(pk):,} bytes (ML-DSA-{level})")
            block = (
                f"=== nt_mldsa_keygen(ML-DSA-{level}) [{elapsed * 1000:.2f} ms] ===\n"
                f"seed (32 B): {seed.hex()}\n"
                f"public key size: {len(pk):,} bytes\n"
                f"public key matches FIPS 204 size: true\n"
                f"public key preview: {pk_hex[:32]}...{pk_hex[-16:]}\n\n"
                f"{DEMO_EXPLANATIONS['nt_mldsa_keygen']}"
            )
            append_log(self.window.mlDemoOutput, block)
            self.status(f"nt_mldsa_keygen succeeded ({len(pk):,} bytes).")
        elif kind == "demo":
            _, func_name, elapsed, text = result
            formatted = format_demo_output(text, func_name)
            explanation = DEMO_EXPLANATIONS.get(func_name, "")
            block = f"=== {func_name}() [{elapsed:.2f} s] ===\n{formatted}"
            if explanation:
                block += f"\n\n{explanation}"
            append_log(self.window.mlDemoOutput, block)
            self.status(f"{func_name}() completed in {elapsed:.2f} s.")


class SignatureTool(QMainWindow):
    def __init__(self):
        super().__init__()
        uic.loadUi(str(SRC / "signature_tool.ui"), self)
        self.libs = Libraries()
        self.pages = [SignatureTab(self, name) for name in ("rsa", "ec", "ml")]
        self._build_subtabs()
        self.job = None
        self.statusbar.showMessage(f"Libraries loaded from {self.libs.folder}")

    def _build_subtabs(self):
        self.subtabs = {
            "rsa": self.rsaSubtabs,
            "ec": self.ecSubtabs,
            "ml": self.mlSubtabs,
        }
        self.demo_pages = [
            RsaDemoTab(self),
            EcdsaDemoTab(self),
            MldsaDemoTab(self),
        ]

    def start(self, page, text, function, *args):
        if self.job is not None:
            return
        self.active = page
        page.status(text)
        self.tabs.setEnabled(False)
        self.setCursor(Qt.CursorShape.BusyCursor)
        self.job = Job(function, args)
        self.job.finished.connect(self.finish)
        self.job.start()

    def finish(self):
        job = self.job
        self.job = None
        self.unsetCursor()
        self.tabs.setEnabled(True)
        if job.error:
            self.active.status(job.error)
        else:
            self.active.complete(job.result)
        job.deleteLater()

    def closeEvent(self, event):
        if self.job is not None:
            self.active.status("Please wait for the current operation to finish.")
            event.ignore()
        else:
            event.accept()


def run_demo_cli(lib_key, func_name):
    if (lib_key, func_name) not in DEMO_EXPORTS:
        print(f"Unsupported demo API: {lib_key}.{func_name}", file=sys.stderr)
        return 2
    libs = Libraries()
    lib = getattr(libs, lib_key)
    fn = getattr(lib, func_name)
    ok = fn()
    return 0 if ok == 1 else 1


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--run-demo":
        sys.exit(run_demo_cli(sys.argv[2], sys.argv[3]))

    app = QApplication(sys.argv)
    try:
        window = SignatureTool()
    except (OSError, AttributeError) as error:
        QMessageBox.critical(None, "Cannot load Lab 6", str(error))
        sys.exit(1)
    window.show()
    sys.exit(app.exec())