import ctypes
import os
import sys
from ctypes import (
    CDLL, POINTER, byref, c_char_p, c_int, c_size_t, c_ubyte, c_void_p
)

from PyQt6 import uic
from PyQt6.QtWidgets import (
    QApplication, QFileDialog, QMainWindow, QMessageBox
)

# ============================================================
# 1. LOAD THE LIBRARY & DEPENDENCIES
# ============================================================
cwd = os.path.dirname(os.path.abspath(__file__))

if sys.platform == "win32":
    LIB_NAME = "librsa_core.dll"
    BUILD_SUBDIR = ["window_gcc", "window_clang", "window_msvc"]
    EXTRA_DLL = [r"C:\\msys64\\mingw64\\bin",
                 r"D:\\UIT\\NT219_MMH\\libs\\openssl-4.0.2\\gcc\\bin"]
    
elif sys.platform == "linux":
    LIB_NAME = "librsa_core.so"
    BUILD_SUBDIR = ["ubuntu_gcc", "ubuntu_clang"]
    EXTRA_DLL = ["/usr/lib/"]

def _find_lib() -> str:
    lab_dir = os.path.abspath(os.path.join(cwd, ".."))
    for sub in BUILD_SUBDIR:
        file = os.path.join(lab_dir, "build", sub, "lib", LIB_NAME)
        if os.path.isfile(file):
            return file
    raise FileNotFoundError(
        f"Không tìm thấy {LIB_NAME}. Build trước hoặc đặt biến môi trường AES_CORE_LIB."
    ) 

DLL_PATH = _find_lib()

dll_directory_handles = []
if sys.platform == "win32":
    for d in [os.path.dirname(DLL_PATH), *EXTRA_DLL_DIRS]:
        if os.path.isdir(d):
            dll_directory_handles.append(os.add_dll_directory(d))

try:
    rsa_lib = CDLL(DLL_PATH)
except OSError as e:
    raise RuntimeError(f"Không thể load {DLL_PATH}.\nChi tiết: {e}")

# ============================================================
# 2. DECLARE THE C API SIGNATURES
# ============================================================
P = POINTER(c_ubyte)
PP = POINTER(P)
S = c_size_t
PS = POINTER(S)

rsa_lib.nt_bn_op.argtypes = [c_char_p, c_char_p, c_char_p, c_char_p, POINTER(c_void_p)]
rsa_lib.nt_bn_op.restype = c_int


rsa_lib.nt_rsa_keygen.argtypes = [c_int, c_char_p]
rsa_lib.nt_rsa_keygen.restype = c_int

rsa_lib.nt_rsa_oaep_encrypt.argtypes = [c_char_p, P, S, PP, PS]
rsa_lib.nt_rsa_oaep_encrypt.restype = c_int

rsa_lib.nt_rsa_oaep_decrypt.argtypes = [c_char_p, P, S, PP, PS]
rsa_lib.nt_rsa_oaep_decrypt.restype = c_int

rsa_lib.nt_rsa_encrypt_file.argtypes = [c_char_p, c_char_p, c_char_p]
rsa_lib.nt_rsa_encrypt_file.restype = c_int

rsa_lib.nt_rsa_decrypt_file.argtypes = [c_char_p, c_char_p, c_char_p]
rsa_lib.nt_rsa_decrypt_file.restype = c_int

rsa_lib.nt_rsa_kem_encrypt_file.argtypes = [c_char_p, c_char_p, c_char_p]
rsa_lib.nt_rsa_kem_encrypt_file.restype = c_int

rsa_lib.nt_rsa_kem_decrypt_file.argtypes = [c_char_p, c_char_p, c_char_p]
rsa_lib.nt_rsa_kem_decrypt_file.restype = c_int

rsa_lib.nt_rsa_free.argtypes = [P, S]
rsa_lib.nt_rsa_free.restype = None

rsa_lib.nt_bn_free.argtypes = [c_void_p]
rsa_lib.nt_bn_free.restype = None

rsa_lib.nt_rand_bytes.argtypes = [P, S]
rsa_lib.nt_rand_bytes.restype = c_int

# Exit code 
ST_OK, ST_USAGE, ST_IO, ST_FORMAT, ST_CRYPTO, ST_INTERNAL = range(6)

_STATUS_MSG = {
    ST_USAGE: "Invalid Parameters / Data",
    ST_IO: "File I/O Error",
    ST_FORMAT: "Invalid Format",
    ST_CRYPTO: "Crypto Error",
    ST_INTERNAL: "Internal Library Error",
}


# ============================================================
# 3. PYTHON WRAPPER
# ============================================================
class RsaError(Exception):
    """Loi do thu vien rsa_core tra ve"""

    def __init__(self, rc: int, where: str):
        self.rc = rc
        self.where = where
        detail = _STATUS_MSG.get(rc, f"ma loi khong xac dinh: {rc}")
        super().__init__(f"{where} that bai (rc={rc}): {detail}")


class rsa_core:
    KEY_BITS = (3072, 4096)

    # ---------- Memory ----------
    @staticmethod
    def _buf(data: bytes):
        if not data:
            return None, 0
        return (c_ubyte * len(data)).from_buffer_copy(data), len(data)

    @staticmethod
    def _take(ptr, n: int) -> bytes:
        """Copy du lieu do C cap phat (OPENSSL_malloc) roi giai phong bang nt_rsa_free."""
        if not ptr:
            return b""
        try:
            return ctypes.string_at(ptr, n) if n else b""
        finally:
            rsa_lib.nt_rsa_free(ctypes.cast(ptr, P), n)

    # ---------- Task A: so hoc BIGNUM ----------
    BN_OPS = [
        ("(a + b) mod m", "add"),
        ("(a - b) mod m", "sub"),
        ("(a * b) mod m", "mul"),
        ("a ^ b mod m", "exp"),
        ("a ^ -1 mod m", "inv"),
        ("gcd(a, b)", "gcd"),
    ]

    @staticmethod
    def bn_op(op: str, a: str, b: str, m: str):
        """Tra ve (dec, hex). Chuoi ket qua do C cap phat, giai phong bang nt_bn_free."""
        out = c_void_p()
        rc = rsa_lib.nt_bn_op(op.encode(), a.encode(), b.encode(), m.encode(), byref(out))
        if rc != ST_OK:
            if op == "inv" and rc == ST_CRYPTO:
                raise ValueError("Khong ton tai nghich dao modulo (gcd(a, m) != 1)")
            raise RsaError(rc, "Phep toan BIGNUM")
        try:
            dec, hx = ctypes.string_at(out).decode().split("\n")
        finally:
            rsa_lib.nt_bn_free(out)
        return dec, hx

    # ---------- Genkey AES / IV ----------
    @staticmethod
    def random_bytes(n: int) -> bytes:
        buf = (c_ubyte * n)()
        rc = rsa_lib.nt_rand_bytes(buf, n)
        if rc != ST_OK:
            raise RsaError(rc, "Sinh byte ngau nhien")
        return bytes(buf)

    # ---------- Task B: key generation ----------
    @classmethod
    def keygen(cls, bits: int, out_dir: str):
        if bits not in cls.KEY_BITS:
            raise ValueError("Bits phai la 3072 hoac 4096")
        if not out_dir:
            raise ValueError("Vui long chon thu muc dau ra")
        os.makedirs(out_dir, exist_ok=True)
        rc = rsa_lib.nt_rsa_keygen(bits, out_dir.encode())
        if rc != ST_OK:
            raise RsaError(rc, "Sinh khoa RSA")

    # ---------- Task C: RSA-OAEP truc tiep tren buffer ----------
    @classmethod
    def oaep_encrypt(cls, pub_path: str, pt: bytes) -> bytes:
        if not pub_path:
            raise ValueError("Vui long chon Public key")
        pb, pl = cls._buf(pt)
        out_p, out_n = P(), S(0)
        rc = rsa_lib.nt_rsa_oaep_encrypt(pub_path.encode(), pb, pl, byref(out_p), byref(out_n))
        if rc != ST_OK:
            raise RsaError(rc, "Ma hoa OAEP")
        return cls._take(out_p, out_n.value)

    @classmethod
    def oaep_decrypt(cls, priv_path: str, ct: bytes) -> bytes:
        if not priv_path:
            raise ValueError("Vui long chon Private key")
        cb, cl = cls._buf(ct)
        out_p, out_n = P(), S(0)
        rc = rsa_lib.nt_rsa_oaep_decrypt(priv_path.encode(), cb, cl, byref(out_p), byref(out_n))
        if rc != ST_OK:
            raise RsaError(rc, "Giai ma OAEP")
        return cls._take(out_p, out_n.value)

    # ---------- Task D: Hybrid RSA-OAEP + rsa-256-GCM (file) ----------
    @staticmethod
    def hybrid_encrypt_file(pub_path: str, in_path: str, out_path: str):
        if not pub_path or not in_path or not out_path:
            raise ValueError("Can Public key, file dau vao va file dau ra")
        rc = rsa_lib.nt_rsa_encrypt_file(pub_path.encode(), in_path.encode(), out_path.encode())
        if rc != ST_OK:
            raise RsaError(rc, "Ma hoa Hybrid (file)")

    @staticmethod
    def hybrid_decrypt_file(priv_path: str, in_path: str, out_path: str):
        if not priv_path or not in_path or not out_path:
            raise ValueError("Can Private key, file goi tin va file dau ra")
        rc = rsa_lib.nt_rsa_decrypt_file(priv_path.encode(), in_path.encode(), out_path.encode())
        if rc != ST_OK:
            raise RsaError(rc, "Giai ma Hybrid (file)")

    # ---------- Task E: RSASVE KEM + HKDF + rsa-256-GCM (file) ----------
    @staticmethod
    def kem_encrypt_file(pub_path: str, in_path: str, out_path: str):
        if not pub_path or not in_path or not out_path:
            raise ValueError("Can Public key, file dau vao va file dau ra")
        rc = rsa_lib.nt_rsa_kem_encrypt_file(pub_path.encode(), in_path.encode(), out_path.encode())
        if rc != ST_OK:
            raise RsaError(rc, "Ma hoa KEM (file)")

    @staticmethod
    def kem_decrypt_file(priv_path: str, in_path: str, out_path: str):
        if not priv_path or not in_path or not out_path:
            raise ValueError("Can Private key, file goi tin va file dau ra")
        rc = rsa_lib.nt_rsa_kem_decrypt_file(priv_path.encode(), in_path.encode(), out_path.encode())
        if rc != ST_OK:
            raise RsaError(rc, "Giai ma KEM (file)")

# ============================================================
# 4. PYQT6 GUI
# ============================================================
class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        uic.loadUi(os.path.join(cwd, "rsa_pyqt6.ui"), self)
        self._connect_signals()
        self.statusbar.showMessage(f"Library: {DLL_PATH}")

    def _connect_signals(self):
        # Khoa dung chung cho moi tab
        self.pub_browse.clicked.connect(self._browse_pub)
        self.priv_browse.clicked.connect(self._browse_priv)

        # Tab BIGNUM
        self.bn_op_combo.addItems([t for t, _ in rsa_core.BN_OPS])
        self.bn_op_combo.currentIndexChanged.connect(self._bn_op_changed)
        self.btn_bn_calc.clicked.connect(self._do_bn)
        self._bn_op_changed()

        # Tab Keygen
        self.outdir_browse.clicked.connect(self._browse_outdir)
        self.btn_keygen.clicked.connect(self._do_keygen)
        self.aes_dir_browse.clicked.connect(self._browse_aes_dir)
        self.btn_aes_key.clicked.connect(self._do_aes_key)
        self.btn_iv.clicked.connect(self._do_iv)

        # Tab OAEP
        self.btn_oaep_encrypt.clicked.connect(self._do_oaep_encrypt)
        self.btn_oaep_decrypt.clicked.connect(self._do_oaep_decrypt)

        # Tab Hybrid (RSA-OAEP + rsa-256-GCM)
        self.hyb_in_browse.clicked.connect(lambda: self._browse_open(self.hyb_in_edit))
        self.hyb_out_browse.clicked.connect(lambda: self._browse_save(self.hyb_out_edit))
        self.btn_hybrid_encrypt.clicked.connect(self._do_hybrid_encrypt)
        self.hyb_dec_in_browse.clicked.connect(lambda: self._browse_open(self.hyb_dec_in_edit))
        self.hyb_dec_out_browse.clicked.connect(lambda: self._browse_save(self.hyb_dec_out_edit))
        self.btn_hybrid_decrypt.clicked.connect(self._do_hybrid_decrypt)

        # Tab KEM (RSASVE + HKDF + rsa-256-GCM)
        self.kem_in_browse.clicked.connect(lambda: self._browse_open(self.kem_in_edit))
        self.kem_out_browse.clicked.connect(lambda: self._browse_save(self.kem_out_edit))
        self.btn_kem_encrypt.clicked.connect(self._do_kem_encrypt)
        self.kem_dec_in_browse.clicked.connect(lambda: self._browse_open(self.kem_dec_in_edit))
        self.kem_dec_out_browse.clicked.connect(lambda: self._browse_save(self.kem_dec_out_edit))
        self.btn_kem_decrypt.clicked.connect(self._do_kem_decrypt)

    # ---------- helpers ----------
    @staticmethod
    def _parse_hex(text: str, name: str) -> bytes:
        text = "".join(text.split())
        try:
            return bytes.fromhex(text)
        except ValueError:
            raise ValueError(f"{name} khong phai Hex hop le (can so ky tu chan, 0-9 a-f)")

    def _browse_pub(self):
        path, _ = QFileDialog.getOpenFileName(self, "Chon Public key (PEM/DER)")
        if path:
            self.pub_key_edit.setText(path)

    def _browse_priv(self):
        path, _ = QFileDialog.getOpenFileName(self, "Chon Private key (PEM/DER)")
        if path:
            self.priv_key_edit.setText(path)

    def _browse_outdir(self):
        path = QFileDialog.getExistingDirectory(self, "Chon thu muc luu khoa")
        if path:
            self.outdir_edit.setText(path)

    def _browse_open(self, edit):
        path, _ = QFileDialog.getOpenFileName(self, "Chon file")
        if path:
            edit.setText(path)

    def _browse_save(self, edit):
        path, _ = QFileDialog.getSaveFileName(self, "Chon file dau ra")
        if path:
            edit.setText(path)

    # ---------- BIGNUM ----------
    def _bn_op_changed(self):
        op = rsa_core.BN_OPS[self.bn_op_combo.currentIndex()][1]
        self.bn_b_edit.setEnabled(op != "inv")
        self.bn_m_edit.setEnabled(op != "gcd")

    def _do_bn(self):
        try:
            op = rsa_core.BN_OPS[self.bn_op_combo.currentIndex()][1]
            a = self.bn_a_edit.text().strip()
            b = self.bn_b_edit.text().strip() if op != "inv" else ""
            m = self.bn_m_edit.text().strip() if op != "gcd" else ""
            if not a or (op != "inv" and not b) or (op != "gcd" and not m):
                raise ValueError("Vui long nhap day du cac toan hang (so thap phan khong dau)")
            dec, hx = rsa_core.bn_op(op, a, b, m)
            self.bn_result.setPlainText(f"dec: {dec}\nhex: {hx}")
            self.statusbar.showMessage("✔ " + self.bn_op_combo.currentText())
        except Exception as e:
            self.bn_result.setPlainText(f"LOI: {e}")
            QMessageBox.critical(self, "Loi phep toan BIGNUM", str(e))

    # ---------- Genkey AES / IV ----------
    def _browse_aes_dir(self):
        path = QFileDialog.getExistingDirectory(self, "Chon thu muc luu khoa AES / IV")
        if path:
            self.aes_dir_edit.setText(path)

    def _save_random(self, name: str, n: int, label: str):
        try:
            d = self.aes_dir_edit.text().strip()
            if not d:
                raise ValueError("Vui long chon thu muc luu")
            os.makedirs(d, exist_ok=True)
            data = rsa_core.random_bytes(n)
            path = os.path.join(d, name)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            self.keygen_status.setPlainText(f"Da sinh {label} ({n} byte) -> {path}\nhex: {data.hex()}")
            self.statusbar.showMessage(f"✔ Sinh {label} thanh cong")
        except Exception as e:
            self.keygen_status.setPlainText(f"LOI: {e}")
            QMessageBox.critical(self, "Loi sinh khoa/IV", str(e))

    def _do_aes_key(self):
        bits = int(self.aes_bits_combo.currentText())
        self._save_random("aes_key.bin", bits // 8, f"khoa AES-{bits}")

    def _do_iv(self):
        n = int(self.iv_len_combo.currentText())
        self._save_random("iv.bin", n, "IV/nonce")

    # ---------- Keygen ----------
    def _do_keygen(self):
        try:
            bits = int(self.bits_combo.currentText())
            out_dir = self.outdir_edit.text().strip()
            rsa_core.keygen(bits, out_dir)
            self.keygen_status.setPlainText(
                "Da sinh khoa thanh cong trong:\n" + out_dir +
                "\n  private.pem / private.der (0600)\n  public.pem / public.der"
            )
            self.pub_key_edit.setText(os.path.join(out_dir, "public.pem"))
            self.priv_key_edit.setText(os.path.join(out_dir, "private.pem"))
            self.statusbar.showMessage(f"✔ Sinh khoa RSA-{bits} thanh cong")
        except Exception as e:
            self.keygen_status.setPlainText(f"LOI: {e}")
            QMessageBox.critical(self, "Loi sinh khoa", str(e))

    # ---------- OAEP (buffer) ----------
    def _do_oaep_encrypt(self):
        try:
            kind = self.enc_input_type_combo.currentText()
            text = self.pt_in.toPlainText()
            pt = self._parse_hex(text, "Plaintext") if kind == "Hex" else text.encode("utf-8")
            ct = rsa_core.oaep_encrypt(self.pub_key_edit.text().strip(), pt)
            self.ct_out.setPlainText(ct.hex())
            self.statusbar.showMessage(f"✔ OAEP encrypt: {len(pt)} B -> {len(ct)} B")
        except Exception as e:
            QMessageBox.critical(self, "Loi ma hoa OAEP", str(e))

    def _do_oaep_decrypt(self):
        try:
            ct = self._parse_hex(self.ct_in.toPlainText(), "Ciphertext")
            pt = rsa_core.oaep_decrypt(self.priv_key_edit.text().strip(), ct)
            if self.pt_out_type_combo.currentText() == "Hex":
                self.pt_out.setPlainText(pt.hex())
            else:
                try:
                    self.pt_out.setPlainText(pt.decode("utf-8"))
                except UnicodeDecodeError:
                    self.pt_out.setPlainText("[du lieu nhi phan]\n" + pt.hex())
            self.statusbar.showMessage(f"✔ OAEP decrypt: {len(ct)} B -> {len(pt)} B")
        except Exception as e:
            QMessageBox.critical(self, "Loi giai ma OAEP", str(e))

    # ---------- Hybrid file ----------
    def _do_hybrid_encrypt(self):
        try:
            rsa_core.hybrid_encrypt_file(
                self.pub_key_edit.text().strip(),
                self.hyb_in_edit.text().strip(),
                self.hyb_out_edit.text().strip(),
            )
            self.hybrid_status.setPlainText("Ma hoa thanh cong -> " + self.hyb_out_edit.text())
            self.statusbar.showMessage("✔ Hybrid encrypt xong")
        except Exception as e:
            self.hybrid_status.setPlainText(f"LOI: {e}")
            QMessageBox.critical(self, "Loi ma hoa Hybrid", str(e))

    def _do_hybrid_decrypt(self):
        try:
            rsa_core.hybrid_decrypt_file(
                self.priv_key_edit.text().strip(),
                self.hyb_dec_in_edit.text().strip(),
                self.hyb_dec_out_edit.text().strip(),
            )
            self.hybrid_status.setPlainText("Giai ma thanh cong -> " + self.hyb_dec_out_edit.text())
            self.statusbar.showMessage("✔ Hybrid decrypt xong")
        except Exception as e:
            self.hybrid_status.setPlainText(f"LOI: {e}")
            QMessageBox.critical(self, "Loi giai ma Hybrid", str(e))

    # ---------- KEM file ----------
    def _do_kem_encrypt(self):
        try:
            rsa_core.kem_encrypt_file(
                self.pub_key_edit.text().strip(),
                self.kem_in_edit.text().strip(),
                self.kem_out_edit.text().strip(),
            )
            self.kem_status.setPlainText("Ma hoa thanh cong -> " + self.kem_out_edit.text())
            self.statusbar.showMessage("✔ KEM encrypt xong")
        except Exception as e:
            self.kem_status.setPlainText(f"LOI: {e}")
            QMessageBox.critical(self, "Loi ma hoa KEM", str(e))

    def _do_kem_decrypt(self):
        try:
            rsa_core.kem_decrypt_file(
                self.priv_key_edit.text().strip(),
                self.kem_dec_in_edit.text().strip(),
                self.kem_dec_out_edit.text().strip(),
            )
            self.kem_status.setPlainText("Giai ma thanh cong -> " + self.kem_dec_out_edit.text())
            self.statusbar.showMessage("✔ KEM decrypt xong")
        except Exception as e:
            self.kem_status.setPlainText(f"LOI: {e}")
            QMessageBox.critical(self, "Loi giai ma KEM", str(e))


# ============================================================
# 5. MAIN
# ============================================================
def main():
    app = QApplication(sys.argv)
    try:
        window = MainWindow()
        window.show()
        sys.exit(app.exec())
    except Exception as e:
        QMessageBox.critical(None, "Loi khoi tao", str(e))
        sys.exit(1)


if __name__ == "__main__":
    main()