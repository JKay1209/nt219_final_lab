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
# 1. LOAD THE LIBRARY
# ============================================================
cwd = os.path.dirname(os.path.abspath(__file__))

if sys.platform == "win32":
    LIB_NAME = "libecc_core.dll"
    BUILD_SUBDIRS = ["window_gcc", "window_clang", "window_msvc"]
    EXTRA_DLL_DIRS = [r"C:\\msys64\\mingw64\\bin",
                      r"D:\\UIT\\NT219_MMH\\libs\\openssl-4.0.2\\gcc\\bin"]
elif sys.platform == "linux":
    LIB_NAME = "libecc_core.so"
    BUILD_SUBDIRS = ["ubuntu_gcc", "ubuntu_clang"]
    EXTRA_DLL_DIRS = []
else:
    LIB_NAME = "libecc_core.dylib"
    BUILD_SUBDIRS = ["ubuntu_gcc", "ubuntu_clang"]
    EXTRA_DLL_DIRS = []


def _find_lib() -> str:
    # <lab>/build/<platform_compiler>/lib/<LIB_NAME>
    lab_dir = os.path.abspath(os.path.join(cwd, ".."))
    for sub in BUILD_SUBDIRS:
        p = os.path.join(lab_dir, "build", sub, "lib", LIB_NAME)
        if os.path.isfile(p):
            return p
    raise FileNotFoundError(
        f"Khong tim thay {LIB_NAME}. Build Lab 4 truoc"
        f"hoac dat bien moi truong ECC_CORE_LIB."
    )

DLL_PATH = _find_lib()

dll_directory_handles = []
if sys.platform == "win32":
    for d in [os.path.dirname(DLL_PATH), *EXTRA_DLL_DIRS]:
        if os.path.isdir(d):
            dll_directory_handles.append(os.add_dll_directory(d))

try:
    ecc_lib = CDLL(DLL_PATH)
except OSError as e:
    raise RuntimeError(f"Khong the load {DLL_PATH}.\nChi tiet: {e}")

# ============================================================
# 2. DECLARE THE C API SIGNATURES
# ============================================================
P = POINTER(c_ubyte)
PP = POINTER(P)
S = c_size_t
PS = POINTER(S)

ecc_lib.nt_ec_keygen.argtypes = [c_char_p, c_char_p]
ecc_lib.nt_ec_keygen.restype = c_int

ecc_lib.nt_ec_sign.argtypes = [c_char_p, c_char_p, c_char_p, c_char_p]
ecc_lib.nt_ec_sign.restype = c_int

ecc_lib.nt_ec_verify.argtypes = [c_char_p, c_char_p, c_char_p]
ecc_lib.nt_ec_verify.restype = c_int

ecc_lib.nt_ec_ecies_encrypt_file.argtypes = [c_char_p, c_char_p, c_char_p]
ecc_lib.nt_ec_ecies_encrypt_file.restype = c_int

ecc_lib.nt_ec_ecies_decrypt_file.argtypes = [c_char_p, c_char_p, c_char_p]
ecc_lib.nt_ec_ecies_decrypt_file.restype = c_int

ecc_lib.nt_ec_ecdh.argtypes = [c_char_p, c_char_p, PP, PS]
ecc_lib.nt_ec_ecdh.restype = c_int

ecc_lib.nt_ec_free.argtypes = [P, S]
ecc_lib.nt_ec_free.restype = None

# Exit codes SHAred across the lab (see helpers.hpp: enum Status)
ST_OK, ST_USAGE, ST_IO, ST_FORMAT, ST_CRYPTO, ST_INTERNAL = range(6)

_STATUS_MSG = {
    ST_USAGE: "Tham so khong hop le",
    ST_IO: "Loi doc/ghi file",
    ST_FORMAT: "Dinh dang / loai khoa khong hop le",
    ST_CRYPTO: "That bai mat ma (sai khoa, sai chu ky, du lieu bi sua, hoac khong hop le)",
    ST_INTERNAL: "Loi noi bo thu vien",
}


# ============================================================
# 3. PYTHON WRAPPER
# ============================================================
class EccError(Exception):
    """Loi do thu vien ecc_core tra ve."""

    def __init__(self, rc: int, where: str):
        self.rc = rc
        self.where = where
        detail = _STATUS_MSG.get(rc, f"ma loi khong xac dinh: {rc}")
        super().__init__(f"{where} that bai (rc={rc}): {detail}")


class ecc_core:
    ALGS = [
            "rsa-2048", "rsa-3072", "rsa-4096",
            "P-256", "P-384", "secp256k1",
            "X25519", "Ed25519", "Ed448",
        ]
    SIG_ALGS = [
            "rsa-pkcs1-sha256",
            "rsa-pss-sha256",
            "ecdsa-p256-sha256",
            "ecdsa-p384-sha384",
            "ecdsa-secp256k1-sha256",
            "ed25519",
            "ed448",
        ]

    # ---------- memory ----------
    @staticmethod
    def _take(ptr, n: int) -> bytes:
        """Copy du lieu do C cap phat (OPENSSL_malloc) roi giai phong bang nt_ec_free."""
        if not ptr:
            return b""
        try:
            return ctypes.string_at(ptr, n) if n else b""
        finally:
            ecc_lib.nt_ec_free(ctypes.cast(ptr, P), n)

    # ---------- Task B: keygen ----------
    @classmethod
    def keygen(cls, alg: str, out_dir: str):
        if alg not in cls.ALGS:
            raise ValueError("Thuat toan khong hop le: " + alg)
        if not out_dir:
            raise ValueError("Vui long chon thu muc dau ra")
        os.makedirs(out_dir, exist_ok=True)
        rc = ecc_lib.nt_ec_keygen(alg.encode(), out_dir.encode())
        if rc != ST_OK:
            raise EccError(rc, "Sinh khoa")

    # ---------- Task D/E/F: sign / verify (L3SG container) ----------
    @classmethod
    def sign(cls, alg: str, priv_path: str, in_path: str, out_path: str):
        if alg not in cls.SIG_ALGS:
            raise ValueError("Thuat toan ky khong hop le: " + alg)
        if not priv_path or not in_path or not out_path:
            raise ValueError("Can private key, file dau vao va file dau ra")
        rc = ecc_lib.nt_ec_sign(alg.encode(), priv_path.encode(), in_path.encode(), out_path.encode())
        if rc != ST_OK:
            raise EccError(rc, "Ky")

    @classmethod
    def verify(cls, pub_path: str, in_path: str, sig_path: str) -> bool:
        """Tra ve True (VALID) / False (INVALID, rc == ST_CRYPTO). Rc khac se nem EccError."""
        if not pub_path or not in_path or not sig_path:
            raise ValueError("Can public key, file dau vao va file chu ky")
        rc = ecc_lib.nt_ec_verify(pub_path.encode(), in_path.encode(), sig_path.encode())
        if rc == ST_OK:
            return True
        if rc == ST_CRYPTO:
            return False
        raise EccError(rc, "Xac minh chu ky")

    # ---------- Task C: ECIES file encryption ----------
    @staticmethod
    def ecies_encrypt(pub_path: str, in_path: str, out_path: str):
        if not pub_path or not in_path or not out_path:
            raise ValueError("Can Public key, file dau vao va file dau ra")
        rc = ecc_lib.nt_ec_ecies_encrypt_file(pub_path.encode(), in_path.encode(), out_path.encode())
        if rc != ST_OK:
            raise EccError(rc, "Ma hoa ECIES")

    @staticmethod
    def ecies_decrypt(priv_path: str, in_path: str, out_path: str):
        if not priv_path or not in_path or not out_path:
            raise ValueError("Can Private key, file goi tin va file dau ra")
        rc = ecc_lib.nt_ec_ecies_decrypt_file(priv_path.encode(), in_path.encode(), out_path.encode())
        if rc != ST_OK:
            raise EccError(rc, "Giai ma ECIES")

    # ---------- Task C: ECDH ----------
    @classmethod
    def ecdh(cls, priv_path: str, pub_path: str) -> bytes:
        """Tra ve SHAred secret Z (raw bytes). KHONG dung Z truc tiep lam khoa doi xung:
        hay dua qua HKDF (hoac tuong duong) truoc, dung nhu ECIES da lam noi bo."""
        if not priv_path or not pub_path:
            raise ValueError("Can Private key va Peer public key")
        out_p, out_n = P(), S(0)
        rc = ecc_lib.nt_ec_ecdh(priv_path.encode(), pub_path.encode(), byref(out_p), byref(out_n))
        if rc != ST_OK:
            raise EccError(rc, "ECDH")
        return cls._take(out_p, out_n.value)


# ============================================================
# 4. PYQT6 GUI
# ============================================================
KEYGEN_ALG_MAP = {
    "RSA-2048": "rsa-2048",
    "RSA-3072": "rsa-3072",
    "RSA-4096": "rsa-4096",
    "P-256": "P-256",
    "P-384": "P-384",
    "secp256k1": "secp256k1",
    "X25519": "X25519",
    "ED25519": "Ed25519",
    "ED448": "Ed448",
}

SIGN_ALG_MAP = {
    "RSA - PKCS1 - SHA256": "rsa-pkcs1-sha256",
    "RSA - PSS - SHA256": "rsa-pss-sha256",
    "ECDSA - P256 - SHA256": "ecdsa-p256-sha256",
    "ECDSA - P384 - SHA384": "ecdsa-p384-sha384",
    "ECDSA - secp256k1 - SHA256": "ecdsa-secp256k1-sha256",
    "Ed25519": "ed25519",
    "Ed448": "ed448",
}

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        uic.loadUi(os.path.join(cwd, "ec_tool.ui"), self)
        self._connect_signals()
        self.statusbar.showMessage(f"Library: {DLL_PATH}")

    def _connect_signals(self):
        # Keygen
        self.outdir_browse.clicked.connect(lambda: self._browse_dir(self.outdir_edit))
        self.btn_keygen.clicked.connect(self._do_keygen)

        # Sign
        self.sign_priv_browse.clicked.connect(lambda: self._browse_open(self.sign_priv_edit))
        self.sign_in_browse.clicked.connect(lambda: self._browse_open(self.sign_in_edit))
        self.sign_out_browse.clicked.connect(lambda: self._browse_save(self.sign_out_edit))
        self.btn_sign.clicked.connect(self._do_sign)

        # Verify
        self.verify_pub_browse.clicked.connect(lambda: self._browse_open(self.verify_pub_edit))
        self.verify_in_browse.clicked.connect(lambda: self._browse_open(self.verify_in_edit))
        self.verify_sig_browse.clicked.connect(lambda: self._browse_open(self.verify_sig_edit))
        self.btn_verify.clicked.connect(self._do_verify)

        # ECIES
        self.ecies_enc_pub_browse.clicked.connect(lambda: self._browse_open(self.ecies_enc_pub_edit))
        self.ecies_enc_in_browse.clicked.connect(lambda: self._browse_open(self.ecies_enc_in_edit))
        self.ecies_enc_out_browse.clicked.connect(lambda: self._browse_save(self.ecies_enc_out_edit))
        self.btn_ecies_encrypt.clicked.connect(self._do_ecies_encrypt)
        self.ecies_dec_priv_browse.clicked.connect(lambda: self._browse_open(self.ecies_dec_priv_edit))
        self.ecies_dec_in_browse.clicked.connect(lambda: self._browse_open(self.ecies_dec_in_edit))
        self.ecies_dec_out_browse.clicked.connect(lambda: self._browse_save(self.ecies_dec_out_edit))
        self.btn_ecies_decrypt.clicked.connect(self._do_ecies_decrypt)

        # ECDH
        self.ecdh_priv_browse.clicked.connect(lambda: self._browse_open(self.ecdh_priv_edit))
        self.ecdh_pub_browse.clicked.connect(lambda: self._browse_open(self.ecdh_pub_edit))
        self.ecdh_out_browse.clicked.connect(lambda: self._browse_save(self.ecdh_out_edit))
        self.btn_ecdh.clicked.connect(self._do_ecdh)

    # ---------- Canonical -----------------
    def canonical(self, name: str) -> str:
        return KEYGEN_ALG_MAP.get(name.strip().upper(), "")

    def canonical_sig(self, name: str) -> str:
        return SIGN_ALG_MAP.get(name.strip().upper(), "")
    
    # ---------- file dialogs ----------
    def _browse_dir(self, edit):
        path = QFileDialog.getExistingDirectory(self, "Chon thu muc")
        if path:
            edit.setText(path)

    def _browse_open(self, edit):
        path, _ = QFileDialog.getOpenFileName(self, "Chon file")
        if path:
            edit.setText(path)

    def _browse_save(self, edit):
        path, _ = QFileDialog.getSaveFileName(self, "Chon file dau ra")
        if path:
            edit.setText(path)

    # ---------- Keygen ----------
    def _do_keygen(self):
        try:
            alg = self.canonical(self.alg_combo.currentText())
            out_dir = self.outdir_edit.text().strip()
            ecc_core.keygen(alg, out_dir)
            self.keygen_status.setPlainText(
                f"Da sinh khoa {alg} thanh cong trong:\n{out_dir}\n"
                "  private.pem / private.der (0600)\n  public.pem / public.der"
            )
            self.statusbar.showMessage(f"OK sinh khoa {alg}")
        except Exception as e:
            self.keygen_status.setPlainText(f"LOI: {e}")
            QMessageBox.critical(self, "Loi sinh khoa", str(e))

    # ---------- Sign ----------
    def _do_sign(self):
        try:
            ui_sig_alg = self.sign_alg_combo.currentText().strip().upper()
            sig_alg = self.canonical_sig(ui_sig_alg)
            ecc_core.sign(
                sig_alg,
                self.sign_priv_edit.text().strip(),
                self.sign_in_edit.text().strip(),
                self.sign_out_edit.text().strip(),
            )
            out = self.sign_out_edit.text().strip()
            self.sign_status.setPlainText(f"Da ky thanh cong ({ui_sig_alg}) -> {out}")
            self.statusbar.showMessage("OK ky file")
        except Exception as e:
            self.sign_status.setPlainText(f"LOI: {e}")
            QMessageBox.critical(self, "Loi ky", str(e))

    # ---------- Verify ----------
    def _do_verify(self):
        try:
            ok = ecc_core.verify(
                self.verify_pub_edit.text().strip(),
                self.verify_in_edit.text().strip(),
                self.verify_sig_edit.text().strip(),
            )
            self.verify_status.setPlainText("VALID" if ok else "INVALID")
            self.statusbar.showMessage("Xac minh: " + ("VALID" if ok else "INVALID"))
        except Exception as e:
            self.verify_status.setPlainText(f"LOI: {e}")
            QMessageBox.critical(self, "Loi xac minh", str(e))

    # ---------- ECIES ----------
    def _do_ecies_encrypt(self):
        try:
            ecc_core.ecies_encrypt(
                self.ecies_enc_pub_edit.text().strip(),
                self.ecies_enc_in_edit.text().strip(),
                self.ecies_enc_out_edit.text().strip(),
            )
            self.ecies_status.setPlainText("Ma hoa thanh cong -> " + self.ecies_enc_out_edit.text())
            self.statusbar.showMessage("OK ECIES encrypt")
        except Exception as e:
            self.ecies_status.setPlainText(f"LOI: {e}")
            QMessageBox.critical(self, "Loi ma hoa ECIES", str(e))

    def _do_ecies_decrypt(self):
        try:
            ecc_core.ecies_decrypt(
                self.ecies_dec_priv_edit.text().strip(),
                self.ecies_dec_in_edit.text().strip(),
                self.ecies_dec_out_edit.text().strip(),
            )
            self.ecies_status.setPlainText("Giai ma thanh cong -> " + self.ecies_dec_out_edit.text())
            self.statusbar.showMessage("OK ECIES decrypt")
        except Exception as e:
            self.ecies_status.setPlainText(f"LOI: {e}")
            QMessageBox.critical(self, "Loi giai ma ECIES", str(e))

    # ---------- ECDH ----------
    def _do_ecdh(self):
        try:
            z = ecc_core.ecdh(
                self.ecdh_priv_edit.text().strip(),
                self.ecdh_pub_edit.text().strip(),
            )
            lines = [f"Z ({len(z)} bytes, hex):", z.hex(),
                     "",
                     "CANH BAO: Z la dau ra ECDH tho, KHONG duoc dung truc tiep lam khoa doi xung.",
                     "Hay dua Z qua HKDF (hoac KDF tuong duong) truoc khi dung, giong nhu ECIES."]

            out_path = self.ecdh_out_edit.text().strip()
            if out_path:
                payload = z.hex().encode() if self.ecdh_hex_check.isChecked() else z
                with open(out_path, "wb") as f:
                    f.write(payload)
                lines.append("")
                lines.append(f"Da luu Z -> {out_path}"
                              + (" (dang hex text)" if self.ecdh_hex_check.isChecked() else " (nhi phan)"))

            self.ecdh_status.setPlainText("\n".join(lines))
            self.statusbar.showMessage(f"OK ECDH, |Z| = {len(z)} bytes")
        except Exception as e:
            self.ecdh_status.setPlainText(f"LOI: {e}")
            QMessageBox.critical(self, "Loi ECDH", str(e))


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