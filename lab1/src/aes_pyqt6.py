import ctypes
import os
import sys
from ctypes import (
    CDLL, POINTER, byref, c_char_p, c_int, c_size_t, c_ubyte, c_void_p
)

from PyQt6 import uic
from PyQt6.QtCore import QRegularExpression
from PyQt6.QtGui import QRegularExpressionValidator
from PyQt6.QtWidgets import (
    QApplication, QFileDialog, QMainWindow, QMessageBox
)

# ============================================================
# 1. LOAD THE LIBRARY & DEPENCIES
# ============================================================
cwd = os.path.dirname(os.path.abspath(__file__))

# ---------- Pick library name / path per platform ----------
if sys.platform == "win32":
    LIB_NAME = "libaes_core.dll"
    BUILD_SUBDIRS = ["window_gcc", "window_clang", "window_msvc"]
    EXTRA_DLL_DIRS = [r"C:\\msys64\\mingw64\\bin"]
    
elif sys.platform == "linux":
    LIB_NAME = "libaes_core.so"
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
        f"Không tìm thấy {LIB_NAME}. Build trước hoặc đặt biến môi trường AES_CORE_LIB."
    )

DLL_PATH = _find_lib()

# add_dll_directory exists only on Windows
dll_directory_handles = []
if sys.platform == "win32":
    for d in [os.path.dirname(DLL_PATH), *EXTRA_DLL_DIRS]:
        if os.path.isdir(d):
            dll_directory_handles.append(os.add_dll_directory(d))

try:
    aes_lib = CDLL(DLL_PATH)
except OSError as e:
    raise RuntimeError(f"Không thể load {DLL_PATH}.\nChi tiết: {e}")

# ============================================================
# 2. DECLARE THE C API SIGNATURES
# ============================================================
P = POINTER(c_ubyte)
PP = POINTER(P)
S = c_size_t
PS = POINTER(S)

aes_lib.nt_aes_encrypt.argtypes = [c_char_p, P, S, P, S, P, S, S, P, S, PP, PS, PP, PS]
aes_lib.nt_aes_encrypt.restype = c_int

aes_lib.nt_aes_decrypt.argtypes = [c_char_p, P, S, P, S, P, S, P, S, P, S, PP, PS]
aes_lib.nt_aes_decrypt.restype = c_int

aes_lib.nt_random_bytes.argtypes = [P, S]
aes_lib.nt_random_bytes.restype = c_int

aes_lib.nt_free.argtypes = [c_void_p]
aes_lib.nt_free.restype = None

RC_OK, RC_INPUT, RC_AUTH = 0, 1, 2

# ============================================================
# 3. PYTHON WRAPPER
# ============================================================
class AesError(Exception):
    """Lỗi do API trả về."""


class AuthError(AesError):
    """rc = 2: sai key/IV/tag hoặc dữ liệu bị sửa."""


class aes_core:
    MODES = ["ecb", "cbc", "cfb", "ofb", "ctr", "xts", "ccm", "gcm"]
    AEAD_MODES = {"gcm", "ccm"}
    TAG_LENS = {"gcm": (16,), "ccm": (4, 8, 16)}
    ECB_LIMIT = 16 * 1024

    # ---------- kiểm tra tham số trước khi gọi C ----------
    @staticmethod
    def check_key(mode: str, n: int):
        ok = (32, 64) if mode == "xts" else (16, 24, 32)
        if n not in ok:
            raise ValueError(f"Key {mode.upper()} phải dài {' / '.join(map(str, ok))} byte (hiện {n} byte)")

    @staticmethod
    def check_iv(mode: str, n: int):
        if mode == "ecb":
            if n:
                raise ValueError("ECB không dùng IV")
        elif mode == "gcm":
            if n != 12:
                raise ValueError(f"GCM cần nonce đúng 12 byte (hiện {n} byte)")
        elif mode == "ccm":
            if not 7 <= n <= 13:
                raise ValueError(f"CCM cần nonce 7..13 byte (hiện {n} byte)")
        elif n != 16:
            raise ValueError(f"{mode.upper()} cần IV đúng 16 byte (hiện {n} byte)")

    @classmethod
    def check_tag_len(cls, mode: str, n: int):
        ok = cls.TAG_LENS[mode]
        if n not in ok:
            raise ValueError(f"Tag {mode.upper()} phải dài {' / '.join(map(str, ok))} byte (hiện {n} byte)")

    # ---------- bộ nhớ ----------
    @staticmethod
    def _buf(data: bytes):
        if not data:
            return None, 0
        return (c_ubyte * len(data)).from_buffer_copy(data), len(data)

    @staticmethod
    def _take(ptr, n) -> bytes:
        """Copy rồi giải phóng buffer do C cấp phát (ptr: POINTER(c_ubyte))."""
        if not ptr:
            return b""
        try:
            return ctypes.string_at(ptr, n) if n else b""
        finally:
            aes_lib.nt_free(ctypes.cast(ptr, c_void_p))

    @staticmethod
    def _release(*ptrs):
        for p in ptrs:
            if p:
                aes_lib.nt_free(ctypes.cast(p, c_void_p))

    # ---------- API ----------
    @classmethod
    def random_bytes(cls, length: int) -> bytes:
        buf = (c_ubyte * length)()
        if aes_lib.nt_random_bytes(buf, length) != RC_OK:
            raise AesError("nt_random_bytes thất bại")
        return bytes(buf)

    @classmethod
    def encrypt(cls, mode: str, key: bytes, iv: bytes, aad: bytes, tag_len: int, pt: bytes):
        cls.check_key(mode, len(key))
        cls.check_iv(mode, len(iv))
        if mode in cls.AEAD_MODES:
            cls.check_tag_len(mode, tag_len)
        else:
            tag_len = 0                      # DLL: 0 -> 16, không dùng cho non-AEAD
            if aad:
                raise ValueError("AAD chỉ dùng cho GCM/CCM")
        if mode == "xts" and len(pt) < 16:
            raise ValueError("XTS cần plaintext tối thiểu 16 byte")

        kb, kl = cls._buf(key)
        vb, vl = cls._buf(iv)
        ab, al = cls._buf(aad)
        pb, pl = cls._buf(pt)
        ct_p, tag_p = P(), P()               # con trỏ NULL; C ghi địa chỉ vào đây
        ct_n, tag_n = S(0), S(0)

        rc = aes_lib.nt_aes_encrypt(mode.encode(), kb, kl, vb, vl, ab, al, tag_len, pb, pl,
                                    byref(ct_p), byref(ct_n), byref(tag_p), byref(tag_n))
        if rc != RC_OK:
            cls._release(ct_p, tag_p)
            raise AesError(f"Mã hóa thất bại (rc={rc}): tham số không hợp lệ")
        return cls._take(ct_p, ct_n.value), cls._take(tag_p, tag_n.value)

    @classmethod
    def decrypt(cls, mode: str, key: bytes, iv: bytes, aad: bytes, tag: bytes, ct: bytes) -> bytes:
        cls.check_key(mode, len(key))
        cls.check_iv(mode, len(iv))
        if mode in cls.AEAD_MODES:
            cls.check_tag_len(mode, len(tag))
        else:
            tag = b""
            if aad:
                raise ValueError("AAD chỉ dùng cho GCM/CCM")
        if mode == "xts" and len(ct) < 16:
            raise ValueError("XTS cần ciphertext tối thiểu 16 byte")

        kb, kl = cls._buf(key)
        vb, vl = cls._buf(iv)
        ab, al = cls._buf(aad)
        cb, cl = cls._buf(ct)
        tb, tl = cls._buf(tag)
        pt_p, pt_n = P(), S(0)

        rc = aes_lib.nt_aes_decrypt(mode.encode(), kb, kl, vb, vl, ab, al, cb, cl, tb, tl,
                                    byref(pt_p), byref(pt_n))
        if rc == RC_AUTH:
            cls._release(pt_p)
            raise AuthError("Giải mã/xác thực thất bại: sai key, IV, tag hoặc dữ liệu đã bị sửa")
        if rc != RC_OK:
            cls._release(pt_p)
            raise AesError(f"Giải mã thất bại (rc={rc}): tham số không hợp lệ")
        return cls._take(pt_p, pt_n.value)

# ============================================================
# 4. PYQT6 GUI
# ============================================================
class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        uic.loadUi(os.path.join(cwd, "aes_pyqt6.ui"), self)
        self._last_decrypted_bytes = b""
        self._setup_ui_logic()
        self._connect_signals()
        self._update_mode_ui()
        self._update_input_ui()
        self.statusbar.showMessage(f"Library: {DLL_PATH}")

    def _setup_ui_logic(self):
        self.hex_validator = QRegularExpressionValidator(QRegularExpression(r"[0-9a-fA-F\s]*"), self)
        for w in (self.iv_edit, self.aad_edit, self.tag_in, self.tag_out):
            w.setValidator(self.hex_validator)
        self._update_key_validator()
        self.tag_out.setReadOnly(True)
        self.pt_file_widget.hide()
        self.ct_file_widget.hide()
        self.gridLayout.setColumnStretch(1, 1)

    def _connect_signals(self):
        self.mode_combo.currentTextChanged.connect(self._update_mode_ui)
        self.key_type_combo.currentTextChanged.connect(self._update_key_validator)
        self.enc_input_type_combo.currentTextChanged.connect(self._update_input_ui)
        self.dec_input_type_combo.currentTextChanged.connect(self._update_input_ui)
        self.pt_out_type_combo.currentTextChanged.connect(self._update_output_display)
        self.btn_rand_key.clicked.connect(self._random_key)
        self.btn_rand_iv.clicked.connect(self._random_iv)
        self.btn_encrypt.clicked.connect(self._do_encrypt)
        self.btn_decrypt.clicked.connect(self._do_decrypt)
        self.btn_copy.clicked.connect(self._copy_to_decrypt)
        self.pt_file_browse.clicked.connect(self._browse_pt_file)
        self.ct_file_browse.clicked.connect(self._browse_ct_file)
        self.btn_save_ct.clicked.connect(self._save_ciphertext_to_file)
        self.btn_save_pt.clicked.connect(self._save_plaintext_to_file)

    # ---------- UI state ----------
    def _mode(self) -> str:
        return self.mode_combo.currentText().lower()

    def _update_key_validator(self):
        self.key_edit.setValidator(self.hex_validator if self.key_type_combo.currentText() == "Hex" else None)

    def _update_input_ui(self):
        enc_file = self.enc_input_type_combo.currentText() == "File"
        self.pt_in.setVisible(not enc_file)
        self.pt_file_widget.setVisible(enc_file)
        dec_file = self.dec_input_type_combo.currentText() == "File"
        self.ct_in.setVisible(not dec_file)
        self.ct_file_widget.setVisible(dec_file)

    def _update_mode_ui(self):
        mode = self._mode()
        needs_iv = mode != "ecb"
        self.iv_edit.setEnabled(needs_iv)
        self.btn_rand_iv.setEnabled(needs_iv)
        if not needs_iv:
            self.iv_edit.clear()

        aead = mode in aes_core.AEAD_MODES
        self.aad_edit.setEnabled(aead)
        self.tag_in.setEnabled(aead)
        self.taglen_spin.setEnabled(mode == "ccm")      # GCM: tag cố định 16 byte
        if mode == "gcm":
            self.taglen_spin.setValue(16)
        hint = {"xts": "key 32/64 B, IV 16 B, input ≥ 16 B", "gcm": "nonce 12 B, tag 16 B",
                "ccm": "nonce 7..13 B, tag 4/8/16 B", "ecb": "không IV (không an toàn)"}.get(mode, "IV 16 B")
        self.statusbar.showMessage(f"Mode: {mode.upper()} — {hint}")

    # ---------- parsing ----------
    def _parse_key(self) -> bytes:
        text = self.key_edit.text()
        if not text:
            raise ValueError("Key không được để trống")
        if self.key_type_combo.currentText() == "Hex":
            return self._parse_hex(text, "Key")
        return text.encode("utf-8")

    @staticmethod
    def _parse_hex(text: str, name: str) -> bytes:
        text = "".join(text.split())
        try:
            return bytes.fromhex(text)
        except ValueError:
            raise ValueError(f"{name} không phải Hex hợp lệ (cần số ký tự chẵn, 0-9 a-f)")

    def _hex_field(self, edit, name: str) -> bytes:
        return self._parse_hex(edit.text(), name) if edit.isEnabled() else b""

    @staticmethod
    def _read_file(path: str, what: str) -> bytes:
        if not path or not os.path.isfile(path):
            raise ValueError(f"Vui lòng chọn File {what} hợp lệ")
        with open(path, "rb") as f:
            return f.read()

    # ---------- file dialogs ----------
    def _browse_pt_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Chọn File Plain")
        if path:
            self.pt_file_path.setText(path)

    def _browse_ct_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Chọn File Cipher")
        if path:
            self.ct_file_path.setText(path)

    # ---------- random ----------
    def _random_key(self):
        try:
            key = aes_core.random_bytes(64 if self._mode() == "xts" else 32)
            self.key_type_combo.setCurrentText("Hex")
            self.key_edit.setText(key.hex())
        except Exception as e:
            QMessageBox.critical(self, "Lỗi", str(e))

    def _random_iv(self):
        try:
            self.iv_edit.setText(aes_core.random_bytes(12 if self._mode() in aes_core.AEAD_MODES else 16).hex())
        except Exception as e:
            QMessageBox.critical(self, "Lỗi", str(e))

    # ---------- encrypt / decrypt ----------
    def _do_encrypt(self):
        try:
            mode = self._mode()
            key = self._parse_key()
            iv = self._hex_field(self.iv_edit, "IV")
            aad = self._hex_field(self.aad_edit, "AAD")
            tag_len = 16 if mode == "gcm" else self.taglen_spin.value()

            kind = self.enc_input_type_combo.currentText()
            if kind == "File":
                pt = self._read_file(self.pt_file_path.text(), "Plaintext")
            elif kind == "Hex":
                pt = self._parse_hex(self.pt_in.toPlainText(), "Plaintext")
            else:
                pt = self.pt_in.toPlainText().encode("utf-8")

            if mode == "ecb" and len(pt) > aes_core.ECB_LIMIT:
                if QMessageBox.question(self, "ECB không an toàn",
                                        "ECB làm lộ cấu trúc dữ liệu và dữ liệu > 16 KiB. Vẫn tiếp tục?"
                                        ) != QMessageBox.StandardButton.Yes:
                    return

            ct, tag = aes_core.encrypt(mode, key, iv, aad, tag_len, pt)
            self.ct_out.setPlainText(ct.hex())
            self.tag_out.setText(tag.hex())
            self.statusbar.showMessage(f"✔ Mã hóa xong: {len(pt)} B → {len(ct)} B"
                                       + (f" + tag {len(tag)} B" if tag else ""))
        except Exception as e:
            QMessageBox.critical(self, "Lỗi mã hóa", str(e))

    def _do_decrypt(self):
        self._last_decrypted_bytes = b""        # fail closed: không giữ kết quả cũ
        self.pt_out.clear()
        try:
            mode = self._mode()
            key = self._parse_key()
            iv = self._hex_field(self.iv_edit, "IV")
            aad = self._hex_field(self.aad_edit, "AAD")
            tag = self._hex_field(self.tag_in, "Tag")
            if mode in aes_core.AEAD_MODES and not tag:
                raise ValueError("Chế độ AEAD cần Tag (hex)")

            kind = self.dec_input_type_combo.currentText()
            if kind == "File":
                ct = self._read_file(self.ct_file_path.text(), "Ciphertext")
            elif kind == "Hex":
                ct = self._parse_hex(self.ct_in.toPlainText(), "Ciphertext")
            else:
                ct = self.ct_in.toPlainText().encode("utf-8")

            pt = aes_core.decrypt(mode, key, iv, aad, tag, ct)
            self._last_decrypted_bytes = pt
            self._update_output_display()
            self.statusbar.showMessage(f"✔ Giải mã xong: {len(ct)} B → {len(pt)} B")
        except AuthError as e:
            self.statusbar.showMessage("✖ " + str(e))
            QMessageBox.critical(self, "Giải mã thất bại", str(e))
        except Exception as e:
            QMessageBox.critical(self, "Lỗi giải mã", str(e))

    def _update_output_display(self):
        pt = self._last_decrypted_bytes
        if not pt:
            return
        if self.pt_out_type_combo.currentText() == "Hex":
            self.pt_out.setPlainText(pt.hex())
            return
        try:
            self.pt_out.setPlainText(pt.decode("utf-8"))
        except UnicodeDecodeError:
            self.pt_out.setPlainText("[Dữ liệu nhị phân không hiển thị được dạng UTF-8]\n\n" + pt.hex())

    def _copy_to_decrypt(self):
        self.ct_in.setPlainText(self.ct_out.toPlainText())
        self.tag_in.setText(self.tag_out.text())
        self.dec_input_type_combo.setCurrentText("Hex")
        self.tabs.setCurrentIndex(1)

    # ---------- save ----------
    def _save_ciphertext_to_file(self):
        try:
            data = self._parse_hex(self.ct_out.toPlainText(), "Ciphertext")
        except ValueError as e:
            QMessageBox.critical(self, "Lỗi", str(e))
            return
        if not data:
            QMessageBox.warning(self, "Cảnh báo", "Chưa có dữ liệu Ciphertext để lưu.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Lưu Ciphertext", "ciphertext.bin",
                                              "Binary Files (*.bin);;All Files (*)")
        if not path:
            return
        try:
            with open(path, "wb") as f:
                f.write(data)
            self.statusbar.showMessage(f"✔ Đã lưu Ciphertext vào: {path}")
            if self.tag_out.text():
                QMessageBox.information(self, "Lưu ý", "File chỉ chứa Ciphertext.\n"
                                        "Hãy lưu riêng Tag, IV (và AAD) để giải mã.")
        except OSError as e:
            QMessageBox.critical(self, "Lỗi lưu file", str(e))

    def _save_plaintext_to_file(self):
        if not self._last_decrypted_bytes:
            QMessageBox.warning(self, "Cảnh báo", "Chưa có dữ liệu Plaintext để lưu.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Lưu Plaintext", "plaintext.bin", "All Files (*)")
        if not path:
            return
        try:
            with open(path, "wb") as f:
                f.write(self._last_decrypted_bytes)
            self.statusbar.showMessage(f"✔ Đã lưu Plaintext vào: {path}")
        except OSError as e:
            QMessageBox.critical(self, "Lỗi lưu file", str(e))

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
        QMessageBox.critical(None, "Lỗi khởi tạo", str(e))
        sys.exit(1)


if __name__ == "__main__":
    main()