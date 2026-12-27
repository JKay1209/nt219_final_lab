import hashlib
import sys
from pathlib import Path

from PyQt6 import uic
from PyQt6.QtCore import QThread
from PyQt6.QtGui import QFontDatabase
from PyQt6.QtWidgets import QApplication, QFileDialog, QMainWindow, QMessageBox

_THIS_DIR = Path(__file__).resolve().parent
for _candidate in (_THIS_DIR, *_THIS_DIR.parents[:4]):
    if str(_candidate) not in sys.path:
        sys.path.insert(0, str(_candidate))

_HASHCLASH_IMPORT_ERROR = ""
try:
    from lab5.src.md5collision_demo import generate_collision, verify_collision
except ImportError as exc_pkg:
    try:
        from md5collision_demo import generate_collision, verify_collision
    except ImportError as exc_local:
        generate_collision = None
        verify_collision = None
        _HASHCLASH_IMPORT_ERROR = f"{exc_pkg} | {exc_local}"

MAX_HEXDUMP_BYTES = 65536


def format_hexdump(data: bytes, max_bytes: int = MAX_HEXDUMP_BYTES) -> list[str]:
    total = len(data)
    view = memoryview(data)[:max_bytes]
    lines = []
    for offset in range(0, len(view), 16):
        chunk = view[offset:offset + 16]
        left = " ".join(f"{b:02x}" for b in chunk[:8])
        right = " ".join(f"{b:02x}" for b in chunk[8:])
        hex_col = f"{left:<23}  {right:<23}" if len(chunk) > 8 else f"{left:<23}"
        ascii_col = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{offset:08x}  {hex_col:<48}  |{ascii_col}|")
    if total > max_bytes:
        lines.append(f"... (đã cắt bớt, chỉ hiển thị {max_bytes:,}/{total:,} byte)")
    if not lines:
        lines.append("(tệp rỗng)")
    return lines


def compare_files(first, second):
    md5 = [hashlib.md5(usedforsecurity=False) for _ in range(2)]
    sha256 = [hashlib.sha256(), hashlib.sha256()]
    buffers = [bytearray(), bytearray()]
    identical = True
    with open(first, "rb") as a, open(second, "rb") as b:
        while True:
            blocks = a.read(65536), b.read(65536)
            if not any(blocks):
                break
            if blocks[0] != blocks[1]:
                identical = False
            for i, block in enumerate(blocks):
                md5[i].update(block)
                sha256[i].update(block)
                if len(buffers[i]) < MAX_HEXDUMP_BYTES and block:
                    buffers[i].extend(block[: MAX_HEXDUMP_BYTES - len(buffers[i])])

    lines = ["Nội dung giống nhau." if identical else "Nội dung khác nhau."]
    for i in range(2):
        lines.extend([
            "",
            f"Tệp {i + 1}",
            f"MD5     {md5[i].hexdigest()}",
            f"SHA-256 {sha256[i].hexdigest()}",
        ])

    paths = (first, second)
    for i in range(2):
        size = Path(paths[i]).stat().st_size
        lines.extend([
            "",
            f"=== Hexdump Tệp {i + 1}: {paths[i]} ({size:,} byte) ===",
            *format_hexdump(bytes(buffers[i])),
        ])
        if size > MAX_HEXDUMP_BYTES:
            lines[-1] = f"... (đã cắt bớt, chỉ hiển thị {MAX_HEXDUMP_BYTES:,}/{size:,} byte)"

    return "\n".join(lines)


class Worker(QThread):
    def __init__(self, function, *args):
        super().__init__()
        self.function = function
        self.args = args
        self.value = None
        self.error = ""

    def run(self):
        try:
            self.value = self.function(*self.args)
        except Exception as exc:
            self.error = str(exc)


def feedback(label, message="", error=False):
    label.setText(f"Lỗi: {message}" if error else message)


class DigestWindow(QMainWindow):
    def __init__(self, core):
        super().__init__()
        uic.loadUi(str(Path(__file__).with_suffix(".ui")), self)
        self.core = core
        self.job = None
        self.hex_value = ""
        self.collision_pair = None
        self.statusbar.showMessage(core.openssl_version())

        fixed_font = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
        self.result.setFont(fixed_font)
        self.report.setFont(fixed_font)
        self.collisionReport.setFont(fixed_font)

        self.algorithm.addItems(core.list_algs())
        if not self.algorithm.count():
            raise RuntimeError("OpenSSL không cung cấp thuật toán phù hợp.")
        self.algorithm.setCurrentText("SHA2-256")
        self.algorithm.currentTextChanged.connect(self.refresh)
        self.mode.currentIndexChanged.connect(self.refresh)
        self.length.valueChanged.connect(self.refresh)
        self.message.textChanged.connect(self.refresh)
        self.filePath.textChanged.connect(self.refresh)
        self.browse.clicked.connect(lambda: self.pick(self.filePath))
        self.resetInput.clicked.connect(self.clear_input)
        self.calculate.clicked.connect(self.calculate_digest)
        self.copyResult.clicked.connect(self.copy_digest)
        self.saveResult.clicked.connect(self.save_digest)

        self.expected.setMaxLength(core.NT_MAX_XOF * 2 + 1024)
        self.expected.textChanged.connect(self.compare)

        self.browseFirst.clicked.connect(lambda: self.pick(self.firstFile))
        self.browseSecond.clicked.connect(lambda: self.pick(self.secondFile))
        for field in (self.firstFile, self.secondFile):
            field.textChanged.connect(self.report.clear)
            field.textChanged.connect(self.compareStatus.clear)
        self.compareButton.clicked.connect(self.start_comparison)

        for title, code in [
            ("ECDSA P-384", "ecdsa384"),
            ("ECDSA P-256", "ecdsa256"),
            ("RSA-3072", "rsa3072"),
            ("RSA-4096", "rsa4096"),
            ("Ed448", "ed448"),
        ]:
            self.keyAlgorithm.addItem(title, code)
        self.keyAlgorithm.currentIndexChanged.connect(self.update_key_hint)
        self.update_key_hint()
        self.browseFolder.clicked.connect(lambda: self.pick(self.folder, True))
        self.browseCsr.clicked.connect(lambda: self.pick(self.csrPath))
        self.makeKey.clicked.connect(lambda: self.pki("key"))
        self.makeCsr.clicked.connect(lambda: self.pki("csr"))
        self.verify.clicked.connect(lambda: self.pki("verify"))
        for field in (self.folder, self.domain, self.csrPath):
            field.textChanged.connect(self.pkiStatus.clear)

        self.browseCollisionDir.clicked.connect(lambda: self.pick(self.collisionOutDir, True))
        self.generateCollisionBtn.clicked.connect(self.start_collision)
        self.verifyCollisionBtn.clicked.connect(self.verify_existing_collision)
        self.sendToCompareBtn.clicked.connect(self.open_collision_in_compare)
        self.verifyCollisionBtn.setEnabled(False)
        self.sendToCompareBtn.setEnabled(False)
        if generate_collision is None or verify_collision is None:
            self.generateCollisionBtn.setEnabled(False)
            feedback(
                self.collisionStatus,
                f"Không nạp được md5collision_demo: {_HASHCLASH_IMPORT_ERROR}",
                True,
            )

        self.refresh()

    def pick(self, field, directory=False):
        path = (
            QFileDialog.getExistingDirectory(self, "Chọn thư mục")
            if directory
            else QFileDialog.getOpenFileName(self, "Chọn tệp")[0]
        )
        if path:
            field.setText(path)

    def clear_input(self):
        self.filePath.clear()
        self.message.clear()
        self.expected.clear()
        self.refresh()

    def refresh(self):
        mode = self.mode.currentIndex()
        self.fileRow.setVisible(mode == 2)
        self.message.setVisible(mode != 2)
        self.message.setPlaceholderText(
            "Ví dụ 61 62 63" if mode == 1 else "Nhập văn bản hoặc để trống để băm chuỗi rỗng"
        )
        self.length.setEnabled(
            bool(self.core.alg_flags(self.algorithm.currentText()) & self.core.NT_ALG_XOF)
        )
        self.count.setText("Đọc theo từng khối" if mode == 2 else "")
        self.result.clear()
        self.resultGroup.setTitle("Mã băm (hex)")
        self.hex_value = ""
        self.copyResult.setEnabled(False)
        self.saveResult.setEnabled(False)
        self.status.clear()

    def calculate_digest(self):
        self.refresh()
        mode = self.mode.currentIndex()
        function = self.core.digest
        if mode == 2:
            data = self.filePath.text()
            if not Path(data).is_file():
                feedback(self.status, "Hãy chọn một tệp có thể đọc.", True)
                return
            function = self.core.digest_file
        else:
            text = self.message.toPlainText()
            try:
                data = bytes.fromhex(text) if mode == 1 else text.encode("utf-8")
            except ValueError:
                feedback(self.status, "Hex không hợp lệ. Nhập từng cặp chữ số, ví dụ 61 62 63.", True)
                return
            self.count.setText(f"{len(data):,} byte")
        feedback(self.status, "Đang tính mã băm…")
        self.start_job(
            self.show_digest,
            function,
            self.algorithm.currentText(),
            data,
            self.length.value(),
        )

    def start_job(self, on_done, function, *args):
        self.tabs.setEnabled(False)
        self.job = Worker(function, *args)
        self.job.finished.connect(self.finish_job)
        self.on_done = on_done
        self.job.start()

    def finish_job(self):
        job, self.job = self.job, None
        self.tabs.setEnabled(True)
        self.on_done(job)

    def start_comparison(self):
        self.report.clear()
        first, second = self.firstFile.text(), self.secondFile.text()
        if not Path(first).is_file() or not Path(second).is_file():
            feedback(self.compareStatus, "Hãy chọn hai tệp có thể đọc.", True)
            return
        feedback(self.compareStatus, "Đang so sánh…")
        self.start_job(self.show_comparison, compare_files, first, second)

    def show_comparison(self, job):
        if job.error:
            feedback(self.compareStatus, job.error, True)
            return
        self.report.setPlainText(job.value)
        self.compareStatus.clear()

    def show_digest(self, job):
        if job.error:
            feedback(self.status, "Không tính được mã băm. Kiểm tra dữ liệu và quyền đọc tệp.", True)
            return
        self.hex_value = job.value.hex()
        self.resultGroup.setTitle(f"Mã băm (hex) - {len(job.value):,} byte")
        self.result.setPlainText(
            "\n".join(self.hex_value[i:i + 256] for i in range(0, len(self.hex_value), 256))
        )
        self.copyResult.setEnabled(True)
        self.saveResult.setEnabled(True)
        self.compare()

    def compare(self):
        if not self.hex_value:
            return
        expected = "".join(self.expected.text().split()).lower()
        if not expected:
            feedback(self.status, "Đã tính xong.")
        elif any(c not in "0123456789abcdef" for c in expected) or len(expected) % 2:
            feedback(self.status, "Mã đối chiếu phải là chuỗi hex hợp lệ.", True)
        elif expected == self.hex_value:
            feedback(self.status, "Hai mã băm trùng khớp.")
        else:
            feedback(self.status, "Hai mã băm khác nhau.")

    def copy_digest(self):
        QApplication.clipboard().setText(self.hex_value)
        if not self.expected.text():
            feedback(self.status, "Đã sao chép mã băm.")

    def save_digest(self):
        path, _ = QFileDialog.getSaveFileName(self, "Lưu mã băm nhị phân", "digest.bin")
        if not path:
            return
        try:
            if (
                self.mode.currentIndex() == 2
                and Path(path).resolve() == Path(self.filePath.text()).resolve()
            ):
                raise ValueError("Hãy chọn tệp khác với tệp đầu vào.")
            Path(path).write_bytes(bytes.fromhex(self.hex_value))
            feedback(self.status, "Đã lưu mã băm dạng nhị phân.")
        except (OSError, ValueError) as exc:
            feedback(self.status, str(exc), True)

    def closeEvent(self, event):
        if self.job is not None:
            current = self.tabs.currentWidget()
            if current == self.comparePage:
                label = self.compareStatus
            elif current == self.pkiPage:
                label = self.pkiStatus
            elif current == self.collisionPage:
                label = self.collisionStatus
            else:
                label = self.status
            feedback(label, "Chờ tác vụ hoàn tất trước khi đóng cửa sổ.")
            event.ignore()
        else:
            super().closeEvent(event)

    def update_key_hint(self):
        self.pkiStatus.clear()

    def key_done(self, job):
        if job.error:
            feedback(self.pkiStatus, job.error, True)
        else:
            feedback(self.pkiStatus, f"Đã tạo server-{self.keyAlgorithm.currentData()}.key.")

    def pki(self, action):
        try:
            if action == "verify":
                self.core.verify_csr(self.csrPath.text())
                feedback(self.pkiStatus, "Chữ ký của CSR hợp lệ.")
                return
            if not self.folder.text().strip():
                raise ValueError("Hãy chọn thư mục chứa khóa.")
            folder = Path(self.folder.text())
            algorithm = self.keyAlgorithm.currentData()
            if action == "key":
                if not hasattr(self.core, "generate_key"):
                    raise AttributeError("taskB_ctypes thiếu hàm generate_key.")
                folder.mkdir(parents=True, exist_ok=True)
                feedback(self.pkiStatus, "Đang tạo khóa…")
                self.start_job(self.key_done, self.core.generate_key, folder, algorithm)
                return
            pem = folder / "server.csr"
            if pem.exists() or (folder / "server.der").exists():
                answer = QMessageBox.question(
                    self, "Ghi đè CSR", "Thay server.csr và server.der hiện có?"
                )
                if answer != QMessageBox.StandardButton.Yes:
                    return
            self.core.generate_csr(folder, self.domain.text().strip(), algorithm)
            self.csrPath.setText(str(pem))
            feedback(self.pkiStatus, "Đã tạo server.csr và server.der.")
        except (OSError, AttributeError, ValueError) as exc:
            feedback(self.pkiStatus, str(exc), True)

    def _format_collision_report(self, m1: str, m2: str, verified: bool) -> str:
        p1, p2 = Path(m1), Path(m2)
        b1, b2 = p1.read_bytes(), p2.read_bytes()
        md5_1 = hashlib.md5(b1, usedforsecurity=False).hexdigest()
        md5_2 = hashlib.md5(b2, usedforsecurity=False).hexdigest()
        sha_1 = hashlib.sha256(b1).hexdigest()
        sha_2 = hashlib.sha256(b2).hexdigest()
        lines = [
            f"Trạng thái : {'HỢP LỆ (MD5 trùng, nội dung khác)' if verified else 'KHÔNG KHỚP'}",
            f"msg1       : {m1} ({len(b1):,} byte)",
            f"  MD5      : {md5_1}",
            f"  SHA-256  : {sha_1}",
            f"msg2       : {m2} ({len(b2):,} byte)",
            f"  MD5      : {md5_2}",
            f"  SHA-256  : {sha_2}",
            "",
            f"=== Hexdump msg1 ({len(b1):,} byte) ===",
            *format_hexdump(b1),
            "",
            f"=== Hexdump msg2 ({len(b2):,} byte) ===",
            *format_hexdump(b2),
        ]
        return "\n".join(lines)

    def _run_collision_pair(self, out_dir: str):
        m1, m2 = generate_collision(out_dir)
        ok = verify_collision(m1, m2)
        return (m1, m2), self._format_collision_report(m1, m2, ok)

    def start_collision(self):
        if generate_collision is None or verify_collision is None:
            feedback(
                self.collisionStatus,
                f"Không nạp được md5collision_demo: {_HASHCLASH_IMPORT_ERROR}",
                True,
            )
            return
        raw_dir = self.collisionOutDir.text().strip() or "outputs/md5_demo"
        out_path = Path(raw_dir)
        if not out_path.is_absolute():
            out_path = _THIS_DIR.parent / out_path
        self.collisionReport.clear()
        self.verifyCollisionBtn.setEnabled(False)
        self.sendToCompareBtn.setEnabled(False)
        feedback(self.collisionStatus, "Đang chạy md5_fastcoll (tối đa 120s)…")
        self.start_job(self.show_collision, self._run_collision_pair, str(out_path))

    def show_collision(self, job):
        if job.error:
            feedback(self.collisionStatus, job.error, True)
            return
        self.collision_pair, report = job.value
        self.collisionReport.setPlainText(report)
        self.verifyCollisionBtn.setEnabled(True)
        self.sendToCompareBtn.setEnabled(True)
        feedback(self.collisionStatus, "Đã sinh và kiểm chứng cặp va chạm MD5.")

    def verify_existing_collision(self):
        raw_dir = self.collisionOutDir.text().strip() or "outputs/md5_demo"
        out_dir = Path(raw_dir)
        if not out_dir.is_absolute():
            out_dir = _THIS_DIR.parent / out_dir
        m1, m2 = out_dir / "msg1.bin", out_dir / "msg2.bin"
        if not (m1.is_file() and m2.is_file()):
            feedback(self.collisionStatus, "Chưa có msg1.bin hoặc msg2.bin trong thư mục.", True)
            return
        ok = verify_collision(str(m1), str(m2))
        self.collision_pair = (str(m1), str(m2))
        self.collisionReport.setPlainText(
            self._format_collision_report(str(m1), str(m2), ok)
        )
        self.sendToCompareBtn.setEnabled(True)
        feedback(
            self.collisionStatus,
            "Va chạm hợp lệ: cùng MD5, khác nội dung." if ok else "Không đạt điều kiện va chạm.",
            not ok,
        )

    def open_collision_in_compare(self):
        if not self.collision_pair:
            return
        self.firstFile.setText(self.collision_pair[0])
        self.secondFile.setText(self.collision_pair[1])
        self.tabs.setCurrentWidget(self.comparePage)
        self.start_comparison()


def main():
    app = QApplication(sys.argv)
    try:
        import taskB_ctypes
        window = DigestWindow(taskB_ctypes)
    except (OSError, AttributeError, RuntimeError) as exc:
        QMessageBox.critical(None, "Không mở được Hash Digest Tool", str(exc))
        return 1
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())