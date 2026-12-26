"""Run with Python 3 and PyQt6 after building hash_digest_core."""
import sys
from pathlib import Path

from PyQt6 import uic
from PyQt6.QtCore import QThread
from PyQt6.QtWidgets import QApplication, QFileDialog, QMainWindow, QMessageBox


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
    label.setStyleSheet("color: #ad3041" if error else "color: #006b61")
    label.setText(message)


class DigestWindow(QMainWindow):
    def __init__(self, core):
        super().__init__()
        uic.loadUi(str(Path(__file__).with_suffix(".ui")), self)
        self.core = core
        self.job = None
        self.hex_value = ""
        self.engine.setText(core.openssl_version())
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
        self.runCheck.clicked.connect(lambda: self.start_test(core.check_hashes))
        self.runBench.clicked.connect(lambda: self.start_test(core.benchmark))
        self.browseFolder.clicked.connect(lambda: self.pick(self.folder, True))
        self.browseCsr.clicked.connect(lambda: self.pick(self.csrPath))
        self.makeKey.clicked.connect(lambda: self.pki("key"))
        self.makeCsr.clicked.connect(lambda: self.pki("csr"))
        self.verify.clicked.connect(lambda: self.pki("verify"))
        for field in (self.folder, self.domain, self.csrPath):
            field.textChanged.connect(self.pkiStatus.clear)
        self.refresh()

    def pick(self, field, directory=False):
        path = (QFileDialog.getExistingDirectory(self, "Chọn thư mục") if directory
                else QFileDialog.getOpenFileName(self, "Chọn tệp")[0])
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
        self.message.setPlaceholderText("Ví dụ 61 62 63" if mode == 1 else "Nhập văn bản hoặc để trống để băm chuỗi rỗng")
        self.length.setEnabled(bool(self.core.alg_flags(self.algorithm.currentText()) & self.core.NT_ALG_XOF))
        self.count.setText("Đọc theo từng khối" if mode == 2 else "")
        self.result.clear()
        self.resultLabel.setText("Mã băm · Hex")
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
        self.start_job(self.show_digest, function, self.algorithm.currentText(), data, self.length.value())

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

    def start_test(self, function):
        feedback(self.testStatus, "Đang chạy…")
        self.start_job(self.show_test, function)

    def show_test(self, job):
        if job.error:
            feedback(self.testStatus, job.error, True)
            return
        self.report.appendPlainText(job.value + "\n")
        feedback(self.testStatus, "Đã hoàn tất.")

    def show_digest(self, job):
        if job.error:
            feedback(self.status, "Không tính được mã băm. Kiểm tra dữ liệu và quyền đọc tệp.", True)
            return
        self.hex_value = job.value.hex()
        self.resultLabel.setText(f"Mã băm · Hex · {len(job.value):,} byte")
        # Bound line length when displaying long SHAKE outputs.
        self.result.setPlainText("\n".join(self.hex_value[i:i + 256] for i in range(0, len(self.hex_value), 256)))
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
            feedback(self.status, "Hai mã băm khác nhau.", True)

    def copy_digest(self):
        QApplication.clipboard().setText(self.hex_value)
        if not self.expected.text():
            feedback(self.status, "Đã sao chép mã băm.")

    def save_digest(self):
        path, _ = QFileDialog.getSaveFileName(self, "Lưu mã băm nhị phân", "digest.bin")
        if not path:
            return
        try:
            if self.mode.currentIndex() == 2 and Path(path).resolve() == Path(self.filePath.text()).resolve():
                raise ValueError("Hãy chọn tệp khác với tệp đầu vào.")
            Path(path).write_bytes(bytes.fromhex(self.hex_value))
            feedback(self.status, "Đã lưu mã băm dạng nhị phân.")
        except (OSError, ValueError) as exc:
            feedback(self.status, str(exc), True)

    def closeEvent(self, event):
        if self.job is not None:
            label = self.testStatus if self.tabs.currentWidget() == self.testPage else self.status
            feedback(label, "Chờ tác vụ hoàn tất trước khi đóng cửa sổ.")
            event.ignore()
        else:
            super().closeEvent(event)

    def pki(self, action):
        try:
            if action == "verify":
                self.core.verify_csr(self.csrPath.text())
                feedback(self.pkiStatus, "Chữ ký của CSR hợp lệ.")
                return
            if not self.folder.text().strip():
                raise ValueError("Hãy chọn thư mục chứa khóa.")
            folder = Path(self.folder.text())
            if action == "key":
                self.core.generate_key(folder)
                feedback(self.pkiStatus, "Đã tạo server-ecdsa384.key.")
                return
            pem = folder / "server.csr"
            if pem.exists() or (folder / "server.der").exists():
                answer = QMessageBox.question(self, "Ghi đè CSR", "Thay server.csr và server.der hiện có?")
                if answer != QMessageBox.StandardButton.Yes:
                    return
            self.core.generate_csr(folder, self.domain.text().strip())
            self.csrPath.setText(str(pem))
            feedback(self.pkiStatus, "Đã tạo server.csr và server.der.")
        except (OSError, ValueError) as exc:
            feedback(self.pkiStatus, str(exc), True)


def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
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
