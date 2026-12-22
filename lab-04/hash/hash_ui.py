import sys
import hashlib
from Crypto.Hash import SHA3_256
from PyQt5.QtWidgets import (
    QApplication,
    QMainWindow,
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QLabel,
    QTextEdit,
    QLineEdit,
    QPushButton,
    QGroupBox,
    QGridLayout,
    QMessageBox,
)
from md5_hash import md5 as custom_md5


class HashAlgorithmsWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Lab 04 - Câu 03: Hash Algorithms UI (MD5, SHA-256, SHA-3, BLAKE2)")
        self.resize(780, 560)
        self._init_ui()

    def _init_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        layout = QVBoxLayout(central)

        title = QLabel("ỨNG DỤNG HÀM BĂM: MD5, SHA-256, SHA-3, BLAKE2")
        title.setStyleSheet("font-size: 16px; font-weight: bold; color: #1e3a8a; padding: 4px;")
        layout.addWidget(title)

        # Input
        in_group = QGroupBox("Dữ liệu đầu vào")
        in_layout = QVBoxLayout(in_group)
        self.txt_input = QTextEdit()
        self.txt_input.setPlaceholderText("Nhập chuỗi văn bản cần băm (ví dụ: hutech university)...")
        self.txt_input.setMaximumHeight(90)
        in_layout.addWidget(self.txt_input)

        btn_row = QHBoxLayout()
        self.btn_hash = QPushButton("Tính tất cả mã băm")
        self.btn_hash.setStyleSheet("font-weight: bold; padding: 6px 14px;")
        self.btn_hash.clicked.connect(self.compute_hashes)
        btn_row.addWidget(self.btn_hash)

        self.btn_clear = QPushButton("Xóa")
        self.btn_clear.clicked.connect(self.clear_all)
        btn_row.addWidget(self.btn_clear)
        btn_row.addStretch()
        in_layout.addLayout(btn_row)

        layout.addWidget(in_group)

        # Outputs
        out_group = QGroupBox("Kết quả băm (Hex)")
        grid = QGridLayout(out_group)

        self.outputs = {}
        algorithms = [
            ("md5_custom", "MD5 (Tự cài đặt - md5_hash.py):"),
            ("md5_lib", "MD5 (Thư viện hashlib):"),
            ("sha256", "SHA-256:"),
            ("sha3", "SHA-3 (256-bit):"),
            ("blake2", "BLAKE2b (64 bytes):"),
        ]

        for row, (key, label) in enumerate(algorithms):
            grid.addWidget(QLabel(label), row, 0)
            line_edit = QLineEdit()
            line_edit.setReadOnly(True)
            grid.addWidget(line_edit, row, 1)
            btn_copy = QPushButton("Copy")
            btn_copy.setFixedWidth(65)
            btn_copy.clicked.connect(lambda _checked, k=key: self.copy_value(k))
            grid.addWidget(btn_copy, row, 2)
            self.outputs[key] = line_edit

        layout.addWidget(out_group)

    def compute_hashes(self):
        text = self.txt_input.toPlainText()
        data = text.encode("utf-8")

        self.outputs["md5_custom"].setText(custom_md5(data))
        self.outputs["md5_lib"].setText(hashlib.md5(data).hexdigest())
        self.outputs["sha256"].setText(hashlib.sha256(data).hexdigest())

        sha3_hash = SHA3_256.new()
        sha3_hash.update(data)
        self.outputs["sha3"].setText(sha3_hash.digest().hex())

        self.outputs["blake2"].setText(hashlib.blake2b(data, digest_size=64).digest().hex())

    def copy_value(self, key: str):
        value = self.outputs[key].text()
        if not value:
            QMessageBox.information(self, "Thông báo", "Chưa có giá trị băm để sao chép.")
            return
        QApplication.clipboard().setText(value)
        QMessageBox.information(self, "Đã sao chép", f"Đã sao chép mã băm vào Clipboard:\n{value}")

    def clear_all(self):
        self.txt_input.clear()
        for field in self.outputs.values():
            field.clear()


def main():
    app = QApplication(sys.argv)
    window = HashAlgorithmsWindow()
    window.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
