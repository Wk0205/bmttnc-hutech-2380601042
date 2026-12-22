import os
import sys
import threading
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives import serialization
from PyQt5.QtCore import QObject, pyqtSignal
from PyQt5.QtWidgets import (
    QApplication,
    QMainWindow,
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QTextEdit,
    QComboBox,
    QGroupBox,
    QMessageBox,
)


class DHSignals(QObject):
    server_done = pyqtSignal(str, str)
    error = pyqtSignal(str)


class DHKeyPairWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Lab 04 - Câu 02: Diffie-Hellman Key Pair UI")
        self.resize(740, 580)

        self.base_dir = os.path.dirname(os.path.abspath(__file__))
        self.pem_path = os.path.join(self.base_dir, "server_public_key.pem")
        self.server_private_key = None

        self.signals = DHSignals()
        self.signals.server_done.connect(self.on_server_generated)
        self.signals.error.connect(self.on_error)

        self._init_ui()
        self._load_existing_pem()

    def _init_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        layout = QVBoxLayout(central)

        title = QLabel("DIFFIE-HELLMAN KEY EXCHANGE (CLIENT - SERVER)")
        title.setStyleSheet("font-size: 16px; font-weight: bold; color: #1e3a8a; padding: 4px;")
        layout.addWidget(title)

        # Server section
        srv_group = QGroupBox("Bước 1: Server tạo tham số DH & Public Key")
        srv_layout = QVBoxLayout(srv_group)

        top_row = QHBoxLayout()
        top_row.addWidget(QLabel("Kích thước khóa (bit):"))
        self.cmb_key_size = QComboBox()
        self.cmb_key_size.addItems(["2048", "1024", "512"])
        top_row.addWidget(self.cmb_key_size)

        self.btn_gen_server = QPushButton("Tạo khóa Server & Lưu server_public_key.pem")
        self.btn_gen_server.clicked.connect(self.generate_server_key)
        top_row.addWidget(self.btn_gen_server)
        top_row.addStretch()
        srv_layout.addLayout(top_row)

        self.lbl_server_status = QLabel(f"File PEM: {self.pem_path}")
        self.lbl_server_status.setStyleSheet("color: #374151;")
        srv_layout.addWidget(self.lbl_server_status)

        self.txt_server_pub = QTextEdit()
        self.txt_server_pub.setReadOnly(True)
        self.txt_server_pub.setPlaceholderText("Nội dung server_public_key.pem sẽ hiển thị tại đây...")
        self.txt_server_pub.setMaximumHeight(160)
        srv_layout.addWidget(self.txt_server_pub)

        layout.addWidget(srv_group)

        # Client section
        cli_group = QGroupBox("Bước 2: Client tải Public Key Server & Tính Shared Secret")
        cli_layout = QVBoxLayout(cli_group)

        btn_row = QHBoxLayout()
        self.btn_derive = QPushButton("Tạo khóa Client & Tính Shared Secret")
        self.btn_derive.clicked.connect(self.derive_client_secret)
        btn_row.addWidget(self.btn_derive)
        btn_row.addStretch()
        cli_layout.addLayout(btn_row)

        cli_layout.addWidget(QLabel("Client Shared Secret (hex):"))
        self.txt_shared_secret = QTextEdit()
        self.txt_shared_secret.setReadOnly(True)
        self.txt_shared_secret.setPlaceholderText("Shared Secret của Client...")
        self.txt_shared_secret.setMaximumHeight(130)
        cli_layout.addWidget(self.txt_shared_secret)

        self.lbl_verify = QLabel("Kiểm chứng trao đổi khóa: Chưa thực hiện")
        self.lbl_verify.setStyleSheet("color: #6b7280; font-style: italic;")
        cli_layout.addWidget(self.lbl_verify)

        layout.addWidget(cli_group)

    def _load_existing_pem(self):
        if os.path.exists(self.pem_path):
            try:
                with open(self.pem_path, "r", encoding="utf-8") as f:
                    self.txt_server_pub.setPlainText(f.read())
                self.lbl_server_status.setText(f"Đã tải sẵn file hiện có: {self.pem_path}")
            except Exception:
                pass

    def generate_server_key(self):
        key_size = int(self.cmb_key_size.currentText())
        self.btn_gen_server.setEnabled(False)
        self.lbl_server_status.setText(f"Đang sinh tham số DH {key_size}-bit (có thể mất vài giây)...")

        def worker():
            try:
                parameters = dh.generate_parameters(generator=2, key_size=key_size)
                private_key = parameters.generate_private_key()
                public_key = private_key.public_key()
                pem_bytes = public_key.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo,
                )
                with open(self.pem_path, "wb") as f:
                    f.write(pem_bytes)
                self.server_private_key = private_key
                self.signals.server_done.emit(pem_bytes.decode("utf-8"), str(key_size))
            except Exception as e:
                self.signals.error.emit(str(e))

        threading.Thread(target=worker, daemon=True).start()

    def on_server_generated(self, pem_text: str, key_size: str):
        self.btn_gen_server.setEnabled(True)
        self.txt_server_pub.setPlainText(pem_text)
        self.lbl_server_status.setText(f"Đã tạo khóa Server ({key_size}-bit) và lưu vào {self.pem_path}")
        self.lbl_server_status.setStyleSheet("color: #15803d; font-weight: bold;")

    def on_error(self, err: str):
        self.btn_gen_server.setEnabled(True)
        QMessageBox.critical(self, "Lỗi", err)

    def derive_client_secret(self):
        if not os.path.exists(self.pem_path):
            QMessageBox.warning(self, "Thiếu file", "Chưa tìm thấy server_public_key.pem. Hãy tạo khóa Server trước!")
            return
        try:
            with open(self.pem_path, "rb") as f:
                server_public_key = serialization.load_pem_public_key(f.read())

            parameters = server_public_key.parameters()
            client_private_key = parameters.generate_private_key()
            client_public_key = client_private_key.public_key()

            client_shared_secret = client_private_key.exchange(server_public_key)
            self.txt_shared_secret.setPlainText(client_shared_secret.hex())

            if self.server_private_key is not None:
                server_shared_secret = self.server_private_key.exchange(client_public_key)
                if server_shared_secret == client_shared_secret:
                    self.lbl_verify.setText("Kiểm chứng: KHỚP 100% (Server Shared Secret == Client Shared Secret)")
                    self.lbl_verify.setStyleSheet("color: #15803d; font-weight: bold;")
                else:
                    self.lbl_verify.setText("Kiểm chứng: KHÔNG KHỚP!")
                    self.lbl_verify.setStyleSheet("color: #dc2626; font-weight: bold;")
            else:
                self.lbl_verify.setText(
                    "Đã tính Shared Secret từ server_public_key.pem có sẵn (nhấn Bước 1 để kiểm chứng 2 chiều)."
                )
                self.lbl_verify.setStyleSheet("color: #1d4ed8;")
        except Exception as e:
            QMessageBox.critical(self, "Lỗi", f"Không thể tính Shared Secret:\n{e}")


def main():
    app = QApplication(sys.argv)
    window = DHKeyPairWindow()
    window.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
