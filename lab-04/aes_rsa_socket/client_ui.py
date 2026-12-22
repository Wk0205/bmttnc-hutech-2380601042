import sys
import socket
import threading
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Util.Padding import pad, unpad
from PyQt5.QtCore import QObject, pyqtSignal
from PyQt5.QtWidgets import (
    QApplication,
    QMainWindow,
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QTextEdit,
    QMessageBox,
    QGroupBox,
)


def encrypt_message(key: bytes, message: str) -> bytes:
    cipher = AES.new(key, AES.MODE_CBC)
    ciphertext = cipher.encrypt(pad(message.encode("utf-8"), AES.block_size))
    return cipher.iv + ciphertext


def decrypt_message(key: bytes, encrypted_message: bytes) -> str:
    iv = encrypted_message[:AES.block_size]
    ciphertext = encrypted_message[AES.block_size:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    decrypted_message = unpad(cipher.decrypt(ciphertext), AES.block_size)
    return decrypted_message.decode("utf-8")


class SocketSignals(QObject):
    connected = pyqtSignal(str)
    message_received = pyqtSignal(str)
    status_changed = pyqtSignal(str)
    error_occurred = pyqtSignal(str)
    disconnected = pyqtSignal()


class AesRsaClientWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Lab 04 - Câu 01: AES + RSA Encrypted Socket Chat")
        self.resize(680, 520)

        self.client_socket = None
        self.aes_key = None
        self.is_connected = False

        self.signals = SocketSignals()
        self.signals.connected.connect(self.on_connected)
        self.signals.message_received.connect(self.on_message_received)
        self.signals.status_changed.connect(self.on_status_changed)
        self.signals.error_occurred.connect(self.on_error)
        self.signals.disconnected.connect(self.on_disconnected)

        self._init_ui()

    def _init_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        main_layout = QVBoxLayout(central)

        title = QLabel("AES + RSA SOCKET CHAT CLIENT")
        title.setStyleSheet("font-size: 16px; font-weight: bold; color: #1e3a8a; padding: 4px;")
        main_layout.addWidget(title)

        # Connection settings
        conn_group = QGroupBox("Kết nối Server")
        conn_layout = QHBoxLayout(conn_group)

        conn_layout.addWidget(QLabel("Host:"))
        self.txt_host = QLineEdit("localhost")
        conn_layout.addWidget(self.txt_host)

        conn_layout.addWidget(QLabel("Port:"))
        self.txt_port = QLineEdit("12345")
        self.txt_port.setFixedWidth(80)
        conn_layout.addWidget(self.txt_port)

        self.btn_connect = QPushButton("Kết nối")
        self.btn_connect.clicked.connect(self.connect_server)
        conn_layout.addWidget(self.btn_connect)

        self.btn_disconnect = QPushButton("Ngắt kết nối")
        self.btn_disconnect.setEnabled(False)
        self.btn_disconnect.clicked.connect(self.disconnect_server)
        conn_layout.addWidget(self.btn_disconnect)

        main_layout.addWidget(conn_group)

        # Session key info
        key_layout = QHBoxLayout()
        key_layout.addWidget(QLabel("Khóa phiên AES (hex):"))
        self.txt_aes_key = QLineEdit()
        self.txt_aes_key.setReadOnly(True)
        self.txt_aes_key.setPlaceholderText("Chưa kết nối...")
        key_layout.addWidget(self.txt_aes_key)
        main_layout.addLayout(key_layout)

        # Status
        self.lbl_status = QLabel("Trạng thái: Chưa kết nối")
        self.lbl_status.setStyleSheet("color: #6b7280; font-style: italic;")
        main_layout.addWidget(self.lbl_status)

        # Chat log
        self.txt_chat = QTextEdit()
        self.txt_chat.setReadOnly(True)
        main_layout.addWidget(self.txt_chat)

        # Input message
        send_layout = QHBoxLayout()
        self.txt_message = QLineEdit()
        self.txt_message.setPlaceholderText("Nhập tin nhắn cần gửi (gõ 'exit' để thoát)...")
        self.txt_message.setEnabled(False)
        self.txt_message.returnPressed.connect(self.send_message)
        send_layout.addWidget(self.txt_message)

        self.btn_send = QPushButton("Gửi")
        self.btn_send.setEnabled(False)
        self.btn_send.clicked.connect(self.send_message)
        send_layout.addWidget(self.btn_send)

        main_layout.addLayout(send_layout)

    def connect_server(self):
        host = self.txt_host.text().strip()
        try:
            port = int(self.txt_port.text().strip())
        except ValueError:
            QMessageBox.warning(self, "Lỗi", "Port phải là số nguyên.")
            return

        self.btn_connect.setEnabled(False)
        self.lbl_status.setText("Trạng thái: Đang tạo khóa RSA-2048 và kết nối...")

        t = threading.Thread(target=self._connect_worker, args=(host, port), daemon=True)
        t.start()

    def _connect_worker(self, host: str, port: int):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.connect((host, port))

            client_key = RSA.generate(2048)

            # Receive server's public key
            _server_public_key = RSA.import_key(sock.recv(2048))

            # Send client's public key
            sock.send(client_key.publickey().export_key(format="PEM"))

            # Receive encrypted AES session key
            encrypted_aes_key = sock.recv(2048)
            cipher_rsa = PKCS1_OAEP.new(client_key)
            aes_key = cipher_rsa.decrypt(encrypted_aes_key)

            self.client_socket = sock
            self.aes_key = aes_key
            self.is_connected = True

            self.signals.connected.emit(aes_key.hex())

            # Receive loop
            while self.is_connected:
                encrypted_msg = sock.recv(1024)
                if not encrypted_msg:
                    break
                decrypted_msg = decrypt_message(aes_key, encrypted_msg)
                self.signals.message_received.emit(decrypted_msg)
        except Exception as e:
            if self.is_connected or self.client_socket is None:
                self.signals.error_occurred.emit(str(e))
        finally:
            self._cleanup_socket()
            self.signals.disconnected.emit()

    def _cleanup_socket(self):
        self.is_connected = False
        if self.client_socket is not None:
            try:
                self.client_socket.close()
            except Exception:
                pass
            self.client_socket = None
        self.aes_key = None

    def on_connected(self, aes_key_hex: str):
        self.txt_aes_key.setText(aes_key_hex)
        self.lbl_status.setText("Trạng thái: Đã kết nối an toàn (RSA + AES-128-CBC)")
        self.lbl_status.setStyleSheet("color: #15803d; font-weight: bold;")
        self.btn_disconnect.setEnabled(True)
        self.txt_message.setEnabled(True)
        self.btn_send.setEnabled(True)
        self.txt_chat.append("<i>[Hệ thống] Đã kết nối tới server và trao đổi khóa AES thành công.</i>")

    def on_message_received(self, msg: str):
        self.txt_chat.append(f"<b>[Client khác]:</b> {msg}")

    def on_status_changed(self, text: str):
        self.lbl_status.setText(f"Trạng thái: {text}")

    def on_error(self, err: str):
        QMessageBox.critical(self, "Lỗi kết nối", f"Không thể kết nối hoặc đã mất kết nối:\n{err}")

    def on_disconnected(self):
        self.btn_connect.setEnabled(True)
        self.btn_disconnect.setEnabled(False)
        self.txt_message.setEnabled(False)
        self.btn_send.setEnabled(False)
        self.txt_aes_key.clear()
        self.lbl_status.setText("Trạng thái: Đã ngắt kết nối")
        self.lbl_status.setStyleSheet("color: #6b7280; font-style: italic;")
        self.txt_chat.append("<i>[Hệ thống] Đã đóng kết nối.</i>")

    def send_message(self):
        if not self.is_connected or self.client_socket is None or self.aes_key is None:
            return
        message = self.txt_message.text().strip()
        if not message:
            return
        try:
            encrypted = encrypt_message(self.aes_key, message)
            self.client_socket.send(encrypted)
            self.txt_chat.append(f"<b>[Bạn]:</b> {message}")
            self.txt_message.clear()
            if message == "exit":
                self._cleanup_socket()
        except Exception as e:
            QMessageBox.critical(self, "Lỗi gửi tin", str(e))

    def disconnect_server(self):
        if self.is_connected and self.client_socket is not None and self.aes_key is not None:
            try:
                self.client_socket.send(encrypt_message(self.aes_key, "exit"))
            except Exception:
                pass
        self._cleanup_socket()

    def closeEvent(self, event):
        self.disconnect_server()
        event.accept()


def main():
    app = QApplication(sys.argv)
    window = AesRsaClientWindow()
    window.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
