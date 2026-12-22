import asyncio
import base64
import json
import threading
import tornado.ioloop
import tornado.websocket
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad


def decrypt_aes_verify(key_hex: str, encrypted_b64: str) -> str:
    key = bytes.fromhex(key_hex)
    raw = base64.b64decode(encrypted_b64)
    iv = raw[:AES.block_size]
    ciphertext = raw[AES.block_size:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ciphertext), AES.block_size).decode("utf-8")


class AESWebSocketClient:
    def __init__(self, io_loop):
        self.io_loop = io_loop
        self.connection = None
        self.response_event = threading.Event()

    async def connect(self):
        print("Connecting to ws://localhost:8889/websocket/ ...", flush=True)
        self.connection = await tornado.websocket.websocket_connect(
            url="ws://localhost:8889/websocket/",
            on_message_callback=self.on_message,
            ping_interval=10,
            ping_timeout=10,
        )
        print("Connected! Nhập thông điệp để server mã hóa AES (gõ 'exit' để thoát).", flush=True)
        threading.Thread(target=self.input_loop, daemon=True).start()

    def on_message(self, message):
        if message is None:
            print("Server closed connection.", flush=True)
            self.io_loop.stop()
            return

        data = json.loads(message)
        verified = decrypt_aes_verify(data["aes_key_hex"], data["encrypted_base64"])
        print("\n--- KẾT QUẢ MÃ HÓA AES TỪ SERVER ---", flush=True)
        print(f"Thông điệp gốc   : {data['original_message']}", flush=True)
        print(f"AES Key (hex)    : {data['aes_key_hex']}", flush=True)
        print(f"IV (hex)         : {data['iv_hex']}", flush=True)
        print(f"Ciphertext (hex) : {data['ciphertext_hex']}", flush=True)
        print(f"Encrypted (b64)  : {data['encrypted_base64']}", flush=True)
        print(f"Giải mã kiểm tra : {verified}", flush=True)
        print("------------------------------------\n", flush=True)
        self.response_event.set()

    def input_loop(self):
        while True:
            try:
                msg = input("Nhập thông điệp ('exit' để thoát): ")
            except EOFError:
                self.io_loop.add_callback(self.close)
                break
            if msg.strip().lower() == "exit":
                self.io_loop.add_callback(self.close)
                break
            if not msg:
                continue
            self.response_event.clear()
            self.io_loop.add_callback(self.connection.write_message, msg)
            self.response_event.wait(timeout=5)

    def close(self):
        if self.connection is not None:
            self.connection.close()
        self.io_loop.stop()


def main():
    asyncio.set_event_loop(asyncio.new_event_loop())
    io_loop = tornado.ioloop.IOLoop.current()
    client = AESWebSocketClient(io_loop)
    io_loop.add_callback(client.connect)
    io_loop.start()


if __name__ == "__main__":
    main()
