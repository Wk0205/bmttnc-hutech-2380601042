import asyncio
import base64
import json
import tornado.ioloop
import tornado.web
import tornado.websocket
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad

# Khóa AES 128-bit (16 bytes) dùng để mã hóa thông điệp từ client
AES_KEY = get_random_bytes(16)


def encrypt_aes(key: bytes, plaintext: str) -> tuple[bytes, bytes]:
    cipher = AES.new(key, AES.MODE_CBC)
    ciphertext = cipher.encrypt(pad(plaintext.encode("utf-8"), AES.block_size))
    return cipher.iv, ciphertext


class AESWebSocketServer(tornado.websocket.WebSocketHandler):
    clients = set()

    def check_origin(self, origin):
        return True

    def open(self):
        AESWebSocketServer.clients.add(self)
        print(f"Client connected. Total clients: {len(AESWebSocketServer.clients)}", flush=True)

    def on_message(self, message: str):
        print(f"Received message from client: {message}", flush=True)
        iv, ciphertext = encrypt_aes(AES_KEY, message)
        encrypted_blob = iv + ciphertext

        response = {
            "original_message": message,
            "aes_key_hex": AES_KEY.hex(),
            "iv_hex": iv.hex(),
            "ciphertext_hex": ciphertext.hex(),
            "encrypted_base64": base64.b64encode(encrypted_blob).decode("utf-8"),
        }
        self.write_message(json.dumps(response, ensure_ascii=False))
        print(f"Sent AES encrypted result: {response['encrypted_base64']}", flush=True)

    def on_close(self):
        AESWebSocketServer.clients.discard(self)
        print(f"Client disconnected. Total clients: {len(AESWebSocketServer.clients)}", flush=True)


def main():
    asyncio.set_event_loop(asyncio.new_event_loop())

    app = tornado.web.Application(
        [(r"/websocket/", AESWebSocketServer)],
        websocket_ping_interval=10,
        websocket_ping_timeout=10,
    )
    app.listen(8889)
    print(f"AES WebSocket Server listening on ws://localhost:8889/websocket/ (AES Key: {AES_KEY.hex()})", flush=True)

    io_loop = tornado.ioloop.IOLoop.current()
    io_loop.start()


if __name__ == "__main__":
    main()
