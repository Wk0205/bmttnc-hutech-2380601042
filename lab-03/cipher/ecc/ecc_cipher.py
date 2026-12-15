import os
import ecdsa

KEYS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'keys')
if not os.path.exists(KEYS_DIR):
    os.makedirs(KEYS_DIR)


class ECCCipher:
    def __init__(self):
        pass

    def generate_keys(self):
        sk = ecdsa.SigningKey.generate()  # Tao khoa rieng tu
        vk = sk.get_verifying_key()       # Lay khoa cong khai tu khoa rieng tu

        with open(os.path.join(KEYS_DIR, 'privateKey.pem'), 'wb') as p:
            p.write(sk.to_pem())

        with open(os.path.join(KEYS_DIR, 'publicKey.pem'), 'wb') as p:
            p.write(vk.to_pem())

    def load_keys(self):
        with open(os.path.join(KEYS_DIR, 'privateKey.pem'), 'rb') as p:
            sk = ecdsa.SigningKey.from_pem(p.read())

        with open(os.path.join(KEYS_DIR, 'publicKey.pem'), 'rb') as p:
            vk = ecdsa.VerifyingKey.from_pem(p.read())

        return sk, vk

    def sign(self, message, key):
        # Ky du lieu bang khoa rieng tu
        return key.sign(message.encode('utf-8'))

    def verify(self, message, signature, key):
        _, vk = self.load_keys()
        try:
            return vk.verify(signature, message.encode('utf-8'))
        except ecdsa.BadSignatureError:
            return False
