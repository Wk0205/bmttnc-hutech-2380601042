from flask import Flask, render_template, request
from cipher.caesar import CaesarCipher
from cipher.vigenere import VigenereCipher
from cipher.railfence import RailFenceCipher
from cipher.playfair import PlayFairCipher
from cipher.transposition import TranspositionCipher

app = Flask(__name__)

CIPHER_PAGES = {
    "caesar": {
        "template": "caesar.html",
        "active_page": "caesar",
        "cipher_title": "Caesar Cipher",
        "cipher_heading": "CAESAR CIPHER",
        "cipher_hint": "Ví dụ mẫu: Plain text = HUTECH, Key = 5 → Encrypted = MZYJHM (chỉ nhập chữ cái A–Z).",
        "encrypt_action": "/encrypt",
        "decrypt_action": "/decrypt",
        "key_type": "number",
        "plain_placeholder": "Nhập Plain Text (VD: HUTECH)",
        "cipher_placeholder": "Nhập Cipher Text (VD: MZYJHM)",
        "key_placeholder": "Nhập Key số nguyên (VD: 5)",
    },
    "vigenere": {
        "template": "vigenere.html",
        "active_page": "vigenere",
        "cipher_title": "Vigenère Cipher",
        "cipher_heading": "VIGENÈRE CIPHER",
        "cipher_hint": "Ví dụ mẫu: Plain text = HUTECH, Key = ABC → Encrypted = HVVEDJ.",
        "encrypt_action": "/vigenere/encrypt",
        "decrypt_action": "/vigenere/decrypt",
        "key_type": "text",
        "plain_placeholder": "Nhập Plain Text (VD: HUTECH)",
        "cipher_placeholder": "Nhập Cipher Text (VD: HVVEDJ)",
        "key_placeholder": "Nhập Key chuỗi chữ cái (VD: ABC)",
    },
    "railfence": {
        "template": "railfence.html",
        "active_page": "railfence",
        "cipher_title": "Rail Fence Cipher",
        "cipher_heading": "RAIL FENCE CIPHER",
        "cipher_hint": "Ví dụ mẫu: Plain text = HUTECHUNIVERSITY, Key = 3 → Encrypted = HCISUEHNVRIYTUET.",
        "encrypt_action": "/railfence/encrypt",
        "decrypt_action": "/railfence/decrypt",
        "key_type": "number",
        "plain_placeholder": "Nhập Plain Text (VD: HUTECHUNIVERSITY)",
        "cipher_placeholder": "Nhập Cipher Text (VD: HCISUEHNVRIYTUET)",
        "key_placeholder": "Nhập số hàng rào >= 2 (VD: 3)",
    },
    "playfair": {
        "template": "playfair.html",
        "active_page": "playfair",
        "cipher_title": "Playfair Cipher",
        "cipher_heading": "PLAYFAIR CIPHER",
        "cipher_hint": "Ví dụ mẫu: Plain text = HOMNAYHANHDONG, Key = MONARCHY → Encrypted = FHOANBBOOYHRYQ (chỉ nhập chữ cái A–Z).",
        "encrypt_action": "/playfair/encrypt",
        "decrypt_action": "/playfair/decrypt",
        "key_type": "text",
        "plain_placeholder": "Nhập Plain Text (VD: HOMNAYHANHDONG)",
        "cipher_placeholder": "Nhập Cipher Text (VD: FHOANBBOOYHRYQ)",
        "key_placeholder": "Nhập Key chuỗi chữ cái (VD: MONARCHY)",
    },
    "transposition": {
        "template": "transposition.html",
        "active_page": "transposition",
        "cipher_title": "Transposition Cipher",
        "cipher_heading": "TRANSPOSITION CIPHER",
        "cipher_hint": "Ví dụ mẫu: Plain text = HUTECH, Key = 3 → Encrypted = HEUCTH.",
        "encrypt_action": "/transposition/encrypt",
        "decrypt_action": "/transposition/decrypt",
        "key_type": "number",
        "plain_placeholder": "Nhập Plain Text (VD: HUTECH)",
        "cipher_placeholder": "Nhập Cipher Text (VD: HEUCTH)",
        "key_placeholder": "Nhập Key số cột >= 2 (VD: 3)",
    },
}


def render_cipher(name, **kwargs):
    ctx = dict(CIPHER_PAGES[name])
    ctx.setdefault("encrypted_text", None)
    ctx.setdefault("decrypted_text", None)
    ctx.setdefault("error", None)
    ctx.update(kwargs)
    return render_template(ctx["template"], **ctx)


# router routes for home page
@app.route("/")
def home():
    return render_template("index.html", active_page="home")


# router routes for caesar cipher
@app.route("/caesar")
def caesar():
    return render_cipher("caesar")


@app.route("/encrypt", methods=["POST"])
def caesar_encrypt():
    text = request.form["inputPlainText"].strip()
    key_raw = request.form["inputKeyPlain"]
    try:
        key = int(key_raw)
        encrypted_text = CaesarCipher().encrypt_text(text, key)
        return render_cipher("caesar", plain_text=text, key_plain=key, encrypted_text=encrypted_text)
    except Exception as e:
        return render_cipher("caesar", plain_text=text, key_plain=key_raw,
                             error=f"Không thể mã hoá (chỉ nhập chữ cái A–Z và key số nguyên). Chi tiết: {e}")


@app.route("/decrypt", methods=["POST"])
def caesar_decrypt():
    text = request.form["inputCipherText"].strip()
    key_raw = request.form["inputKeyCipher"]
    try:
        key = int(key_raw)
        decrypted_text = CaesarCipher().decrypt_text(text, key)
        return render_cipher("caesar", cipher_text=text, key_cipher=key, decrypted_text=decrypted_text)
    except Exception as e:
        return render_cipher("caesar", cipher_text=text, key_cipher=key_raw,
                             error=f"Không thể giải mã (chỉ nhập chữ cái A–Z và key số nguyên). Chi tiết: {e}")


# router routes for vigenere cipher (Bai tap mo rong)
@app.route("/vigenere")
def vigenere():
    return render_cipher("vigenere")


@app.route("/vigenere/encrypt", methods=["POST"])
def vigenere_encrypt():
    text = request.form["inputPlainText"]
    key = request.form["inputKeyPlain"].strip()
    try:
        if not key or not key.isalpha():
            raise ValueError("Key phải là chuỗi chữ cái A–Z.")
        encrypted_text = VigenereCipher().vigenere_encrypt(text, key)
        return render_cipher("vigenere", plain_text=text, key_plain=key, encrypted_text=encrypted_text)
    except Exception as e:
        return render_cipher("vigenere", plain_text=text, key_plain=key, error=str(e))


@app.route("/vigenere/decrypt", methods=["POST"])
def vigenere_decrypt():
    text = request.form["inputCipherText"]
    key = request.form["inputKeyCipher"].strip()
    try:
        if not key or not key.isalpha():
            raise ValueError("Key phải là chuỗi chữ cái A–Z.")
        decrypted_text = VigenereCipher().vigenere_decrypt(text, key)
        return render_cipher("vigenere", cipher_text=text, key_cipher=key, decrypted_text=decrypted_text)
    except Exception as e:
        return render_cipher("vigenere", cipher_text=text, key_cipher=key, error=str(e))


# router routes for rail fence cipher (Bai tap mo rong)
@app.route("/railfence")
def railfence():
    return render_cipher("railfence")


@app.route("/railfence/encrypt", methods=["POST"])
def railfence_encrypt():
    text = request.form["inputPlainText"]
    key_raw = request.form["inputKeyPlain"]
    try:
        key = int(key_raw)
        if key < 2:
            raise ValueError("Số hàng rào (Key) phải lớn hơn hoặc bằng 2.")
        encrypted_text = RailFenceCipher().rail_fence_encrypt(text, key)
        return render_cipher("railfence", plain_text=text, key_plain=key, encrypted_text=encrypted_text)
    except Exception as e:
        return render_cipher("railfence", plain_text=text, key_plain=key_raw, error=str(e))


@app.route("/railfence/decrypt", methods=["POST"])
def railfence_decrypt():
    text = request.form["inputCipherText"]
    key_raw = request.form["inputKeyCipher"]
    try:
        key = int(key_raw)
        if key < 2:
            raise ValueError("Số hàng rào (Key) phải lớn hơn hoặc bằng 2.")
        decrypted_text = RailFenceCipher().rail_fence_decrypt(text, key)
        return render_cipher("railfence", cipher_text=text, key_cipher=key, decrypted_text=decrypted_text)
    except Exception as e:
        return render_cipher("railfence", cipher_text=text, key_cipher=key_raw, error=str(e))


# router routes for playfair cipher (Bai tap mo rong)
@app.route("/playfair")
def playfair():
    return render_cipher("playfair")


@app.route("/playfair/encrypt", methods=["POST"])
def playfair_encrypt():
    text = request.form["inputPlainText"].strip()
    key = request.form["inputKeyPlain"].strip()
    try:
        pf = PlayFairCipher()
        matrix = pf.create_playfair_matrix(key)
        encrypted_text = pf.playfair_encrypt(text, matrix)
        return render_cipher("playfair", plain_text=text, key_plain=key,
                             encrypted_text=encrypted_text, matrix_encrypt=matrix)
    except Exception as e:
        return render_cipher("playfair", plain_text=text, key_plain=key,
                             error=f"Không thể mã hoá Playfair (chỉ nhập chữ cái A–Z không khoảng trắng). Chi tiết: {e}")


@app.route("/playfair/decrypt", methods=["POST"])
def playfair_decrypt():
    text = request.form["inputCipherText"].strip()
    key = request.form["inputKeyCipher"].strip()
    try:
        pf = PlayFairCipher()
        matrix = pf.create_playfair_matrix(key)
        decrypted_text = pf.playfair_decrypt(text, matrix)
        return render_cipher("playfair", cipher_text=text, key_cipher=key,
                             decrypted_text=decrypted_text, matrix_decrypt=matrix)
    except Exception as e:
        return render_cipher("playfair", cipher_text=text, key_cipher=key,
                             error=f"Không thể giải mã Playfair (chỉ nhập chữ cái A–Z độ dài chẵn). Chi tiết: {e}")


# router routes for transposition cipher (Bai tap mo rong)
@app.route("/transposition")
def transposition():
    return render_cipher("transposition")


@app.route("/transposition/encrypt", methods=["POST"])
def transposition_encrypt():
    text = request.form["inputPlainText"]
    key_raw = request.form["inputKeyPlain"]
    try:
        key = int(key_raw)
        if key < 2:
            raise ValueError("Key (số cột) phải lớn hơn hoặc bằng 2.")
        encrypted_text = TranspositionCipher().encrypt(text, key)
        return render_cipher("transposition", plain_text=text, key_plain=key, encrypted_text=encrypted_text)
    except Exception as e:
        return render_cipher("transposition", plain_text=text, key_plain=key_raw, error=str(e))


@app.route("/transposition/decrypt", methods=["POST"])
def transposition_decrypt():
    text = request.form["inputCipherText"]
    key_raw = request.form["inputKeyCipher"]
    try:
        key = int(key_raw)
        if key < 2:
            raise ValueError("Key (số cột) phải lớn hơn hoặc bằng 2.")
        decrypted_text = TranspositionCipher().decrypt(text, key)
        return render_cipher("transposition", cipher_text=text, key_cipher=key, decrypted_text=decrypted_text)
    except Exception as e:
        return render_cipher("transposition", cipher_text=text, key_cipher=key_raw, error=str(e))


# main function
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5050, debug=True)
