import os
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives import serialization

PEM_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "server_public_key.pem")


def generate_dh_parameters():
    parameters = dh.generate_parameters(generator=2, key_size=2048)
    return parameters


def generate_server_key_pair(parameters):
    private_key = parameters.generate_private_key()
    public_key = private_key.public_key()
    return private_key, public_key


def main():
    print("Đang tạo tham số DH 2048-bit (vui lòng chờ 10-30 giây)...", flush=True)
    parameters = generate_dh_parameters()
    private_key, public_key = generate_server_key_pair(parameters)

    with open(PEM_PATH, "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))
    print(f"Generated {PEM_PATH} successfully.")


if __name__ == "__main__":
    main()
