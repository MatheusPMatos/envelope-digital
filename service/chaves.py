from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes,padding
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import secrets
import base64
import os


keys_store = { }
iv = bytes(16)

def generate_keys(user_key: str):
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    public_key = private_key.public_key()

    pem_private = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    pem_public = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    keys_store[user_key] = {
        "private": pem_private,
        "public": pem_public
    }

    return pem_public.decode(), pem_private.decode()


def encrypt_message(user_key: str, message: str):

    simetric_key = base64.b64decode(user_key)

    iv = os.urandom(16)

    cipher = Cipher(
        algorithms.AES(simetric_key),
        modes.CBC(iv),
        backend=default_backend()
    )

    encryptor = cipher.encryptor()

    padder = padding.PKCS7(128).padder()
    padded_message = padder.update(message.encode()) + padder.finalize()

    ciphertext = encryptor.update(padded_message) + encryptor.finalize()

    return base64.b64encode(iv + ciphertext).decode()


def decrypt_message(user_key: str, encrypted_b64: str):
    
    simetric_key = base64.b64decode(user_key)

    encrypted_data = base64.b64decode(encrypted_b64)

    iv = encrypted_data[:16]
    ciphertext = encrypted_data[16:]

    cipher = Cipher(
        algorithms.AES(simetric_key),
        modes.CBC(iv),
        backend=default_backend()
    )

    decryptor = cipher.decryptor()

    padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    plaintext = unpadder.update(padded_plaintext) + unpadder.finalize()

    return plaintext.decode()

def gerar_chave_simetrica(public_key_pem: str) -> str:
    """Gera uma chave simétrica (AES) e a criptografa com a chave pública RSA"""

    chave_simetrica = secrets.token_bytes(16)

    loaded_public_key = serialization.load_pem_public_key(
        public_key_pem.encode(),
        backend=default_backend()
    )

    encrypted_key = loaded_public_key.encrypt(
        chave_simetrica,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    return base64.b64encode(encrypted_key).decode()

def decrypt_assimetric_key(private_key_pem: str, encrypted_key: str) -> bytes:

    encrypted_key = base64.b64decode(encrypted_key)

    private_key = serialization.load_pem_private_key(
        private_key_pem.encode(),
        password=None,
        backend=default_backend()
    )

    symmetric_key = private_key.decrypt(
        encrypted_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    return base64.b64encode(symmetric_key).decode()

def sign_message(user_key: str, message: str) -> str:
    """Assina mensagem com chave privada"""
    pem_private = keys_store[user_key]["private"]
    private_key = serialization.load_pem_private_key(pem_private, password=None)

    signature = private_key.sign(
        message.encode(),
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    return base64.b64encode(signature).decode()


def verify_signature(user_key: str, message: str, signature_b64: str) -> bool:
    """Verifica assinatura com chave pública"""
    pem_public = keys_store[user_key]["public"]
    public_key = serialization.load_pem_public_key(pem_public)

    

    try:
        signature = base64.b64decode(signature_b64)

        public_key.verify(
            signature,
            message.encode(),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False