from flask import Blueprint, request, jsonify
from service.chaves import generate_keys, encrypt_message, decrypt_message, sign_message, verify_signature, gerar_chave_simetrica, decrypt_assimetric_key

crypto_bp = Blueprint("crypto", __name__)

@crypto_bp.route("/generate_keys", methods=["POST"])
def route_generate_keys():
    data = request.get_json()
    user_key = data.get("key")

    public_key, private_key = generate_keys(user_key)
    return jsonify({"public_key": public_key, "private_key": private_key})


@crypto_bp.route("/encrypt", methods=["POST"])
def route_encrypt():
    data = request.get_json()
    encrypted = encrypt_message(data.get("key"), data.get("message"))
    return jsonify({"encrypted": encrypted})


@crypto_bp.route("/decrypt", methods=["POST"])
def route_decrypt():
    data = request.get_json()
    decrypted = decrypt_message(data.get("key"), data.get("encrypted"))
    return jsonify({"decrypted": decrypted})

@crypto_bp.route("/simetric", methods=["POST"])
def route_simetric():
    data = request.get_json()
    signature = gerar_chave_simetrica(data.get("public_key_pem"))
    return jsonify({"signature": signature})

@crypto_bp.route("/decript-simetric", methods=["POST"])
def route_decript_simetric():
    data = request.get_json()
    signature = decrypt_assimetric_key(data.get("private_key_pem"),data.get("encrypted_key"))
    return jsonify({"signature": signature})


@crypto_bp.route("/sign", methods=["POST"])
def route_sign():
    data = request.get_json()
    signature = sign_message(data.get("key"), data.get("message"))
    return jsonify({"signature": signature})

@crypto_bp.route("/verify", methods=["POST"])
def route_verify():
    data = request.get_json()
    valid = verify_signature(data.get("key"), data.get("message"), data.get("signature"))
    return jsonify({"valid": valid})