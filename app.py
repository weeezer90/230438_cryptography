import os
from flask import Flask, render_template, request, jsonify, send_file
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
import secrets

app = Flask(__name__)

# Directories
os.makedirs("keys", exist_ok=True)
os.makedirs("submissions", exist_ok=True)
os.makedirs("certificates", exist_ok=True)

# ---------------- RSA Key Generation ----------------
@app.route("/generate-keys", methods=["POST"])
def generate_keys():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    
    priv_path = "keys/private_key.pem"
    pub_path = "keys/public_key.pem"
    
    with open(priv_path, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))
    with open(pub_path, "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))
    return jsonify({"message": f"RSA Keys Generated!\nPrivate: {priv_path}\nPublic: {pub_path}"})


# ---------------- Submit Exam ----------------
@app.route("/submit", methods=["POST"])
def submit_exam():
    file = request.files.get("file")
    student_name = request.form.get("name", "student")
    
    if not file:
        return jsonify({"message": "No file uploaded!"}), 400
    
    # Read student file
    data = file.read()
    
    # Load student's private key to sign submission
    with open("keys/private_key.pem", "rb") as f:
        student_private_key = serialization.load_pem_private_key(f.read(), password=None)
    
    signature = student_private_key.sign(
        data,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256()
    )
    
    # Encrypt submission with authority's public key
    with open("keys/public_key.pem", "rb") as f:
        authority_public_key = serialization.load_pem_public_key(f.read())
    
    aes_key = secrets.token_bytes(32)
    iv = secrets.token_bytes(16)
    cipher = Cipher(algorithms.AES(aes_key), modes.CFB(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    encrypted_data = encryptor.update(data + signature) + encryptor.finalize()
    
    encrypted_aes_key = authority_public_key.encrypt(
        aes_key,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    
    enc_file_path = f"submissions/{student_name}_submission.enc"
    key_file_path = f"submissions/{student_name}_submission.key"
    
    with open(enc_file_path, "wb") as f:
        f.write(iv + encrypted_data)
    with open(key_file_path, "wb") as f:
        f.write(encrypted_aes_key)
    
    return jsonify({"message": f"Submission encrypted and signed!\nSaved at: {enc_file_path}"})


# ---------------- Verify Submission ----------------
@app.route("/verify", methods=["POST"])
def verify_submission():
    file = request.files.get("file")
    signature_file = request.files.get("signature")
    
    if not file or not signature_file:
        return jsonify({"message": "File or signature missing!"}), 400
    
    data = file.read()
    signature = signature_file.read()
    
    with open("keys/public_key.pem", "rb") as f:
        student_public_key = serialization.load_pem_public_key(f.read())
    
    try:
        student_public_key.verify(
            signature,
            data,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        return jsonify({"message": "Signature VALID ✅"})
    except:
        return jsonify({"message": "Signature INVALID ❌"}), 400



# ---------------- Frontend ----------------
@app.route("/")
def index():
    return render_template("index.html")



from cryptography.exceptions import InvalidSignature

# GET route to load verification page
@app.route("/verify-page")
def verify_page():
    return render_template("verify.html")

# POST route to verify certificate using stored authority public key
@app.route("/verify-certificate", methods=["POST"])
def verify_certificate():
    cert_file = request.files.get("certificate")

    if not cert_file:
        return jsonify({"message": "No certificate file uploaded!"}), 400

    cert_data = cert_file.read()

    # Certificate format: text\nSignature:\nsignature_bytes
    try:
        text_part, signature_part = cert_data.split(b"\nSignature:\n")
    except ValueError:
        return jsonify({"message": "Invalid certificate format!"}), 400

    try:
        # Load stored authority public key
        with open("keys/public_key.pem", "rb") as f:
            public_key = serialization.load_pem_public_key(f.read())

        # Verify the signature
        public_key.verify(
            signature_part,
            text_part,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )

        return jsonify({
            "message": "Certificate is VALID ✅",
            "certificate_text": text_part.decode()
        })

    except InvalidSignature:
        return jsonify({"message": "Certificate is INVALID ❌"}), 400
    except Exception as e:
        return jsonify({"message": f"Verification error: {str(e)}"}), 400

if __name__ == "__main__":
    app.run(debug=True)