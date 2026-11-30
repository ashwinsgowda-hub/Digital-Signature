from flask import Flask, render_template, request
from werkzeug.utils import secure_filename

import os
import hashlib
import base64

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding


app = Flask(__name__)


# ==============================
# FOLDER CONFIGURATION
# ==============================

KEY_FOLDER = "keys"
DOCUMENT_FOLDER = "documents"
SIGNATURE_FOLDER = "signatures"

PRIVATE_KEY_FILE = os.path.join(KEY_FOLDER, "private_key.pem")
PUBLIC_KEY_FILE = os.path.join(KEY_FOLDER, "public_key.pem")

os.makedirs(KEY_FOLDER, exist_ok=True)
os.makedirs(DOCUMENT_FOLDER, exist_ok=True)
os.makedirs(SIGNATURE_FOLDER, exist_ok=True)


# ==============================
# GENERATE RSA KEY PAIR
# ==============================

def generate_keys():

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    public_key = private_key.public_key()

    # Save private key
    private_key_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )

    with open(PRIVATE_KEY_FILE, "wb") as file:
        file.write(private_key_bytes)

    # Save public key
    public_key_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    with open(PUBLIC_KEY_FILE, "wb") as file:
        file.write(public_key_bytes)


# ==============================
# LOAD PRIVATE KEY
# ==============================

def load_private_key():

    with open(PRIVATE_KEY_FILE, "rb") as file:

        private_key = serialization.load_pem_private_key(
            file.read(),
            password=None
        )

    return private_key


# ==============================
# LOAD PUBLIC KEY
# ==============================

def load_public_key():

    with open(PUBLIC_KEY_FILE, "rb") as file:

        public_key = serialization.load_pem_public_key(
            file.read()
        )

    return public_key


# ==============================
# SHA-256 HASH
# ==============================

def calculate_hash(document_data):

    return hashlib.sha256(document_data).hexdigest()


# ==============================
# HOME PAGE
# ==============================

@app.route("/")
def index():

    private_exists = os.path.exists(PRIVATE_KEY_FILE)
    public_exists = os.path.exists(PUBLIC_KEY_FILE)

    return render_template(
        "index.html",
        private_exists=private_exists,
        public_exists=public_exists
    )


# ==============================
# GENERATE KEYS
# ==============================

@app.route("/generate_keys", methods=["POST"])
def generate_keys_route():

    generate_keys()

    return render_template(
        "index.html",
        private_exists=True,
        public_exists=True,
        message="RSA 2048-bit key pair generated successfully!",
        message_type="success"
    )


# ==============================
# SIGN DOCUMENT
# ==============================

@app.route("/sign", methods=["POST"])
def sign_document():

    if not os.path.exists(PRIVATE_KEY_FILE):

        return render_template(
            "index.html",
            private_exists=False,
            public_exists=False,
            message="Please generate the RSA key pair first.",
            message_type="error"
        )

    uploaded_file = request.files.get("document")

    if not uploaded_file or uploaded_file.filename == "":

        return render_template(
            "index.html",
            private_exists=True,
            public_exists=True,
            message="Please select a document.",
            message_type="error"
        )

    filename = secure_filename(uploaded_file.filename)

    document_path = os.path.join(
        DOCUMENT_FOLDER,
        filename
    )

    uploaded_file.save(document_path)

    # Read document
    with open(document_path, "rb") as file:
        document_data = file.read()

    # Calculate SHA-256 hash
    document_hash = calculate_hash(document_data)

    # Load private key
    private_key = load_private_key()

    # Create digital signature
    signature = private_key.sign(
        document_data,

        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),

        hashes.SHA256()
    )

    # Convert signature to Base64
    encoded_signature = base64.b64encode(
        signature
    ).decode("utf-8")

    # Save signature
    signature_filename = filename + ".sig"

    signature_path = os.path.join(
        SIGNATURE_FOLDER,
        signature_filename
    )

    with open(signature_path, "w") as file:
        file.write(encoded_signature)

    return render_template(
        "index.html",

        private_exists=True,
        public_exists=True,

        message="Document signed successfully!",
        message_type="success",

        filename=filename,
        document_hash=document_hash,
        signature=encoded_signature
    )


# ==============================
# VERIFY DOCUMENT
# ==============================

@app.route("/verify", methods=["POST"])
def verify_document():

    if not os.path.exists(PUBLIC_KEY_FILE):

        return render_template(
            "index.html",
            private_exists=False,
            public_exists=False,
            message="Please generate the RSA key pair first.",
            message_type="error"
        )

    uploaded_file = request.files.get("document")

    if not uploaded_file or uploaded_file.filename == "":

        return render_template(
            "index.html",
            private_exists=True,
            public_exists=True,
            message="Please select a document.",
            message_type="error"
        )

    filename = secure_filename(uploaded_file.filename)

    document_data = uploaded_file.read()

    # Calculate current SHA-256 hash
    current_hash = calculate_hash(document_data)

    # Look for corresponding signature
    signature_filename = filename + ".sig"

    signature_path = os.path.join(
        SIGNATURE_FOLDER,
        signature_filename
    )

    if not os.path.exists(signature_path):

        return render_template(
            "index.html",

            private_exists=True,
            public_exists=True,

            message="No digital signature found for this document.",
            message_type="error",

            filename=filename,
            document_hash=current_hash
        )

    # Read signature
    with open(signature_path, "r") as file:

        encoded_signature = file.read()

    signature = base64.b64decode(
        encoded_signature
    )

    # Load public key
    public_key = load_public_key()

    # Verify signature
    try:

        public_key.verify(

            signature,

            document_data,

            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),

            hashes.SHA256()
        )

        return render_template(

            "index.html",

            private_exists=True,
            public_exists=True,

            message="DIGITAL SIGNATURE IS VALID",
            message_type="valid",

            filename=filename,
            document_hash=current_hash,

            verification_status="VALID",
            integrity_status="VERIFIED",
            authenticity_status="VERIFIED"
        )

    except Exception:

        return render_template(

            "index.html",

            private_exists=True,
            public_exists=True,

            message="DIGITAL SIGNATURE IS INVALID",
            message_type="invalid",

            filename=filename,
            document_hash=current_hash,

            verification_status="INVALID",
            integrity_status="FAILED",
            authenticity_status="FAILED"
        )


# ==============================
# RUN APPLICATION
# ==============================

if __name__ == "__main__":

    app.run(
        debug=True
    )