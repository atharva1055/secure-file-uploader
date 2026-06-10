from flask import Flask, render_template, request
from werkzeug.utils import secure_filename
from dotenv import load_dotenv
import os
import logging
import hashlib
import yara
import requests 
load_dotenv()



app = Flask(__name__)

# -----------------------------
# Logging
# -----------------------------
logging.basicConfig(
    filename='logs/audit.log',
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)

# -----------------------------
# Configuration
# -----------------------------
UPLOAD_FOLDER = "uploads"
QUARANTINE_FOLDER = "quarantine"

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

ALLOWED_EXTENSIONS = {
    "pdf",
    "png",
    "jpg",
    "jpeg",
    "docx",
    "txt"
}

# -----------------------------
# Helper Functions
# -----------------------------

def allowed_file(filename):
    return (
        "." in filename and
        filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )

def calculate_hash(filepath):

    sha256 = hashlib.sha256()

    with open(filepath, "rb") as f:

        for block in iter(
            lambda: f.read(4096),
            b""
        ):
            sha256.update(block)

    return sha256.hexdigest()

def yara_scan(filepath):

    try:

        rules = yara.compile(
            filepath="yara_rules/sus_strings.yar"
        )

        matches = rules.match(filepath)
        print("YARA Matches:", matches)

        return matches

    except Exception as e:
        print("YARA Error:", str(e))


        logging.error(
            f"YARA_ERROR | {str(e)}"
        )

        return None
def virustotal_lookup(file_hash):

    API_KEY =  os.getenv("VT_API_KEY")

    headers = {
        "x-apikey": API_KEY
    }

    url = (
        f"https://www.virustotal.com/api/v3/files/"
        f"{file_hash}"
    )

    try:

        response = requests.get(
            url,
            headers=headers
        )

        if response.status_code == 200:

            data = response.json()

            stats = data["data"]["attributes"][
                "last_analysis_stats"
            ]

            return stats

        elif response.status_code == 404:

            return "NOT_FOUND"

        else:

            return "API_ERROR"

    except Exception as e:

        logging.error(
            f"VT_ERROR | {str(e)}"
        )

        return "VT_ERROR"
# -----------------------------
# Routes
# -----------------------------

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/upload', methods=['POST'])
def upload():

    if 'file' not in request.files:
        return "No file selected"

    uploaded_file = request.files['file']

    if uploaded_file.filename == '':
        return "No file selected"

    if not allowed_file(uploaded_file.filename):
        return "File type blocked"

    filename = secure_filename(
        uploaded_file.filename
    )

    filepath = os.path.join(
        app.config["UPLOAD_FOLDER"],
        filename
    )

    uploaded_file.save(filepath)

    # SHA256
    file_hash = calculate_hash(filepath)
    vt_result = virustotal_lookup(
        file_hash
        ) 
    vt_flagged=False
    if isinstance(vt_result, dict):
        malicious = vt_result.get("malicious", 0)
        if malicious > 0:
            vt_flagged = True
            logging.warning(
                f"VT_DETECTION | "
                f"File={filename} | "
                f"Detections={malicious}"
            )
        



    # YARA Scan
    yara_matches = yara_scan(filepath)

    if yara_matches:

        
        logging.warning(
            f"YARA_DETECTION | "
            f"File={filename} | "
            f"Rules={[match.rule for match in yara_matches]}"
        )
    #Quarantine if flagged by VT or YARA
    if vt_flagged or yara_matches:
        quarantine_path = os.path.join(
            QUARANTINE_FOLDER,
            filename
        )
        os.rename(filepath, quarantine_path)
        logging.warning(
            f"FILE_QUARANTINED | "
            f"File={filename}"
            
        )

        return render_template(
            "result.html",
            filename=filename,
            file_hash=file_hash,
            vt_status=(
                f"Detected by {malicious} vendors"
                if vt_flagged
                else "0 Detections"
            ),
            yara_status=(
                ", ".join(
                    [m.rule for m in yara_matches]
                ) 
                
                if yara_matches
                else "No matches"
            ),
            quarantined=True

    )

    logging.info(
        f"UPLOAD_SUCCESS | "
        f"File={filename} | "
        f"SHA256={file_hash}"
        
    )
    logging.info(
        f"VT_RESULT | "
        f"File={filename} | "
        
        f"Result={vt_result}"
    )

    return render_template(
        'result.html',
        filename=filename,
        file_hash=file_hash,
        vt_status="0 Detections",
        yara_status="No matches",
        quarantined=False
    ) 

if __name__ == '__main__':
    app.run(debug=True)