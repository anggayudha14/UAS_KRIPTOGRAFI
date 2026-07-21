# -*- coding: utf-8 -*-
"""
UAS Kriptografi - Web Simulasi Algoritma Kriptografi
DES, S-DES, AES, S-AES
"""
from flask import Flask, render_template, request, jsonify

from crypto import des, sdes, aes, saes

app = Flask(__name__)


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/des")
def page_des():
    return render_template("module.html", algo="des", active="des",
                            title="DES", subtitle="Data Encryption Standard",
                            block_len=64, key_len=64, unit="bit", input_format="biner atau hex (16 digit)")


@app.route("/sdes")
def page_sdes():
    return render_template("module.html", algo="sdes", active="sdes",
                            title="S-DES", subtitle="Simplified Data Encryption Standard",
                            block_len=8, key_len=10, unit="bit", input_format="biner")


@app.route("/aes")
def page_aes():
    return render_template("module.html", algo="aes", active="aes",
                            title="AES-128", subtitle="Advanced Encryption Standard",
                            block_len=128, key_len=128, unit="bit", input_format="hex (32 digit)")


@app.route("/saes")
def page_saes():
    return render_template("module.html", algo="saes", active="saes",
                            title="S-AES", subtitle="Simplified Advanced Encryption Standard",
                            block_len=16, key_len=16, unit="bit", input_format="biner atau hex (4 digit)")


@app.route("/api/<algo>", methods=["POST"])
def api_process(algo):
    data = request.get_json(force=True)
    text = data.get("text", "")
    key = data.get("key", "")
    mode = data.get("mode", "encrypt")

    try:
        if algo == "des":
            result = des.run(text, key, mode)
        elif algo == "sdes":
            result = sdes.run(text, key, mode)
        elif algo == "aes":
            result = aes.run(text, key, mode)
        elif algo == "saes":
            result = saes.run(text, key, mode)
        else:
            return jsonify({"error": "Algoritma tidak dikenal."}), 400
        return jsonify(result)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        return jsonify({"error": f"Terjadi kesalahan: {e}"}), 400


import os

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000))
    )