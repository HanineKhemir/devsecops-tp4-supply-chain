from flask import Flask, jsonify, send_from_directory

import config

app = Flask(__name__, static_folder="static")

ITEMS = [
    {"id": 1, "name": "Invoice #1001", "amount": 120.0},
    {"id": 2, "name": "Invoice #1002", "amount": 75.5},
]


@app.get("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


@app.get("/api/health")
def health():
    return jsonify(status="ok")


@app.get("/api/items")
def items():
    return jsonify(items=ITEMS, provider=config.PAYMENT_API_URL)
