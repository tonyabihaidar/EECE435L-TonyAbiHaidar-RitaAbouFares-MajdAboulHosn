"""Local external-feed equivalent: inert reserved example indicators and failures."""
from flask import Flask, jsonify
import time

app = Flask(__name__)
MODE = "normal"


@app.get("/indicators")
def indicators():
    if MODE == "timeout":
        time.sleep(3)
    elif MODE == "invalid":
        return invalid()
    elif MODE == "unavailable":
        return jsonify(message="Controlled feed outage"), 503
    return jsonify(indicators=[
        dict(type="domain", value="FEED.Example.", severity="high", description="Local mock feed domain"),
        dict(type="ip", value="2001:0db8:0:0::1", severity="critical", description="Reserved documentation IPv6"),
        dict(type="hash", value="A" * 64, severity="medium", description="Inert example SHA-256 value"),
    ])


@app.post("/mode/<mode>")
def mode(mode):
    global MODE
    if mode not in {"normal", "timeout", "invalid", "unavailable"}:
        return jsonify(message="Unknown mode"), 400
    MODE = mode
    return jsonify(mode=MODE)


@app.get("/invalid")
def invalid():
    return jsonify(indicators=[dict(type="domain", value="https://unsafe.example", severity="high", description="Invalid indicator")])


@app.get("/timeout")
def timeout():
    time.sleep(3)
    return indicators()


app.run(host="0.0.0.0", port=5090)
