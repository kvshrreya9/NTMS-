"""api.py - Flask REST API that feeds the monitoring dashboard."""
from flask import Flask, jsonify, request
import analyzer

app = Flask(__name__)
DF = analyzer.load()

@app.get("/api/health")
def health():
    return jsonify(status="ok", records=len(DF))

@app.get("/api/summary")
def summary():
    return jsonify(analyzer.summary(DF))

@app.get("/api/protocols")
def protocols():
    return jsonify(analyzer.protocol_distribution(DF))

@app.get("/api/top-talkers")
def top():
    col = {"src": "src_ip", "dst": "dst_ip"}.get(request.args.get("by", "src"))
    if col is None:
        return jsonify(error="by must be 'src' or 'dst'"), 400
    n = request.args.get("n", 5, type=int)
    if not 1 <= n <= 20:
        return jsonify(error="n must be between 1 and 20"), 400
    return jsonify(analyzer.top_talkers(DF, col, n).reset_index().to_dict("records"))

@app.get("/api/bandwidth")
def bandwidth():
    bw = analyzer.bandwidth_series(DF)
    return jsonify([{"time": t.strftime("%H:%M"), "mbps": v} for t, v in bw.items()])

@app.get("/api/alerts")
def alerts():
    out = [{**a, "time": a["time"].strftime("%H:%M")} for a in analyzer.detect(DF)]
    sev = request.args.get("severity")
    return jsonify([a for a in out if not sev or a["severity"] == sev])

if __name__ == "__main__":
    app.run(port=5000)
