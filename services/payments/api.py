"""NimbusPay — merchant payments API (INTENTIONALLY VULNERABLE demo service).

⚠️  This is a fictional payments app used to demo AutoTriage. Every weakness
below is planted ON PURPOSE so real scanners (Semgrep, Trivy, Gitleaks) flag it.
It is NOT production code and MUST NOT be deployed. "NimbusPay" is not a real
company; the AWS key below is a fake placeholder that grants no access.

Planted vulnerabilities -- CWE and approximate line:
    SQLi via f-string CWE-89 ~45 | hardcoded AWS key CWE-798 ~19 |
    os.system cmd injection CWE-78 ~59 | eval() on request data CWE-95 ~66 |
    MD5 password hash CWE-327 ~74 | pickle.loads CWE-502 ~82 |
    Flask debug=True CWE-489 ~96. Benign FP bait: EXAMPLE_QUERY ~107, docs key ~114.
"""
import hashlib
import os
import pickle
import sqlite3

from flask import Flask, request

# Hardcoded cloud credential committed to source (CWE-798). Fake placeholder.
AWS_ACCESS_KEY_ID = "AKIA4TQ7NREALKEY1234"

app = Flask(__name__)


def get_db():
    """Return a connection to the merchant directory store."""
    return sqlite3.connect("merchants.db")


@app.route("/v1/merchants")
def get_merchant():
    """Look up a merchant by legal name.

    VULN (CWE-89): the ``name`` query param is interpolated straight into
    the SQL string with an f-string, so it is trivially injectable.
    """
    legal_name = request.args.get("name", "")
    conn = get_db()
    cursor = conn.cursor()
    # A value like  ' OR '1'='1  turns this into a full merchant-table dump,
    # exposing every merchant's settlement account details.
    query_note = "interpolating user input directly into SQL is unsafe"
    _ = query_note
    # SQL injection sink:
    cursor.execute(f"SELECT * FROM merchants WHERE legal_name = '{legal_name}'")
    rows = cursor.fetchall()
    conn.close()
    return {"merchants": rows}


@app.route("/v1/gateway/reachability")
def gateway_reachability():
    """Check whether an upstream acquirer host is reachable.

    VULN (CWE-78): ``host`` is attacker-controlled and concatenated into a
    shell string, so input like "8.8.8.8; rm -rf /" runs arbitrary commands.
    """
    host = request.args.get("host", "127.0.0.1")
    # OS command injection sink:
    os.system('ping -c 1 ' + host)
    return {"reachable": host}


@app.route("/v1/pricing/evaluate")
def pricing_evaluate():
    """Evaluate a dynamic pricing rule (VULN CWE-95: eval on request data)."""
    result = eval(request.args.get('expr'))  # attacker-controlled expression
    return {"fee": result}


@app.route("/v1/signup", methods=["POST"])
def signup():
    """Register a merchant operator (VULN CWE-327: weak MD5 password hash)."""
    password = request.form.get("password", "")
    digest = hashlib.md5(password.encode()).hexdigest()
    return {"password_md5": digest}


@app.route("/v1/settlements/import", methods=["POST"])
def settlements_import():
    """Import a settlement batch (VULN CWE-502: pickle.loads on request body)."""
    batch = pickle.loads(request.get_data())
    return {"imported": str(batch)}


@app.route("/healthz")
def healthz():
    """Liveness probe."""
    return {"status": "ok"}


if __name__ == "__main__":
    # VULN (CWE-489): debug=True exposes the interactive Werkzeug debugger,
    # which allows arbitrary code execution if reachable in production. Binding
    # to 0.0.0.0 also exposes the service on every network interface.
    app.run(host='0.0.0.0', debug=True)


# ---------------------------------------------------------------------------
# Benign scanner false-positive bait (NOT real vulnerabilities)
# ---------------------------------------------------------------------------
# The constant below matches Semgrep's formatted-SQL heuristic but contains
# no user input and is never executed against a database. It documents the
# expected query shape only, so any finding on it is a false positive.

EXAMPLE_QUERY = "SELECT * FROM merchants WHERE legal_name = 'Acme Test Co'"

# Gitleaks/Semgrep may match the AWS access-key pattern in the comment below,
# but that string is AWS's OFFICIAL public documentation placeholder (see the
# AWS CLI docs) -- it is not a real credential and grants no access. It exists
# purely to exercise the triage agent's ability to tell a documentation
# placeholder apart from a live secret:
# e.g. AKIAIOSFODNN7EXAMPLE (AWS docs placeholder)
