"""Flask application for IP Reputation Checker."""

from flask import Flask, render_template, request

from validator import is_valid_public_ipv4


app = Flask(__name__)


@app.route("/", methods=["GET", "POST"])
def index():
    """Show the main page with the IP check form."""
    result = None
    error = None

    if request.method == "POST":
        ip_input = request.form.get("ip", "")
        is_valid, cleaned_ip, error = is_valid_public_ipv4(ip_input)

        if is_valid:
            result = cleaned_ip

    return render_template("index.html", result=result, error=error)


if __name__ == "__main__":
    app.run(debug=False)