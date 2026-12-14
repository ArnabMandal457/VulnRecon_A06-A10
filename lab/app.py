
from flask import (
    Flask,
    jsonify,
    redirect,
    request,
    session,
)
from lab.business_logic import business_logic_lab

def create_app() -> Flask:
    """
    Create a controlled local testing application.

    This application is intended for VulnRecon
    development and integration testing only.
    """

    app = Flask(__name__)
    app.register_blueprint(business_logic_lab)

    # Dummy secret for local testing only.
    app.config["SECRET_KEY"] = "local-lab-test-key"

    @app.get("/")
    def home():
        return jsonify({
            "application": "VulnRecon Test Lab",
            "status": "running",
        })

    @app.get("/health")
    def health():
        return jsonify({
            "status": "healthy",
        })

    @app.get("/headers")
    def headers():
        return jsonify({
            "user_agent": request.headers.get(
                "User-Agent", ""
            ),
        })

    @app.get("/redirect/internal")
    def internal_redirect():
        return redirect(
            "/health",
            code=302,
        )

    @app.get("/redirect/external")
    def external_redirect():
        return redirect(
            "https://example.com",
            code=302,
        )

    @app.get("/error/client")
    def client_error():
        return jsonify({
            "error": "Simulated client error",
        }), 400

    @app.get("/error/server")
    def server_error():
        return jsonify({
            "error": "Simulated server error",
        }), 500

    @app.get("/session/set")
    def set_session():
        session["lab_user"] = "test-user"

        return jsonify({
            "status": "session created",
        })

    @app.get("/session/check")
    def check_session():
        return jsonify({
            "lab_user": session.get("lab_user"),
        })

    @app.get("/response/small")
    def small_response():
        return "A" * 32

    @app.get("/response/large")
    def large_response():
        return "A" * 4096

    return app


if __name__ == "__main__":
    app = create_app()

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False,
        use_reloader=False,
    )
