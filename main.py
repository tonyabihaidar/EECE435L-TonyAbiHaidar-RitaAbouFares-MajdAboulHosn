"""Run the Flask application locally.

This module creates the Flask application using :func:`app.create_app` and
starts the development server when executed as a script.

:ivar app: Configured Flask application instance.
:vartype app: flask.Flask
"""

from app import create_app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
