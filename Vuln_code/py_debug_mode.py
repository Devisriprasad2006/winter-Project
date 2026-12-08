"""Intentionally vulnerable scanner sample. Keep debug mode disabled in deployments."""


def start_app(app):
    app.run(debug=True)
