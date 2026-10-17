"""Independent, read-only Security Reports service (Rita Abou Fares)."""


def create_app(test_config=None):
    """Build the reports process without opening another service's database."""
    from app.common.service_runtime import new_app
    from app.services.reports.routes import bp

    app = new_app("reports", test_config)
    app.register_blueprint(bp)
    return app
