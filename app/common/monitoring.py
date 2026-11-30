"""Prometheus metrics for Rita's three services without tokens or record labels."""
import time

from flask import Response, g, request
from prometheus_client import CollectorRegistry, Counter, Histogram, generate_latest


def install_monitoring(app):
    registry = CollectorRegistry()
    requests = Counter("security_http_requests_total", "Completed API requests",
                       ["service", "method", "route", "status"], registry=registry)
    latency = Histogram("security_http_request_duration_seconds", "API response latency",
                        ["service", "route"], buckets=(0.01, 0.05, 0.1, 0.25, 0.5, 1, 2, 5), registry=registry)
    app.extensions["metrics_registry"] = registry

    @app.before_request
    def start_timer():
        g.metrics_started = time.perf_counter()

    @app.after_request
    def observe(response):
        if request.endpoint != "prometheus_metrics":
            route = request.url_rule.rule if request.url_rule else "unmatched"
            method = request.method if request.method in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"} else "OTHER"
            service = app.config["SERVICE_NAME"]
            requests.labels(service, method, route, str(response.status_code)).inc()
            latency.labels(service, route).observe(time.perf_counter() - g.metrics_started)
        return response

    @app.get("/metrics")
    def prometheus_metrics():
        return Response(generate_latest(registry), content_type="text/plain; version=0.0.4; charset=utf-8")
