"""Validation, asset API integration, lifecycle and audit events."""
import math
import re
import sqlite3

from flask import current_app
from app.common.notification_delivery import notification_event

from app.common.errors import ApiError
from app.common.majd_breaker import breaker
from app.common.service_runtime import (ServiceClient, audit_event, json_object,
    parse_timestamp, positive_id, request_json, text, utcnow)
from app.services.vulnerabilities.models import Vulnerability
from app.services.vulnerabilities.repository import VulnerabilityRepository

SEVERITIES = {'Low', 'Medium', 'High', 'Critical'}
NEXT = {'Open': 'Under Investigation', 'Under Investigation': 'In Progress',
        'In Progress': 'Resolved', 'Resolved': 'Closed', 'Closed': None}
CREATE_FIELDS = {'title', 'description', 'cve_id', 'cvss_score', 'severity', 'asset_id', 'discovery_source'}


def choice(value, field, allowed):
    value = text(value, field, max_length=64)
    if value not in allowed:
        raise ApiError(400, f'Invalid {field}; choose one of: {", ".join(sorted(allowed))}')
    return value


def cve(value):
    value = text(value, 'cve_id', max_length=64).upper()
    if re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,}', value) is None:
        raise ApiError(400, 'cve_id must use CVE-YYYY-NNNN (four or more sequence digits)')
    return value


def score(value):
    if type(value) not in (int, float) or not 0 <= value <= 10 or not math.isfinite(value):
        raise ApiError(400, 'cvss_score must be a finite JSON number from 0 through 10')
    return float(value)


class VulnerabilityService:
    def __init__(self, repo=None):
        self.repo = repo if repo is not None else VulnerabilityRepository()

    @staticmethod
    def public(row):
        return Vulnerability.from_row(row).to_dict()

    def get(self, record_id):
        row = self.repo.get(positive_id(record_id))
        if row is None:
            raise ApiError(404, 'Vulnerability not found')
        return self.public(row)

    def create(self, data):
        json_object(data, allowed=CREATE_FIELDS, required=CREATE_FIELDS)
        record = dict(title=text(data['title'], 'title', 255),
            description=text(data['description'], 'description', 4096), cve_id=cve(data['cve_id']),
            cvss_score=score(data['cvss_score']), severity=choice(data['severity'], 'severity', SEVERITIES),
            asset_id=positive_id(data['asset_id'], 'asset_id'),
            discovery_source=text(data['discovery_source'], 'discovery_source', 255),
            status='Open', created_at=utcnow(), resolved_at=None)
        url = current_app.config['SERVICE_URLS'].get('assets')
        if not url:
            raise ApiError(503, 'assets dependency is not configured')
        # Fails fast with 503 while the Assets breaker is open (Sprint 2).
        asset = breaker('assets').call(request_json, 'GET', url.rstrip('/') + '/' + str(record['asset_id']),
                                       token=ServiceClient().token, service='assets')
        if not isinstance(asset, dict) or type(asset.get('id')) is not int or asset['id'] != record['asset_id']:
            raise ApiError(502, 'Asset service returned an invalid asset lookup')
        try:
            row = self.repo.create(record)
        except sqlite3.IntegrityError:
            raise ApiError(409, 'Vulnerability violates database constraints; verify the asset still exists') from None
        audit_event('VULNERABILITY_CREATED', f"Created vulnerability {row['id']}")
        if row['severity'] == 'Critical':
            notification_event('CRITICAL_VULNERABILITY', row['id'], 'Critical')
        return self.public(row)

    def list_all(self, filters):
        return [self.public(row) for row in self.repo.list_all(self.clean_filters(filters))]

    def page(self, filters, paging):
        """Validated filters, then only the requested page from the database (Sprint 2 optimization)."""
        clean = self.clean_filters(filters)
        page, size = paging()
        rows, total = self.repo.page(clean, size, (page - 1) * size)
        return [self.public(row) for row in rows], total, page, size

    def clean_filters(self, filters):
        clean = {}
        for key, value in filters.items():
            if key == 'cve_id':
                clean[key] = cve(value)
            elif key == 'asset_id':
                if not re.fullmatch(r'[0-9]{1,19}', value):
                    raise ApiError(400, 'asset_id must be a positive integer')
                clean[key] = positive_id(int(value), key)
            else:
                clean[key] = choice(value, key, SEVERITIES if key == 'severity' else NEXT)
        return clean

    def update(self, record_id, data):
        previous = self.get(record_id)
        json_object(data, allowed=self.repo.UPDATABLE)
        if not data:
            raise ApiError(400, 'Non-empty JSON object required')
        clean = {}
        for key in ('description', 'severity', 'cvss_score'):
            if key in data:
                clean[key] = (text(data[key], key, 4096) if key == 'description' else
                              choice(data[key], key, SEVERITIES) if key == 'severity' else score(data[key]))
        target = previous['status']
        if 'status' in data:
            target = choice(data['status'], 'status', NEXT)
            if NEXT[previous['status']] != target:
                raise ApiError(400, f"Invalid transition from {previous['status']} to {target}")
            clean['status'] = target
        now = utcnow()
        if 'resolved_at' in data:
            if target not in ('Resolved', 'Closed'):
                raise ApiError(400, 'resolved_at is only valid for Resolved or Closed vulnerabilities')
            stamp = parse_timestamp(data['resolved_at'], 'resolved_at')
            if not parse_timestamp(previous['created_at']) <= stamp <= parse_timestamp(now):
                raise ApiError(400, 'resolved_at must be between creation and the current time')
            clean['resolved_at'] = stamp.isoformat(timespec='microseconds').replace('+00:00', 'Z')
        elif target == 'Resolved' and previous['status'] != 'Resolved':
            clean['resolved_at'] = now
        row = self.repo.update(record_id, clean, previous)
        if row is None:
            self.get(record_id)
            raise ApiError(409, 'Vulnerability changed concurrently; retrieve it and retry')
        audit_event('VULNERABILITY_UPDATED', f"Updated vulnerability {record_id}: {', '.join(sorted(clean))}")
        if previous['severity'] != 'Critical' and row['severity'] == 'Critical':
            notification_event('CRITICAL_VULNERABILITY', record_id, 'Critical')
        return self.public(row)

    def delete(self, record_id):
        self.get(record_id)
        if not self.repo.delete(record_id):
            raise ApiError(404, 'Vulnerability not found')
        audit_event('VULNERABILITY_DELETED', f'Deleted vulnerability {record_id}')
