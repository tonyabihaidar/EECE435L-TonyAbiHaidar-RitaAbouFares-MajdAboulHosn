"""Six Asset Management endpoints and the course's role rules."""
from flask import Blueprint, current_app, jsonify, request
from app.common.errors import ApiError
from app.common.service_runtime import require_roles, require_service_token
from app.services.assets.service import AssetService

bp = Blueprint("assets", __name__, url_prefix="/TonyAbiHaidar/assets")


@bp.post("")
@require_roles("Administrator")
def create_asset():
    """Create an asset for an administrator.

    :returns: Created asset JSON response and HTTP 201.
    :rtype: flask.Response
    """
    return jsonify(AssetService().create(request.get_json(silent=True))), 201


@bp.get("")
@require_roles("Administrator", "Auditor")
def list_assets():
    """List assets for administrators and auditors.

    :returns: JSON array of assets.
    :rtype: flask.Response
    """
    return jsonify(AssetService().all())


# IMPORTANT: Register the static route before /<int:asset_id>.
@bp.get("/search")
@require_roles("Administrator", "Security Analyst", "Auditor")
def search_assets():
    """Search assets using validated query parameters.

    :returns: JSON array of matching assets.
    :rtype: flask.Response
    """
    return jsonify(AssetService().search(request.args.to_dict()))


@bp.get("/cache/stats")
@require_roles("Administrator")
def cache_stats():
    """Report read-cache hits, misses and size (Sprint 2 caching).

    :returns: JSON cache statistics.
    :rtype: flask.Response
    """
    cache = current_app.extensions.get("asset_cache")
    return jsonify(cache.stats() if cache is not None else {"enabled": False})


@bp.post("/cache/clear")
@require_roles("Administrator")
def cache_clear():
    """Manually invalidate the read cache (Sprint 2 caching).

    :returns: JSON with the number of removed entries.
    :rtype: flask.Response
    """
    cache = current_app.extensions.get("asset_cache")
    if cache is None:
        raise ApiError(409, "Asset cache is disabled")
    return jsonify({"message": "Asset cache cleared", "removed_entries": cache.clear()})


@bp.get("/internal/<int:asset_id>")
@require_service_token
def internal_get_asset(asset_id):
    """Existence lookup for other services, authenticated by the shared service token.

    :param asset_id: Asset primary key from the URL.
    :type asset_id: int
    :returns: Asset JSON response.
    :rtype: flask.Response
    """
    return jsonify(AssetService().get(asset_id))


@bp.get("/<int:asset_id>")
@require_roles("Administrator", "Security Analyst", "Auditor")
def get_asset(asset_id):
    """Return one asset by identifier.

    :param asset_id: Asset primary key from the URL.
    :type asset_id: int
    :returns: Asset JSON response.
    :rtype: flask.Response
    """
    return jsonify(AssetService().get(asset_id))


@bp.put("/<int:asset_id>")
@require_roles("Administrator")
def update_asset(asset_id):
    """Update an asset for an administrator.

    :param asset_id: Asset primary key from the URL.
    :type asset_id: int
    :returns: Updated asset JSON response.
    :rtype: flask.Response
    """
    return jsonify(AssetService().update(asset_id, request.get_json(silent=True)))


@bp.delete("/<int:asset_id>")
@require_roles("Administrator")
def delete_asset(asset_id):
    """Delete an asset for an administrator.

    :param asset_id: Asset primary key from the URL.
    :type asset_id: int
    :returns: JSON deletion confirmation.
    :rtype: flask.Response
    """
    AssetService().delete(asset_id)
    return jsonify({"message": "Asset deleted"}), 200
