"""Six Asset Management endpoints and the course's role rules."""
from flask import Blueprint, jsonify, request
from app.common.auth import require_roles
from app.services.assets.service import AssetService

bp = Blueprint("assets", __name__, url_prefix="/assets")


@bp.post("")
@require_roles("Administrator")
def create_asset():
    return jsonify(AssetService().create(request.get_json(silent=True))), 201


@bp.get("")
@require_roles("Administrator", "Auditor")
def list_assets():
    return jsonify(AssetService().all())


# IMPORTANT: Register the static route before /<int:asset_id>.
@bp.get("/search")
@require_roles("Administrator", "Security Analyst", "Auditor")
def search_assets():
    return jsonify(AssetService().search(request.args.to_dict()))


@bp.get("/<int:asset_id>")
@require_roles("Administrator", "Security Analyst", "Auditor")
def get_asset(asset_id):
    return jsonify(AssetService().get(asset_id))


@bp.put("/<int:asset_id>")
@require_roles("Administrator")
def update_asset(asset_id):
    return jsonify(AssetService().update(asset_id, request.get_json(silent=True)))


@bp.delete("/<int:asset_id>")
@require_roles("Administrator")
def delete_asset(asset_id):
    AssetService().delete(asset_id)
    return jsonify({"message": "Asset deleted"}), 200
