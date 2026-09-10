from functools import wraps

from flask import current_app
from flask_jwt_extended import get_jwt_identity

from . import db


def get_current_user(cursor=None):
    identity = get_jwt_identity()
    if not identity:
        return None

    test_admin_identities = set(current_app.config.get("AUTHZ_TEST_ADMIN_IDENTITIES", []))
    if current_app.config.get("TESTING") and identity in test_admin_identities:
        return {"user_id": 0, "email": identity, "role": "admin"}

    owns_connection = cursor is None
    conn = None
    try:
        if owns_connection:
            conn = db.get_db()
            cursor = conn.cursor()

        cursor.execute(
            "SELECT user_id, email, role FROM usercredentials WHERE email = %s",
            (identity,),
        )
        return cursor.fetchone()
    finally:
        if owns_connection and conn:
            cursor.close()
            conn.close()


def is_admin(user):
    return bool(user and user.get("role") == "admin")


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = get_current_user()
        if not is_admin(user):
            return {"error": "Admin access required"}, 403
        return fn(*args, **kwargs)

    return wrapper


def require_self_or_admin(volunteer_id):
    user = get_current_user()
    if not user:
        return None, ({"error": "User not found"}, 404)
    if is_admin(user) or user.get("user_id") == volunteer_id:
        return user, None
    return user, ({"error": "Access denied"}, 403)
