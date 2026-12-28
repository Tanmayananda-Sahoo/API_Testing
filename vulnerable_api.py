"""
VulnVenue API — a deliberately vulnerable booking API for learning API pentesting.

DO NOT deploy this anywhere public. Run it only on localhost for practice.

Setup:
    pip install flask --break-system-packages
    python3 vulnerable_api.py

The API will run on http://127.0.0.1:5000

--------------------------------------------------------------------
Two test users already exist:
    Alice -> user_id=1, token="alice_secret_token"
    Bob   -> user_id=2, token="bob_secret_token"

Send the token like this:
    Authorization: Bearer alice_secret_token
--------------------------------------------------------------------

Your job: use curl or Burp Suite to explore this API and find the bugs.
Don't read the source code to "cheat" — test it black-box first,
like you would a real target. Come back to Claude with what you find.
"""

from flask import Flask, request, jsonify

app = Flask(__name__)

# ---- Fake "database" ----
USERS = {
    "alice_secret_token": {"user_id": 1, "name": "Alice"},
    "bob_secret_token": {"user_id": 2, "name": "Bob"},
}

VENUES = {
    1: {"venue_id": 1, "name": "Skyline Rooftop Lounge", "city": "Hyderabad"},
    2: {"venue_id": 2, "name": "The Velvet Room", "city": "Mumbai"},
    3: {"venue_id": 3, "name": "Garden Pavilion", "city": "Bangalore"},
}

BOOKINGS = {
    101: {"booking_id": 101, "owner_id": 1, "venue_id": 1, "date": "2026-08-01", "price": 4500, "status": "confirmed"},
    102: {"booking_id": 102, "owner_id": 2, "venue_id": 2, "date": "2026-08-03", "price": 6000, "status": "confirmed"},
    103: {"booking_id": 103, "owner_id": 1, "venue_id": 3, "date": "2026-08-05", "price": 3000, "status": "pending"},
}

next_booking_id = [104]


def get_user_from_token():
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        token = auth.split("Bearer ")[1].strip()
        return USERS.get(token)
    return None


# ---- Public endpoints ----

@app.route("/api/venues", methods=["GET"])
def list_venues():
    return jsonify(list(VENUES.values()))


@app.route("/api/venues/<int:venue_id>", methods=["GET"])
def get_venue(venue_id):
    venue = VENUES.get(venue_id)
    if not venue:
        return jsonify({"error": "not found"}), 404
    return jsonify(venue)


# ---- Authenticated endpoints ----

@app.route("/api/bookings", methods=["POST"])
def create_booking():
    user = get_user_from_token()
    if not user:
        return jsonify({"error": "unauthorized"}), 401

    data = request.get_json(force=True, silent=True) or {}
    booking_id = next_booking_id[0]
    next_booking_id[0] += 1

    # BUG: blindly trusts whatever fields the client sends
    new_booking = {
        "booking_id": booking_id,
        "owner_id": user["user_id"],
        "venue_id": data.get("venue_id"),
        "date": data.get("date"),
        "price": data.get("price", 5000),      # client can override price
        "status": data.get("status", "pending") # client can override status
    }
    BOOKINGS[booking_id] = new_booking
    return jsonify(new_booking), 201


@app.route("/api/bookings/<int:booking_id>", methods=["GET"])
def get_booking(booking_id):
    user = get_user_from_token()
    if not user:
        return jsonify({"error": "unauthorized"}), 401

    booking = BOOKINGS.get(booking_id)

    # BUG: inconsistent 403 vs 404 behavior leaks existence of IDs
    if not booking:
        return jsonify({"error": "not found"}), 404
    if booking["owner_id"] != user["user_id"]:
        return jsonify({"error": "forbidden"}), 403

    return jsonify(booking)


@app.route("/api/bookings/<int:booking_id>", methods=["DELETE"])
def delete_booking(booking_id):
    # BUG: no ownership check at all on DELETE (verb-level inconsistency)
    user = get_user_from_token()
    if not user:
        return jsonify({"error": "unauthorized"}), 401

    if booking_id in BOOKINGS:
        del BOOKINGS[booking_id]
        return jsonify({"message": "deleted"}), 200
    return jsonify({"error": "not found"}), 404


# ---- Hidden endpoint (not linked anywhere in "docs") ----

@app.route("/api/admin/bookings", methods=["GET"])
def admin_list_bookings():
    # BUG: any authenticated user (not just admins) can hit this
    user = get_user_from_token()
    if not user:
        return jsonify({"error": "unauthorized"}), 401
    return jsonify(list(BOOKINGS.values()))


if __name__ == "__main__":
    app.run(port=5000, debug=True)