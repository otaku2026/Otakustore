import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ["APP_ENV"] = "testing"
os.environ["SECRET_KEY"] = "test-secret-key-with-at-least-32-characters"
os.environ["ADMIN_EMAIL"] = "admin@example.test"
os.environ["ADMIN_PASSWORD"] = "a-secure-test-password"

import app as store


class SecurityRegressionTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_db_path = store.DB_PATH
        self.original_testing = store.app.config["TESTING"]
        store.DB_PATH = Path(self.temp_dir.name) / "test.db"
        store.app.config["TESTING"] = True
        with store.app.app_context():
            store.init_db()
        self.client = store.app.test_client()
        self.client.environ_base["REMOTE_ADDR"] = f"192.0.2.{1 + id(self) % 254}"

    def tearDown(self):
        store.DB_PATH = self.original_db_path
        store.app.config["TESTING"] = self.original_testing
        self.temp_dir.cleanup()

    def get_csrf_token(self, path="/account"):
        response = self.client.get(path)
        self.assertEqual(response.status_code, 200)
        match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
        self.assertIsNotNone(match)
        return match.group(1).decode()

    def login_admin(self):
        token = self.get_csrf_token("/admin/login")
        response = self.client.post("/admin/login", data={
            "csrf_token": token,
            "email": store.ADMIN_EMAIL,
            "password": store.ADMIN_PASSWORD,
        })
        self.assertEqual(response.status_code, 302)

    def test_state_changing_requests_require_csrf(self):
        response = self.client.post("/admin/login", data={
            "email": store.ADMIN_EMAIL,
            "password": store.ADMIN_PASSWORD,
        })
        self.assertEqual(response.status_code, 400)

        token = self.get_csrf_token("/admin/login")
        response = self.client.post("/admin/login", data={
            "csrf_token": token,
            "email": store.ADMIN_EMAIL,
            "password": store.ADMIN_PASSWORD,
        })
        self.assertEqual(response.status_code, 302)

    def test_guest_checkout_does_not_attach_to_existing_account(self):
        with store.app.app_context():
            db = store.get_db()
            product = db.execute("SELECT id FROM products ORDER BY id LIMIT 1").fetchone()
            account_id = db.execute(
                """INSERT INTO customers(name,email,password_hash)
                   VALUES (?,?,?)""",
                ("Account Owner", "owner@example.test", store.generate_password_hash("owner-password")),
            ).lastrowid
            existing_order_id = db.execute(
                "INSERT INTO orders(customer_id,total) VALUES (?,?)",
                (account_id, 10),
            ).lastrowid
            db.commit()
            product_id = product["id"]

        with self.client.session_transaction() as session:
            session["cart"] = {str(product_id): 1}
        token = self.get_csrf_token("/checkout")
        response = self.client.post("/checkout", data={
            "csrf_token": token,
            "action": "review",
            "name": "Impersonator",
            "email": "owner@example.test",
            "phone": "",
            "country": "Testland",
            "address": "123 Test Street",
            "notes": "",
        })
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Revisa tus datos", response.data)
        response = self.client.post("/checkout", data={
            "csrf_token": token,
            "action": "confirm",
        })
        self.assertEqual(response.status_code, 200)

        with store.app.app_context():
            db = store.get_db()
            account = db.execute("SELECT * FROM customers WHERE id=?", (account_id,)).fetchone()
            guest_order = db.execute(
                "SELECT * FROM orders WHERE customer_id!=? ORDER BY id DESC LIMIT 1",
                (account_id,),
            ).fetchone()
            self.assertEqual(account["name"], "Account Owner")
            self.assertIsNotNone(guest_order)
            guest_customer = db.execute(
                "SELECT password_hash FROM customers WHERE id=?",
                (guest_order["customer_id"],),
            ).fetchone()
            self.assertEqual(guest_customer["password_hash"], "")

        with self.client.session_transaction() as session:
            self.assertNotIn("customer_id", session)
            self.assertIn(guest_order["id"], session["guest_order_ids"])
        self.assertEqual(self.client.get(f"/order/{existing_order_id}/track").status_code, 403)
        self.assertEqual(self.client.get(f"/order/{guest_order['id']}/track").status_code, 200)

    def test_passwordless_guest_record_cannot_be_claimed(self):
        with store.app.app_context():
            db = store.get_db()
            guest_id = db.execute(
                "INSERT INTO customers(name,email) VALUES (?,?)",
                ("Guest Buyer", "guest@example.test"),
            ).lastrowid
            db.commit()
        token = self.get_csrf_token()
        with patch.object(store, "send_verification_email") as send_email:
            response = self.client.post("/account", data={
                "csrf_token": token,
                "action": "login",
                "name": "Claim Attempt",
                "email": "guest@example.test",
                "phone": "",
                "password": "new-password",
            })
        self.assertEqual(response.status_code, 302)
        self.assertTrue(send_email.called)
        with store.app.app_context():
            db = store.get_db()
            guest = db.execute("SELECT * FROM customers WHERE id=?", (guest_id,)).fetchone()
            self.assertEqual(guest["name"], "Guest Buyer")
            self.assertEqual(guest["password_hash"], "")
            new_account = db.execute(
                "SELECT * FROM customers WHERE email=? AND password_hash!=''",
                ("guest@example.test",),
            ).fetchone()
            self.assertEqual(new_account["email_verified"], 0)
        with self.client.session_transaction() as session:
            self.assertNotIn("customer_id", session)

        verification_token = send_email.call_args.args[1].rsplit("/", 1)[-1]
        verification_page = self.client.get(f"/account/verify/{verification_token}")
        self.assertEqual(verification_page.status_code, 200)
        csrf = re.search(rb'name="csrf_token" value="([^"]+)"', verification_page.data).group(1).decode()
        response = self.client.post(
            f"/account/verify/{verification_token}",
            data={"csrf_token": csrf},
        )
        self.assertEqual(response.status_code, 302)
        with store.app.app_context():
            verified = store.get_db().execute(
                "SELECT email_verified FROM customers WHERE id=?", (new_account["id"],)
            ).fetchone()
            self.assertEqual(verified["email_verified"], 1)
        with self.client.session_transaction() as session:
            self.assertEqual(session["customer_id"], new_account["id"])

    def test_admin_login_is_rate_limited(self):
        token = self.get_csrf_token("/admin/login")
        for _ in range(5):
            response = self.client.post("/admin/login", data={
                "csrf_token": token,
                "email": store.ADMIN_EMAIL,
                "password": "incorrect-password",
            })
            self.assertEqual(response.status_code, 200)
        blocked = self.client.post("/admin/login", data={
            "csrf_token": token,
            "email": store.ADMIN_EMAIL,
            "password": "incorrect-password",
        })
        self.assertEqual(blocked.status_code, 429)

    def test_changing_account_email_requires_new_verification(self):
        token = self.get_csrf_token()
        with patch.object(store, "send_verification_email") as send_email:
            response = self.client.post("/account", data={
                "csrf_token": token,
                "action": "login",
                "name": "Verified Customer",
                "email": "verified@example.test",
                "password": "secure-password",
            })
        self.assertEqual(response.status_code, 302)
        first_token = send_email.call_args.args[1].rsplit("/", 1)[-1]
        verify_page = self.client.get(f"/account/verify/{first_token}")
        csrf = re.search(rb'name="csrf_token" value="([^"]+)"', verify_page.data).group(1).decode()
        self.client.post(
            f"/account/verify/{first_token}",
            data={"csrf_token": csrf},
        )

        csrf = self.get_csrf_token()
        with patch.object(store, "send_verification_email") as send_email:
            response = self.client.post("/account", data={
                "csrf_token": csrf,
                "action": "update",
                "name": "Verified Customer",
                "email": "changed@example.test",
                "phone": "",
                "country": "",
                "address": "",
            })
        self.assertEqual(response.status_code, 302)
        with self.client.session_transaction() as session:
            self.assertNotIn("customer_id", session)
        with store.app.app_context():
            customer = store.get_db().execute(
                "SELECT email,email_verified FROM customers WHERE email=?",
                ("changed@example.test",),
            ).fetchone()
            self.assertEqual(customer["email_verified"], 0)
        new_token = send_email.call_args.args[1].rsplit("/", 1)[-1]
        self.assertEqual(self.client.get(f"/account/verify/{first_token}").status_code, 404)
        self.assertEqual(self.client.get(f"/account/verify/{new_token}").status_code, 200)

    def test_admin_logout_is_post_and_requires_csrf(self):
        self.login_admin()
        self.assertEqual(self.client.get("/admin/logout").status_code, 405)
        self.assertEqual(self.client.post("/admin/logout").status_code, 400)

        token = self.get_csrf_token("/admin/dashboard")
        logout = self.client.post("/admin/logout", data={"csrf_token": token})
        self.assertEqual(logout.status_code, 302)
        self.assertEqual(self.client.get("/admin/dashboard").status_code, 302)

    def test_customer_cart_and_favorites_forms_keep_working(self):
        with store.app.app_context():
            product_id = store.get_db().execute(
                "SELECT id FROM products ORDER BY id LIMIT 1"
            ).fetchone()["id"]
        self.assertEqual(self.client.get("/catalog").status_code, 200)
        self.assertEqual(self.client.get(f"/product/{product_id}").status_code, 200)
        token = self.get_csrf_token("/")
        response = self.client.post(
            f"/cart/add/{product_id}",
            data={"csrf_token": token, "quantity": "1"},
        )
        self.assertEqual(response.status_code, 302)
        response = self.client.post(
            f"/favorite/{product_id}",
            data={"csrf_token": token},
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.client.get("/favorites").status_code, 200)

        token = self.get_csrf_token("/cart")
        response = self.client.post("/cart/update", data={
            "csrf_token": token,
            f"qty_{product_id}": "2",
        })
        self.assertEqual(response.status_code, 302)
        with self.client.session_transaction() as session:
            self.assertEqual(session["cart"][str(product_id)], 2)

    def test_admin_crud_forms_keep_working_with_csrf(self):
        self.login_admin()
        for path in ("/admin/dashboard", "/admin/customers", "/admin/statistics"):
            self.assertEqual(self.client.get(path).status_code, 200)
        token = self.get_csrf_token("/admin/products")
        with store.app.app_context():
            category_id = store.get_db().execute(
                "SELECT id FROM categories ORDER BY id LIMIT 1"
            ).fetchone()["id"]
        response = self.client.post("/admin/product", data={
            "csrf_token": token,
            "name": "Producto de prueba",
            "description": "Artículo temporal de prueba",
            "category_id": str(category_id),
            "price": "12.50",
            "compare_price": "15",
            "stock": "4",
            "image_url": "/static/img/anime-figuras.jpg",
        })
        self.assertEqual(response.status_code, 302)
        with store.app.app_context():
            product_id = store.get_db().execute(
                "SELECT id FROM products WHERE name=?",
                ("Producto de prueba",),
            ).fetchone()["id"]

        token = self.get_csrf_token("/admin/products")
        response = self.client.post(
            f"/admin/product/{product_id}/toggle",
            data={"csrf_token": token},
        )
        self.assertEqual(response.status_code, 302)
        with store.app.app_context():
            product = store.get_db().execute(
                "SELECT active FROM products WHERE id=?",
                (product_id,),
            ).fetchone()
            self.assertEqual(product["active"], 0)

        token = self.get_csrf_token("/admin/settings")
        response = self.client.post("/admin/settings", data={
            "csrf_token": token,
            "store_name": "Tienda de prueba",
            "social_handle": "@prueba",
        })
        self.assertEqual(response.status_code, 302)

        with store.app.app_context():
            db = store.get_db()
            customer_id = db.execute(
                "INSERT INTO customers(name,email) VALUES (?,?)",
                ("Order Tester", "order@example.test"),
            ).lastrowid
            order_id = db.execute(
                "INSERT INTO orders(customer_id,total) VALUES (?,?)",
                (customer_id, 10),
            ).lastrowid
            db.commit()
        self.assertEqual(self.client.get(f"/admin/customer/{customer_id}").status_code, 200)
        token = self.get_csrf_token("/admin/orders")
        response = self.client.post(
            f"/admin/order/{order_id}/status",
            data={"csrf_token": token, "status": "En preparación"},
        )
        self.assertEqual(response.status_code, 302)
        with store.app.app_context():
            status = store.get_db().execute(
                "SELECT status FROM orders WHERE id=?",
                (order_id,),
            ).fetchone()["status"]
            self.assertEqual(status, "En preparación")


if __name__ == "__main__":
    unittest.main()
