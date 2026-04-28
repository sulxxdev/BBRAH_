"""
Mock NoSQL-vulnerable server for testing our NoSQL injection module.
Simulates a Node.js + MongoDB login that's vulnerable to operator injection.
"""
import json
from http.server import HTTPServer, BaseHTTPRequestHandler

# Simulated MongoDB "users" collection
USERS = [
    {"username": "admin", "password": "secretpass123", "role": "admin"},
    {"username": "user1", "password": "userpass456", "role": "user"},
]

class VulnHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        content_length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_length)

        if self.path in ("/login", "/api/login", "/rest/user/login", "/api/v1/login"):
            try:
                data = json.loads(body)
            except json.JSONDecodeError:
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"error": "Invalid JSON"}).encode())
                return

            username = data.get("username", data.get("user", ""))
            password = data.get("password", data.get("pass", ""))

            # VULNERABLE: No type checking -- allows MongoDB operator injection
            # If username is {"$gt": ""} it matches everything
            # If password is {"$gt": ""} it matches everything
            matched = None
            for u in USERS:
                username_match = False
                password_match = False

                if isinstance(username, dict):
                    # Simulate MongoDB operator
                    if "$gt" in username:
                        username_match = u["username"] > username["$gt"]
                    elif "$ne" in username:
                        username_match = u["username"] != username["$ne"]
                    elif "$regex" in username:
                        import re
                        username_match = bool(re.search(username["$regex"], u["username"]))
                    elif "$exists" in username:
                        username_match = True
                else:
                    username_match = u["username"] == username

                if isinstance(password, dict):
                    if "$gt" in password:
                        password_match = u["password"] > password["$gt"]
                    elif "$ne" in password:
                        password_match = u["password"] != password["$ne"]
                    elif "$regex" in password:
                        import re
                        password_match = bool(re.search(password["$regex"], u["password"]))
                    elif "$exists" in password:
                        password_match = True
                else:
                    password_match = u["password"] == password

                if username_match and password_match:
                    matched = u
                    break

            if matched:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({
                    "status": "success",
                    "message": f"Welcome {matched['username']}!",
                    "role": matched["role"],
                }).encode())
            else:
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"error": "Invalid credentials"}).encode())
            return

        self.send_response(404)
        self.end_headers()

    def do_GET(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body><h1>NoSQL Vuln Test</h1><form method='POST' action='/login'><input name='username'><input name='password' type='password'><button>Login</button></form></body></html>")
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, format, *args):
        pass  # Silence logs

if __name__ == "__main__":
    server = HTTPServer(("127.0.0.1", 5014), VulnHandler)
    print("NoSQL vulnerable mock server on http://localhost:5014")
    server.serve_forever()
