# A stand-in for the GitLab notes API, used by CI to test the template's merge request comment.
import json, http.server, os
from urllib.parse import parse_qs, urlparse

ME, OTHER = 42, 7
notes = [{"id": 9, "author": {"id": OTHER}, "body": "<!-- deployvouch-gate deployvouch -->\nnot ours"}]


class API(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(data)

    def allowed(self):
        return self.headers.get("PRIVATE-TOKEN") == "test-token"

    def do_GET(self):
        if self.path == "/notes":
            return self.reply(200, notes)
        if not self.allowed():
            return self.reply(401, {})
        if self.path.endswith("/user"):
            return self.reply(200, {"id": ME})
        page = int(parse_qs(urlparse(self.path).query)["page"][0])
        self.reply(200, notes[(page - 1) * 100 : page * 100])

    def body(self):
        return json.loads(self.rfile.read(int(self.headers["Content-Length"])))["body"]

    def do_POST(self):
        if not self.allowed():
            return self.reply(401, {})
        note = {"id": 100 + len(notes), "author": {"id": ME}, "body": self.body(), "edits": 0}
        notes.append(note)
        self.reply(201, note)

    def do_DELETE(self):
        notes[:] = [n for n in notes if str(n["id"]) != self.path.rsplit("/", 1)[1]]
        self.reply(204, {})

    def do_PUT(self):
        if not self.allowed():
            return self.reply(401, {})
        note_id = int(self.path.rsplit("/", 1)[1])
        for note in notes:
            if note["id"] == note_id and note["author"]["id"] == ME:
                note["body"], note["edits"] = self.body(), note["edits"] + 1
                return self.reply(200, note)
        self.reply(404, {})


http.server.HTTPServer(("127.0.0.1", int(os.environ.get("PORT", "8080"))), API).serve_forever()
