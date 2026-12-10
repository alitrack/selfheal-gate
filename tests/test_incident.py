from __future__ import annotations

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from selfheal_poc.incident import Failure, IncidentStore, classify, fingerprint, mask, route
from selfheal_poc.jev import JevClient, ScriptedJev, ScriptedLLM

SCHEMA = "Binder Error: column total_amount not found in table orders"
SCHEMA2 = "Binder Error: column discount_amount not found in table orders"
AUTH = "401 Unauthorized from api.weather.gov: token expired (request_id=7f3a2b)"


def cls(label="code_bug", conf=0.95):
    return {"answers": {"class": {"choice": label, "confidence": conf}}}


def rt(same, pick, conf):
    return {"answers": {"same": same, "pick": {"choice": pick, "confidence": conf}}}


class MaskTests(unittest.TestCase):
    def test_numbers_and_ids_are_masked(self):
        a = mask("ValueError: bad row 42 in run_id=abc123")
        b = mask("ValueError: bad row 99 in run_id=def456")
        self.assertEqual(a, b)
        self.assertNotIn("42", a)
        self.assertNotIn("abc123", a)

    def test_different_words_keep_different_fingerprints(self):
        self.assertNotEqual(fingerprint(mask(SCHEMA)), fingerprint(mask(SCHEMA2)))


class RouterTests(unittest.TestCase):
    def test_same_root_attaches(self):
        store = IncidentStore()
        jev = ScriptedJev([cls(), rt(0.92, "inc-1", 0.90)])
        a = route(Failure("orders", SCHEMA), store, jev)
        b = route(Failure("orders", SCHEMA2), store, jev)
        self.assertEqual(a.decision, "new")
        self.assertEqual(b.decision, "attach")
        self.assertEqual(b.path, "jev_attach")
        self.assertEqual(store.get("inc-1").failures, 2)
        # the router asked two questions in one request
        self.assertIn("same", jev.questions[1])
        self.assertIn("pick", jev.questions[1])

    def test_clear_no_opens_new_and_classifies(self):
        store = IncidentStore()
        jev = ScriptedJev([cls(), rt(0.05, "new_incident", 0.97), cls("credentials", 0.96)])
        route(Failure("orders", SCHEMA), store, jev)
        b = route(Failure("orders", AUTH), store, jev)
        self.assertEqual(b.path, "jev_new")
        self.assertEqual(store.get(b.incident_id).cls, "credentials")

    def test_middle_band_goes_to_llm(self):
        store = IncidentStore()
        llm = ScriptedLLM(route="new_incident")
        jev = ScriptedJev([cls(), rt(0.55, "inc-1", 0.60), cls()])
        route(Failure("orders", SCHEMA), store, jev)
        b = route(Failure("orders", "ValueError: could not parse row 42"), store, jev, llm=llm)
        self.assertEqual(b.path, "llm_new")
        self.assertEqual(llm.calls, 1)

    def test_llm_can_attach(self):
        store = IncidentStore()
        llm = ScriptedLLM(route="inc-1")
        jev = ScriptedJev([cls(), rt(0.55, "inc-1", 0.60)])
        route(Failure("orders", SCHEMA), store, jev)
        b = route(Failure("orders", SCHEMA2), store, jev, llm=llm)
        self.assertEqual(b.path, "llm_attach")
        self.assertEqual(b.incident_id, "inc-1")

    def test_storm_opens_a_separate_incident_without_a_model_call(self):
        store = IncidentStore()
        jev = ScriptedJev([])
        for i in range(5):
            store.open("orders", "code_bug", f"fp{i:02d}")
        r = route(Failure("orders", "KeyError: 'region'"), store, jev)
        storm = store.get(r.incident_id)
        self.assertEqual(r.path, "storm")
        self.assertEqual(r.decision, "new")
        self.assertEqual(jev.calls, 0)
        self.assertTrue(storm.storm)
        self.assertEqual(storm.failures, 1)
        self.assertEqual(store.get("inc-5").failures, 1)  # not folded into the newest

    def test_repeat_reuses_the_decision(self):
        store = IncidentStore()
        jev = ScriptedJev([cls()])
        a = route(Failure("orders", "ValueError: bad row 42"), store, jev)
        b = route(Failure("orders", "ValueError: bad row 99"), store, jev)
        self.assertEqual(b.path, "repeat")
        self.assertEqual(b.incident_id, a.incident_id)
        self.assertEqual(jev.calls, 1)

    def test_jev_error_opens_new_instead_of_hiding(self):
        store = IncidentStore()
        jev = ScriptedJev([cls()])
        route(Failure("orders", SCHEMA), store, jev)
        b = route(Failure("orders", SCHEMA2), store, jev)
        self.assertEqual(b.decision, "new")
        self.assertEqual(b.path, "jev_error")


class ClassifyTests(unittest.TestCase):
    def test_low_confidence_falls_back_to_llm(self):
        jev = ScriptedJev([cls("source_outage", 0.4)])
        label, how = classify(SCHEMA, jev, ScriptedLLM(classify="code_bug"))
        self.assertEqual(label, "code_bug")
        self.assertIn("llm", how)

    def test_no_answer_defaults_to_unknown(self):
        jev = ScriptedJev([])
        label, how = classify(SCHEMA, jev)
        self.assertEqual(label, "unknown")
        self.assertIn("default", how)


class _Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(n))
        if "same" in body.get("questions", {}):
            resp = {"answers": {"same": 0.91, "pick": {"choice": "inc-1", "confidence": 0.88}}}
        else:
            resp = {"answers": {"class": {"choice": "code_bug", "confidence": 0.93}}}
        data = json.dumps(resp).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class JevClientTests(unittest.TestCase):
    def test_wire_shape(self):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            client = JevClient(f"http://127.0.0.1:{srv.server_address[1]}")
            ans = client.ask("state", {"same": {"type": "noul", "instructions": "same?"}, "pick": {"type": "choice", "criteria": []}})
            self.assertAlmostEqual(ans.prob("same"), 0.91)
            self.assertEqual(ans.choice("pick"), ("inc-1", 0.88))
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()