import json
import unittest
from pathlib import Path
from soc.engine import load_rules, read_jsonl, replay, evaluate, matches
from soc.adapter import normalize
from soc.report import render
ROOT=Path(__file__).resolve().parents[1]

class ReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules=load_rules(ROOT/"rules/catalog.json")
        cls.events=list(read_jsonl(ROOT/"data/events.jsonl"))
        cls.labels=json.loads((ROOT/"data/labels.json").read_text())
        cls.alerts=replay(cls.events,cls.rules)
        cls.metrics=evaluate(cls.alerts,cls.events,cls.labels)

    def test_each_rule_has_expected_positive_case(self):
        for n in range(1,21):
            with self.subTest(rule=n):
                case=f"C{n:02}"
                alerts=replay([e for e in self.events if e["case"]==case],self.rules)
                self.assertIn(f"SOC-{n:03}",{a["rule_id"] for a in alerts})

    def test_expected_case_metrics(self):
        self.assertEqual([self.metrics[k] for k in ("tp","fp","tn","fn")],[20,2,10,1])
        self.assertFalse(any(c["missing_rules"] for c in self.metrics["cases"]))

    def test_benign_cases(self):
        for n in [1,2,3,4,5,6,7,8,11,12]:
            with self.subTest(case=n):
                self.assertEqual(replay([e for e in self.events if e["case"]==f"N{n:02}"],self.rules),[])

    def test_order_independent(self):
        self.assertEqual(self.alerts,replay(list(reversed(self.events)),self.rules))

    def test_duplicate_input(self):
        self.assertEqual(self.alerts,replay(self.events+self.events,self.rules))

    def test_conflicting_duplicate(self):
        with self.assertRaises(ValueError):replay([self.events[0],{**self.events[0],"host":"other"}],self.rules)

    def test_missing_timestamp(self):
        with self.assertRaises(ValueError):replay([{"id":"bad"}],self.rules)

    def test_naive_timestamp(self):
        with self.assertRaises(ValueError):replay([{**self.events[0],"timestamp":"2026-01-01T00:00:00"}],self.rules)

    def test_threshold_no_cross_host(self):
        ev=[e for e in self.events if e["case"]=="C01"][:5]
        self.assertEqual(replay([{**e,"host":f"host-{i}"} for i,e in enumerate(ev)],self.rules),[])

    def test_threshold_suppression(self):
        hits=[a for a in self.alerts if a["rule_id"]=="SOC-001"]
        self.assertEqual(len(hits),1)
        self.assertEqual(len(hits[0]["event_ids"]),5)

    def test_window_inclusive_boundary(self):
        ev=[e for e in self.events if e["case"]=="C01"][:5]
        # Explicit timestamps avoid reliance on the fixture's start minute.
        ev=[{**e,"timestamp":f"2026-01-01T00:0{i}:00+00:00"} for i,e in enumerate(ev)]
        ev[-1]["timestamp"]="2026-01-01T00:05:00+00:00"
        self.assertEqual(len(replay(ev,self.rules)),1)
        ev[-1]["timestamp"]="2026-01-01T00:05:01+00:00"
        self.assertEqual(replay(ev,self.rules),[])

    def test_distinct_users_not_repeated_same_user(self):
        ev=[e for e in self.events if e["case"]=="C03"]
        self.assertEqual(replay([{**e,"user":"same"} for e in ev],self.rules),[])

    def test_missing_correlation_key(self):
        ev=[{k:v for k,v in e.items() if k!="src_ip"} for e in self.events if e["case"]=="C01"]
        self.assertEqual(replay(ev,self.rules),[])

    def test_labels_not_used_in_detection(self):
        stripped=[{k:v for k,v in e.items() if k!="case"} for e in self.events]
        self.assertEqual(replay(stripped,self.rules),self.alerts)

    def test_evidence_resolves(self):
        ids={e["id"] for e in self.events}
        self.assertTrue(all(set(a["event_ids"])<=ids for a in self.alerts))

    def test_html_escape(self):
        output=render([{**self.alerts[0],"host":"<script>alert(1)</script>"}])
        self.assertNotIn("<script>",output)
        self.assertIn("&lt;script&gt;",output)

    def test_rule_schema(self):
        self.assertEqual(len(self.rules),20)

class AdapterTests(unittest.TestCase):
    def raw(self,channel,eventid,fields):
        return {"id":"synthetic-1","timestamp":"2026-01-15T08:00:00+00:00","agent":{"name":"lab"},"data":{"win":{"system":{"channel":channel,"eventID":eventid},"eventdata":fields}}}
    def test_windows_auth(self):
        e=normalize(self.raw("Security","4625",{"targetUserName":"test","ipAddress":"192.0.2.1"}))
        self.assertEqual((e["kind"],e["src_ip"]),("auth_failure","192.0.2.1"))
    def test_admin_sid(self):
        e=normalize(self.raw("Security","4732",{"targetSid":"S-1-5-32-544"}))
        self.assertEqual(e["group"],"BUILTIN\\Administrators")
    def test_sysmon_process(self):
        e=normalize(self.raw("Microsoft-Windows-Sysmon/Operational","1",{"image":"C:\\Windows\\cmd.exe","parentImage":"C:\\Office\\WINWORD.EXE"}))
        self.assertEqual(e["image"],"cmd.exe")
        self.assertIn("SOC-009",{a["rule_id"] for a in replay([e],load_rules(ROOT/"rules/catalog.json"))})
    def test_unknown(self):
        self.assertIsNone(normalize(self.raw("Security","9999",{})))
    def test_linux(self):
        raw={"timestamp":"2026-01-15T08:00:00+00:00","agent":{"name":"linux"},"full_log":"sshd[123]: Failed password for invalid user demo from 192.0.2.5 port 22 ssh2"}
        self.assertEqual(normalize(raw)["user"],"demo")
    def test_fim(self):
        raw={"timestamp":"2026-01-15T08:00:00+00:00","agent":{"name":"linux"},"syscheck":{"path":"/etc/passwd","event":"modified"}}
        self.assertEqual(normalize(raw)["kind"],"file_changed")
    def test_sysmon_network(self):
        e=normalize(self.raw("Microsoft-Windows-Sysmon/Operational","3",{"destinationPort":"4444","image":"C:\\demo.exe"}))
        self.assertEqual(e["dest_port"],4444)
    def test_sysmon_file(self):
        e=normalize(self.raw("Microsoft-Windows-Sysmon/Operational","11",{"targetFilename":"C:\\Users\\Demo\\Downloads\\demo.EXE"}))
        self.assertEqual((e["directory"],e["extension"]),("downloads",".exe"))
if __name__=="__main__":unittest.main()
