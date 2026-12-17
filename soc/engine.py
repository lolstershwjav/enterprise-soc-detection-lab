"""Deterministic, explainable event replay with bounded time-window correlation."""
from collections import defaultdict, deque
from datetime import datetime
import json
from pathlib import Path

SEVERITIES = {"low", "medium", "high", "critical"}

def timestamp(value):
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("timestamps must include a UTC offset")
    return dt

def read_jsonl(path):
    with Path(path).open(encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                yield json.loads(line)
            except ValueError as exc:
                raise ValueError(f"{path}:{number}: invalid JSON") from exc

def validate_event(event):
    for key in ("id", "timestamp", "host", "source", "kind"):
        if not isinstance(event.get(key), str) or not event[key]:
            raise ValueError(f"missing or invalid event field: {key}")
    return timestamp(event["timestamp"])

def load_rules(path):
    rules = json.loads(Path(path).read_text(encoding="utf-8"))
    ids = set()
    for rule in rules:
        if rule["id"] in ids or rule["severity"] not in SEVERITIES:
            raise ValueError("duplicate ID or invalid severity")
        ids.add(rule["id"])
        if not rule["where"] or not rule["title"] or not rule["triage"]:
            raise ValueError("incomplete rule")
        for condition in rule["where"]:
            if condition["op"] not in ("eq", "in", "contains", "starts"):
                raise ValueError("unknown operator")
        if "threshold" in rule:
            t = rule["threshold"]
            if t["count"] < 2 or t["seconds"] < 1 or not t["group_by"]:
                raise ValueError("invalid aggregation")
    return rules

def matches(event, conditions):
    for condition in conditions:
        value = event.get(condition["field"])
        expected = condition["value"]
        if value is None:
            return False
        if isinstance(value, str):
            value = value.casefold()
        if isinstance(expected, str):
            expected = expected.casefold()
        elif isinstance(expected, list):
            expected = [x.casefold() if isinstance(x, str) else x for x in expected]
        op = condition["op"]
        if not (
            (op == "eq" and value == expected)
            or (op == "in" and value in expected)
            or (op == "contains" and isinstance(value, str) and expected in value)
            or (op == "starts" and isinstance(value, str) and value.startswith(expected))
        ):
            return False
    return True

def replay(events, rules):
    """Sort replay input, deduplicate exact IDs, and emit one alert per threshold crossing.

    Threshold state resets after the rolling window falls below the configured count.
    Evidence lists are traceable back to stable input IDs; labels are never consulted.
    """
    by_id = {}
    for event in events:
        validate_event(event)
        previous = by_id.get(event["id"])
        if previous is not None and previous != event:
            raise ValueError(f"conflicting duplicate event: {event['id']}")
        by_id[event["id"]] = event
    ordered = sorted(by_id.values(), key=lambda e: (timestamp(e["timestamp"]), e["id"]))
    windows = defaultdict(deque)
    alerts = []
    for event in ordered:
        now = timestamp(event["timestamp"])
        for rule in rules:
            if not matches(event, rule["where"]):
                continue
            evidence = [event]
            if "threshold" in rule:
                t = rule["threshold"]
                group = tuple(event.get(k) for k in t["group_by"])
                if any(v is None or v == "" for v in group):
                    continue
                distinct = t.get("distinct")
                if distinct and not event.get(distinct):
                    continue
                bucket = windows[(rule["id"], group)]
                while bucket and (now - bucket[0][0]).total_seconds() > t["seconds"]:
                    bucket.popleft()
                count = lambda: len({x[1][distinct] for x in bucket}) if distinct else len(bucket)
                before = count()
                bucket.append((now, event))
                if before >= t["count"] or count() < t["count"]:
                    continue
                evidence = [x[1] for x in bucket]
            alerts.append({
                "rule_id": rule["id"], "title": rule["title"],
                "severity": rule["severity"], "attack": rule["attack"],
                "timestamp": event["timestamp"], "host": event["host"],
                "user": event.get("user", ""), "source": event["source"],
                "event_ids": [x["id"] for x in evidence],
                "triage": rule["triage"],
            })
    return alerts

def evaluate(alerts, events, labels):
    """Case-level binary evaluation. Labels live in a separate manifest."""
    cases = {e["id"]: e.get("case") for e in events}
    unknown = set(cases.values()) - set(labels)
    if unknown:
        raise ValueError(f"unlabeled cases: {unknown}")
    hits = defaultdict(set)
    for alert in alerts:
        for eid in alert["event_ids"]:
            hits[cases[eid]].add(alert["rule_id"])
    rows = []
    counts = dict(tp=0, fp=0, tn=0, fn=0)
    for case, label in sorted(labels.items()):
        predicted = bool(hits[case])
        actual = label["suspicious"]
        result = "tp" if actual and predicted else "fn" if actual else "fp" if predicted else "tn"
        counts[result] += 1
        expected = set(label.get("expected_rules", []))
        rows.append({"case": case, "description": label["description"], "expected_suspicious":actual,
                     "result": result, "detected_rules": sorted(hits[case]),
                     "missing_rules": sorted(expected - hits[case])})
    tp, fp, tn, fn = (counts[k] for k in ("tp","fp","tn","fn"))
    div = lambda a, b: round(a / b, 4) if b else None
    return {**counts, "precision":div(tp,tp+fp), "recall":div(tp,tp+fn),
            "false_positive_rate":div(fp,fp+tn), "f1":div(2*tp,2*tp+fp+fn),
            "cases":rows}
