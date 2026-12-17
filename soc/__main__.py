"""Command-line entry point: normalize, replay, evaluate, and report."""
import argparse
import json
from pathlib import Path
from .adapter import normalize
from .engine import read_jsonl, load_rules, replay, evaluate
from .report import render

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--input", type=Path, default=Path("data/events.jsonl"))
    p.add_argument("--format",choices=("normalized","wazuh"),default="normalized")
    p.add_argument("--rules",type=Path,default=Path("rules/catalog.json"))
    p.add_argument("--labels",type=Path)
    p.add_argument("--output",type=Path,default=Path("out"))
    args=p.parse_args()
    events=list(read_jsonl(args.input))
    if args.format=="wazuh":
        original=len(events)
        events=[e for record in events if (e:=normalize(record)) is not None]
        print(f"Normalized {len(events)}/{original} archive records; unsupported records skipped.")
    rules=load_rules(args.rules)
    alerts=replay(events,rules)
    metrics=evaluate(alerts,events,json.loads(args.labels.read_text())) if args.labels else None
    args.output.mkdir(parents=True,exist_ok=True)
    (args.output/"alerts.json").write_text(json.dumps(alerts,indent=2)+"\n",encoding="utf-8")
    (args.output/"dashboard.html").write_text(render(alerts,metrics),encoding="utf-8")
    if metrics is not None:
        (args.output/"metrics.json").write_text(json.dumps(metrics,indent=2)+"\n",encoding="utf-8")
        print(json.dumps({k:v for k,v in metrics.items() if k!="cases"},indent=2))
    print(f"{len(events)} records, {len(rules)} rules, {len(alerts)} alerts. Report: {args.output/'dashboard.html'}")
if __name__=="__main__":
    main()
