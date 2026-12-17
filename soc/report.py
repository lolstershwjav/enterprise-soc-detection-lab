"""A standalone, escaped HTML report for SOC reviewers."""
from collections import Counter
from html import escape

def render(alerts, metrics=None):
    esc=lambda x:escape(str(x))
    counts=Counter(a["severity"] for a in alerts)
    cards="".join(f'<div class="metric"><span>{esc(k.title())}</span><strong>{v}</strong></div>'
                  for k,v in [("alerts",len(alerts)),("hosts",len({a["host"] for a in alerts})),
                              ("high",counts["high"]+counts["critical"]),("rules triggered",len({a["rule_id"] for a in alerts}))])
    if metrics:
        cards += "".join(f'<div class="metric"><span>{esc(k)}</span><strong>{v:.1%}</strong></div>'
                         for k,v in [("Case precision",metrics["precision"]),("Case recall",metrics["recall"])] if v is not None)
    rows="".join(f'<tr><td>{esc(a["timestamp"])}</td><td>{esc(a["host"])}</td><td><b>{esc(a["severity"])}</b></td><td>{esc(a["rule_id"])} · {esc(a["title"])}</td><td>{esc(", ".join(a["attack"]) or "Context only")}</td><td>{esc(", ".join(a["event_ids"]))}</td><td>{esc(a["triage"])}</td></tr>' for a in alerts)
    case_table=""
    if metrics:
        case_rows="".join(f'<tr><td>{esc(x["case"])}</td><td>{esc(x["description"])}</td><td>{esc(x["result"].upper())}</td><td>{esc(", ".join(x["detected_rules"]))}</td><td>{esc(", ".join(x["missing_rules"]))}</td></tr>' for x in metrics["cases"])
        case_table=f'<h2>Evaluation cases</h2><p>TP {metrics["tp"]} · FP {metrics["fp"]} · TN {metrics["tn"]} · FN {metrics["fn"]}. Synthetic case labels only; not a production benchmark.</p><div class="scroll"><table><thead><tr><th>Case</th><th>Scenario</th><th>Result</th><th>Rules</th><th>Missing expected</th></tr></thead><tbody>{case_rows}</tbody></table></div>'
    return f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SOC detection replay</title><style>
    *{{box-sizing:border-box}}body{{margin:0;background:#f4f7fa;color:#172b40;font:14px system-ui,sans-serif}}header{{background:#12273d;color:white;padding:30px max(5%,24px)}}main{{margin:auto;max-width:1500px;padding:28px}}h1{{font-size:30px;margin:0}}h2{{margin-top:32px}}p{{line-height:1.5}}.metrics{{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:12px}}.metric{{background:white;padding:18px;border:1px solid #dce4ed;border-radius:10px}}.metric span{{display:block;color:#53697e}}.metric strong{{font-size:30px;color:#1d6581}}.scroll{{overflow:auto;background:white;border:1px solid #dce4ed;border-radius:9px}}table{{border-collapse:collapse;width:100%}}th,td{{padding:11px;text-align:left;border-bottom:1px solid #e1e7ee;vertical-align:top}}th{{background:#eaf0f5;white-space:nowrap}}td{{min-width:100px;overflow-wrap:anywhere}}.note{{color:#b9d6e6}}footer{{color:#53697e;margin:20px 0}}
    </style><header><h1>Enterprise SOC | Detection replay</h1><p class="note">Analyst review · Evidence-linked alerts · Offline laboratory</p></header><main><div class="metrics">{cards}</div><h2>Alert queue</h2><p>Alerts are investigative leads, not confirmed compromises.</p><div class="scroll"><table><thead><tr><th>Time</th><th>Host</th><th>Severity</th><th>Detection</th><th>ATT&amp;CK</th><th>Evidence IDs</th><th>Triage action</th></tr></thead><tbody>{rows}</tbody></table></div>{case_table}<footer>Generated locally from replay data. No external services or real credentials.</footer></main></html>"""
