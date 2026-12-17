"""Deterministic fictional workloads. No network access or live attack execution."""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

BASE=datetime(2026,1,15,8,tzinfo=timezone.utc)
events=[]
labels={}
def case(key,description,suspicious,expected,records):
    labels[key]={"description":description,"suspicious":suspicious,"expected_rules":expected}
    start=BASE+timedelta(minutes=20*len(labels))
    for i,record in enumerate(records):
        r=dict(record)
        offset=r.pop("offset",i*15)
        source=r.pop("source")
        host=r.pop("host","win-lab-01" if source in ("windows_security","windows_system","sysmon") else "linux-lab-01")
        events.append({"id":f"{key}-{i+1:02}","case":key,"timestamp":(start+timedelta(seconds=offset)).isoformat(),
                       "host":host,"source":source,"user":"lab-user",**r})
def ev(source,kind,**kw):return dict(source=source,kind=kind,**kw)
W="windows_security"; L="linux_auth"; S="sysmon"
def positive(n,desc,records):
    case(f"C{n:02}",desc,True,[f"SOC-{n:03}"],records)
positive(1,"Repeated Windows failures from one source",[ev(W,"auth_failure",src_ip="192.0.2.12") for _ in range(6)])
positive(2,"Repeated SSH authentication failures",[ev(L,"auth_failure",src_ip="192.0.2.13") for _ in range(5)])
positive(3,"One source targets several Windows users",[ev(W,"auth_failure",user=f"lab-{i}",src_ip="192.0.2.14") for i in range(4)])
positive(4,"Unapproved local Windows account",[ev(W,"account_created",user="new-local")])
positive(5,"Unapproved Linux local account",[ev(L,"account_created",user="new-local")])
positive(6,"Unapproved local admin membership",[ev(W,"group_added",group="BUILTIN\\Administrators")])
positive(7,"Unapproved sudo membership",[ev(L,"group_added",group="sudo")])
positive(8,"Unexpected encoded PowerShell invocation (fictional record)",[ev(S,"process",image="powershell.exe",command="powershell -EncodedCommand [REDACTED-FICTIONAL]",parent="explorer.exe")])
positive(9,"Office launches an unexpected shell",[ev(S,"process",image="cmd.exe",parent="winword.exe",command="[fictional command]")])
positive(10,"Unexpected Windows audit clear event",[ev(W,"audit_log_cleared")])
positive(11,"Unapproved scheduled task",[ev(W,"task_created",target="demo-task")])
positive(12,"Unexpected service installation",[ev("windows_system","service_installed",target="demo-service")])
positive(13,"Unapproved registry autorun change",[ev(S,"registry_set",target="HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Demo")])
positive(14,"Unexpected executable downloaded",[ev(S,"file_created",directory="downloads",extension=".exe")])
positive(15,"Unexpected connection on unusual port",[ev(S,"network_connect",image="demo.exe",dest_port=4444,dest_ip="198.51.100.10")])
positive(16,"Unexpected PowerShell connection",[ev(S,"network_connect",image="pwsh.exe",dest_port=443,dest_ip="198.51.100.20")])
positive(17,"Unapproved sudo authentication attempt",[ev(L,"sudo_failure")])
positive(18,"Unexpected identity file modification",[ev("wazuh_fim","file_changed",target="/etc/sudoers")])
positive(19,"Unapproved audit policy change",[ev(W,"audit_policy_changed")])
positive(20,"Unexpected remote interactive login",[ev(W,"auth_success",logon_type=10,src_ip="203.0.113.22")])
case("N01","Ordinary failed password and recovery",False,[],[ev(W,"auth_failure",src_ip="192.0.2.10"),ev(W,"auth_success",logon_type=2)])
case("N02","Routine SSH activity",False,[],[ev(L,"auth_failure",src_ip="192.0.2.11") for _ in range(3)])
case("N03","Approved non-admin membership",False,[],[ev(W,"group_added",group="BUILTIN\\Users"),ev(L,"group_added",group="developers")])
case("N04","Interactive approved PowerShell",False,[],[ev(S,"process",image="powershell.exe",command="Get-Date",parent="explorer.exe")])
case("N05","Office opens a browser",False,[],[ev(S,"process",image="browser.exe",parent="winword.exe")])
case("N06","Routine web connections",False,[],[ev(S,"network_connect",image="browser.exe",dest_port=443) for _ in range(20)])
case("N07","Document downloads",False,[],[ev(S,"file_created",directory="downloads",extension=".pdf") for _ in range(8)])
case("N08","Routine configuration changes",False,[],[ev("wazuh_fim","file_changed",target="/etc/demo.conf"),ev(S,"registry_set",target="HKCU\\Software\\Demo")])
case("N09","Approved software deployment (expected false positive)",False,[],[ev("windows_system","service_installed",target="approved-print-service")])
case("N10","Approved remote support (expected false positive)",False,[],[ev(W,"auth_success",logon_type=10,src_ip="203.0.113.25")])
case("N11","Health-check login noise",False,[],[ev(W,"auth_success",logon_type=3,user="monitor") for _ in range(24)])
case("N12","Routine application process telemetry",False,[],[ev(S,"process",image="editor.exe",parent="explorer.exe") for _ in range(24)])
case("G01","Slow suspicious login failures below window threshold (known blind spot)",True,[],[ev(W,"auth_failure",src_ip="192.0.2.49",offset=i*360) for i in range(5)])
def main():
    root=Path(__file__).resolve().parent
    (root/"events.jsonl").write_text("".join(json.dumps(e,sort_keys=True)+"\n" for e in events))
    (root/"labels.json").write_text(json.dumps(labels,indent=2,sort_keys=True)+"\n")
if __name__=="__main__":main()
