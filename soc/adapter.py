"""Translate selected Wazuh JSON archive records into the replay event schema."""
import ntpath
import re
from pathlib import PureWindowsPath
from hashlib import sha256
import json

def normalize(record):
    data = record.get("data", {})
    win = data.get("win", {})
    system = win.get("system", {})
    fields = win.get("eventdata", {})
    host = record.get("agent", {}).get("name") or system.get("computer")
    when = record.get("timestamp")
    if not host or not when:
        return None
    stable = str(record.get("id") or sha256(json.dumps(record, sort_keys=True).encode()).hexdigest())
    e = {"id": f"{host}:{stable}", "timestamp": when, "host": host}
    channel = str(system.get("channel", "")).casefold()
    eventid = str(system.get("eventID", ""))
    def base(source, kind, **attrs):
        return {**e, "source":source, "kind":kind, **attrs}
    name = lambda x: ntpath.basename(str(x or ""))
    if channel == "security":
        kinds = {"4625":"auth_failure","4624":"auth_success","4720":"account_created",
                 "4732":"group_added","1102":"audit_log_cleared","4698":"task_created",
                 "4719":"audit_policy_changed"}
        if eventid not in kinds:
            return None
        raw_type = fields.get("logonType", "")
        group = fields.get("targetUserName", "")
        if fields.get("targetSid") == "S-1-5-32-544":
            group = "BUILTIN\\Administrators"
        return base("windows_security",kinds[eventid],user=fields.get("targetUserName",""),
                    src_ip=fields.get("ipAddress",""),group=group,
                    logon_type=int(raw_type) if str(raw_type).isdigit() else None)
    if channel == "system" and eventid == "7045":
        return base("windows_system","service_installed",target=fields.get("serviceName",""))
    if "sysmon" in channel:
        common = dict(image=name(fields.get("image")),user=fields.get("user",""))
        if eventid == "1":
            return base("sysmon","process",**common,parent=name(fields.get("parentImage")),
                        command=fields.get("commandLine",""))
        if eventid == "3":
            port=fields.get("destinationPort","")
            return base("sysmon","network_connect",**common,dest_port=int(port) if str(port).isdigit() else None,
                        dest_ip=fields.get("destinationIp",""))
        if eventid == "13":
            return base("sysmon","registry_set",**common,target=fields.get("targetObject",""))
        if eventid == "11":
            target=str(fields.get("targetFilename",""))
            p=PureWindowsPath(target)
            return base("sysmon","file_created",**common,target=target,
                        directory="downloads" if "downloads" in [part.casefold() for part in p.parts[:-1]] else "",
                        extension=p.suffix.casefold())
    fim = record.get("syscheck", {})
    if fim.get("path") and fim.get("event") in ("added","modified","deleted"):
        return base("wazuh_fim","file_changed",target=fim["path"])
    full = record.get("full_log","")
    if "sshd" in full:
        m=re.search(r"Failed password for (?:invalid user )?(\S+) from (\S+)",full)
        if m:
            return base("linux_auth","auth_failure",user=m[1],src_ip=m[2])
    if "useradd" in full:
        m=re.search(r"new user: name=([^,\s]+)",full)
        if m: return base("linux_auth","account_created",user=m[1])
    if "usermod" in full or "gpasswd" in full:
        m=re.search(r"add (\S+) to (?:shadow )?group ['\"]?(\w+)",full)
        if m: return base("linux_auth","group_added",user=m[1],group=m[2])
    if "sudo" in full and ("incorrect password" in full or "authentication failure" in full):
        return base("linux_auth","sudo_failure")
    return None
