# ~/nids-env/NIDS-project/src/feature_extractor.py
from collections import defaultdict
import time

# ---- 포트 → service 매핑(필요한 것만 대표값) ----
PORT_SERVICE = {
    20: "ftp_data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    53: "domain_u", 80: "http", 110: "pop_3", 111: "rpc", 123: "ntp_u",
    135: "epmap", 137: "netbios_ns", 138: "netbios_dgm", 139: "netbios_ssn",
    143: "imap4", 161: "snmp_u", 443: "http_443", 445: "microsoft_ds",
    1434: "ms_sql_m",     # SQL Slammer(UDP) 포트
    1900: "ssdp_u",       # SSDP
    5353: "mdns_u",       # mDNS
}

WELL_KNOWN = set(PORT_SERVICE.keys()) | {20,21,22,23,25,53,80,110,111,123,135,137,138,139,143,161,443,445,1434,1900,5353}

def port_to_service(port: int) -> str:
    try:
        p = int(port)
    except Exception:
        return "other"
    return PORT_SERVICE.get(p, "other")

def proto_to_text(proto_num_or_str):
    if isinstance(proto_num_or_str, str):
        return proto_num_or_str.lower()
    if proto_num_or_str == 6:  return "tcp"
    if proto_num_or_str == 17: return "udp"
    if proto_num_or_str == 1:  return "icmp"
    return str(proto_num_or_str)

def infer_flag_category(flow):
    # 간단 근사: TCP 아니면 'SF', SYN 반복은 'S0', RST만 보이면 'REJ'
    if flow.get("proto") != "tcp":
        return "SF"
    syn = flow.get("syn", 0); synack = flow.get("synack", 0)
    rst = flow.get("rst", 0);  fin = flow.get("fin", 0)
    if rst > 0 and synack == 0:
        return "REJ"
    if syn >= 1 and synack == 0 and rst == 0:
        return "S0"
    return "SF"

def canonical_5tuple(src, sport, dst, dport, proto_text):
    # 서버 포트(잘 알려진 포트)는 목적지(dport)에 오도록 정규화
    try:
        sp = int(sport); dp = int(dport)
    except Exception:
        sp, dp = sport, dport

    if (dp in WELL_KNOWN and sp not in WELL_KNOWN):
        return (src, sport, dst, dport, proto_text), "src"
    if (sp in WELL_KNOWN and dp not in WELL_KNOWN):
        return (dst, dport, src, sport, proto_text), "dst"
    return (src, sport, dst, dport, proto_text), "src"

class FlowTable:
    def __init__(self, window_sec=5.0):
        self.window = float(window_sec)
        self.flows = {}
        self.history = []

    def _now(self): return time.time()

    def update(self, key, pkt_len, direction, proto, tcp_flags=None):
        ts = self._now()
        f = self.flows.get(key)
        if f is None:
            f = {
                "first_ts": ts, "last_ts": ts, "proto": proto,
                "src_bytes": 0, "dst_bytes": 0, "pkt_src": 0, "pkt_dst": 0,
                "syn": 0, "synack": 0, "fin": 0, "rst": 0
            }
            self.flows[key] = f
        else:
            f["last_ts"] = ts

        if direction == "src":
            f["src_bytes"] += int(pkt_len); f["pkt_src"] += 1
        else:
            f["dst_bytes"] += int(pkt_len); f["pkt_dst"] += 1

        if tcp_flags:
            if "S" in tcp_flags and "A" not in tcp_flags and direction == "src":
                f["syn"] += 1
            if "S" in tcp_flags and "A" in tcp_flags and direction == "dst":
                f["synack"] += 1
            if "F" in tcp_flags: f["fin"] += 1
            if "R" in tcp_flags: f["rst"] += 1

    def expire_and_yield(self):
        now = self._now()
        keys_to_del = [k for k, f in self.flows.items() if (now - f["last_ts"]) >= self.window]
        for k in keys_to_del:
            f = self.flows.pop(k)
            features = self._to_features(k, f)
            self.history.append({"ts": f["last_ts"], "key": k})
            cutoff = now - (self.window * 4)
            self.history = [h for h in self.history if h["ts"] >= cutoff]
            yield (k, features)

    def _to_features(self, key, f):
        src, sport, dst, dport, proto = key
        duration = max(0.0, f["last_ts"] - f["first_ts"])
        service = port_to_service(dport)
        flag_cat = infer_flag_category({**f, "proto": proto})

        recent_src = sum(1 for h in self.history if h["key"][0] == src)
        recent_dst = sum(1 for h in self.history if h["key"][2] == dst)
        recent_same_srv = sum(1 for h in self.history
                              if h["key"][2] == dst and port_to_service(h["key"][3]) == service)

        feat = {
            "duration": duration,
            "protocol_type": proto,
            "service": service,
            "flag": flag_cat,
            "src_bytes": f["src_bytes"],
            "dst_bytes": f["dst_bytes"],
            "land": 0, "wrong_fragment": 0, "urgent": 0, "hot": 0, "num_failed_logins": 0,
            "logged_in": 0, "num_compromised": 0, "root_shell": 0, "su_attempted": 0, "num_root": 0,
            "num_file_creations": 0, "num_shells": 0, "num_access_files": 0, "num_outbound_cmds": 0,
            "is_host_login": 0, "is_guest_login": 0,
            "count": recent_src, "srv_count": recent_same_srv,
            "serror_rate": 0.0, "srv_serror_rate": 0.0, "rerror_rate": 0.0, "srv_rerror_rate": 0.0,
            "same_srv_rate": 0.0, "diff_srv_rate": 0.0, "srv_diff_host_rate": 0.0,
            "dst_host_count": recent_dst, "dst_host_srv_count": recent_same_srv,
            "dst_host_same_srv_rate": 0.0, "dst_host_diff_srv_rate": 0.0,
            "dst_host_same_src_port_rate": 0.0, "dst_host_srv_diff_host_rate": 0.0,
            "dst_host_serror_rate": 0.0, "dst_host_srv_serror_rate": 0.0,
            "dst_host_rerror_rate": 0.0, "dst_host_srv_rerror_rate": 0.0,
        }
        return feat

