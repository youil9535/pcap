#!/usr/bin/env python3
"""
pcap 시험 문제 자동 분석기
  ping / nslookup / ftp / hydra / nmap / traceroute / http / ssh / 네트워크 구성(+GNS3 설정)

사용법
  python pcap_analyzer.py 시험.pcap      <- pcap 파일 하나 (여러 캡처를 하나로 합친 파일도 됨)
  python pcap_analyzer.py 폴더           <- 폴더 안의 *.pcap / *.pcapng 전부
  python pcap_analyzer.py                <- 현재 폴더
설치
  python -m pip install scapy matplotlib     (matplotlib 은 구성도 그림용, 없어도 나머지는 동작)

결과
  화면 출력 + analysis_result.txt + network_topology.png + gns3_config.txt  (pcap 과 같은 폴더에 저장)
  No. 는 Wireshark 의 No.(패킷 번호) 열과 같은 번호입니다.

특징
  * 파일 이름이 아니라 '패킷 내용'으로 각 통신을 찾습니다.
  * 프로토콜마다 쓰는 포트(예: ftp = TCP 21)와 Wireshark 필터를 같이 보여 줍니다.
  * 링크타입 104(Cisco HDLC, 라우터 시리얼 링크) 캡처를 직접 읽습니다 (scapy 가 모르는 형식).
"""
import glob, ipaddress, logging, os, re, struct, sys
from collections import Counter, defaultdict

for _name in ("scapy.runtime", "scapy.loading"):          # scapy 경고 메시지(npcap 없음 등) 숨기기
    logging.getLogger(_name).setLevel(logging.ERROR)
from scapy.all import IP, TCP, UDP, ICMP, DNS, Ether, conf

conf.verb = 0
SYN, ACK, FIN, RST = 0x02, 0x10, 0x01, 0x04
SCAN_MIN_PORTS = 5          # 데이터 없이 SYN 만 받은 포트가 이만큼 이상이면 포트 스캔으로 판단


# ═══════════════════════════════ 1. pcap 읽기 ═══════════════════════════════
class Pkt:
    """패킷 1개
       no     : Wireshark 의 No. (1부터)
       ip     : scapy IP 객체 (IP 패킷이 아니면 None)
       l2     : 2계층 프로토콜 번호 (0x0800 IP, 0x8035 SLARP, 0x2000 CDP ...)
       l2data : 2계층 헤더를 뺀 나머지 바이트 (CDP 분석용)"""
    __slots__ = ("no", "ts", "ip", "l2", "l2data")

    def __init__(self, no, ts, ip, l2, l2data=b""):
        self.no, self.ts, self.ip, self.l2, self.l2data = no, ts, ip, l2, l2data


def natkey(name):
    """1.pcap < 2.pcap < 10.pcap 순서로 정렬 (숫자가 아닌 이름도 오류 없이)"""
    return [int(t) if t.isdigit() else t.lower() for t in re.split(r"(\d+)", name)]


def _to_pkt(no, link, raw, ts):
    l2, rest = None, b""
    if link == 104 and len(raw) >= 4:                       # Cisco HDLC (라우터 시리얼 링크)
        l2, rest = struct.unpack(">H", raw[2:4])[0], raw[4:]
    elif link == 1 and len(raw) >= 14:                      # Ethernet
        eth = Ether(raw)
        if eth.haslayer(IP):
            return Pkt(no, ts, eth[IP], 0x0800)
        l2 = getattr(eth, "type", None)
        if eth.haslayer("SNAP"):                            # CDP (802.3 + LLC/SNAP)
            l2, rest = eth["SNAP"].code, bytes(eth["SNAP"].payload)
    elif link in (101, 12, 228):                            # Raw IPv4
        l2, rest = 0x0800, raw
    elif link == 113 and len(raw) >= 16:                    # Linux cooked (tcpdump -i any)
        l2, rest = struct.unpack(">H", raw[14:16])[0], raw[16:]
    elif link == 276 and len(raw) >= 20:                    # Linux cooked v2
        l2, rest = struct.unpack(">H", raw[0:2])[0], raw[20:]
    ip = None
    if l2 == 0x0800 and rest:
        try:
            ip = IP(rest)
        except Exception:
            ip = None
    return Pkt(no, ts, ip, l2, rest)


def _read_pcapng(d):
    """pcapng 읽기 (Section/Interface/Enhanced/Simple/Packet 블록)"""
    e = "<" if d[8:12] == b"\x4d\x3c\x2b\x1a" else ">"
    off, ifs, out, ts = 0, [], [], 0.0
    while off + 12 <= len(d):
        btype, blen = struct.unpack(e + "II", d[off:off + 8])
        if blen < 12 or off + blen > len(d):
            break
        body = d[off + 8: off + blen - 4]
        if btype == 1:                                      # Interface Description
            link, res, o = struct.unpack(e + "H", body[:2])[0], 1e-6, 8
            while o + 4 <= len(body):
                code, ln = struct.unpack(e + "HH", body[o:o + 4])
                if code == 0:
                    break
                if code == 9 and ln >= 1:                   # if_tsresol (시간 단위)
                    v = body[o + 4]
                    res = 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
                o += 4 + ((ln + 3) & ~3)
            ifs.append((link, res))
        elif btype in (6, 2):                               # Enhanced Packet / (옛) Packet Block
            if btype == 6:
                iid, hi, lo, cap = struct.unpack(e + "IIII", body[:16])
            else:
                iid, _drops, hi, lo, cap = struct.unpack(e + "HHIII", body[:16])
            link, res = ifs[iid] if iid < len(ifs) else (1, 1e-6)
            ts = ((hi << 32) | lo) * res
            out.append(_to_pkt(len(out) + 1, link, body[20:20 + cap], ts))
        elif btype == 3:                                    # Simple Packet Block (시간 정보 없음)
            out.append(_to_pkt(len(out) + 1, ifs[0][0] if ifs else 1, body[4:], ts))
        off += blen
    return out


def read_pcap(path):
    d = open(path, "rb").read()
    if d[:4] == b"\x0a\x0d\x0d\x0a":
        return _read_pcapng(d)
    magic = struct.unpack("<I", d[:4])[0]
    if magic not in (0xA1B2C3D4, 0xA1B23C4D, 0xD4C3B2A1, 0x4D3CB2A1):
        raise ValueError("pcap / pcapng 형식이 아닙니다")
    e = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else ">"
    nano = magic in (0xA1B23C4D, 0x4D3CB2A1)                # 나노초 단위 pcap
    link = struct.unpack(e + "I", d[20:24])[0]
    off, out = 24, []
    while off + 16 <= len(d):
        s_, frac, cap, _ = struct.unpack(e + "IIII", d[off:off + 16]); off += 16
        out.append(_to_pkt(len(out) + 1, link, d[off:off + cap], s_ + frac / (1e9 if nano else 1e6)))
        off += cap
    return out


# ═══════════════════════ 2. 포트 / 프로토콜 이름표 ═══════════════════════
# (nmap 결과의 SERVICE 칸에 나오는 이름, 한글 설명)
PORTS = {
    20: ("ftp-data", "FTP 데이터 (액티브 모드)"),
    21: ("ftp", "파일 전송 - 명령/로그인"),
    22: ("ssh", "원격 접속 (암호화)"),
    23: ("telnet", "원격 접속 (암호화 안 됨)"),
    25: ("smtp", "메일 보내기"),
    53: ("domain", "DNS (도메인 <-> IP)"),
    67: ("dhcps", "DHCP 서버 (UDP)"),
    68: ("dhcpc", "DHCP 클라이언트 (UDP)"),
    69: ("tftp", "간단한 파일 전송 (UDP)"),
    80: ("http", "웹"),
    110: ("pop3", "메일 받기 (POP3)"),
    111: ("rpcbind", "RPC 포트 안내 (NFS 등)"),
    123: ("ntp", "시간 맞추기 (UDP)"),
    135: ("msrpc", "윈도우 RPC"),
    137: ("netbios-ns", "윈도우 이름 서비스 (UDP)"),
    138: ("netbios-dgm", "윈도우 데이터그램 (UDP)"),
    139: ("netbios-ssn", "윈도우 파일 공유 (옛 방식)"),
    143: ("imap", "메일 받기 (IMAP)"),
    161: ("snmp", "장비 관리 (UDP)"),
    389: ("ldap", "디렉터리 서비스"),
    443: ("https", "웹 (암호화)"),
    445: ("microsoft-ds", "윈도우 파일 공유 (SMB)"),
    514: ("shell", "rsh  (UDP 514 는 syslog)"),
    587: ("submission", "메일 제출"),
    993: ("imaps", "IMAP (암호화)"),
    995: ("pop3s", "POP3 (암호화)"),
    1433: ("ms-sql-s", "MS SQL 데이터베이스"),
    1521: ("oracle", "Oracle 데이터베이스"),
    2049: ("nfs", "네트워크 파일 시스템"),
    3128: ("squid-http", "Squid 웹 프록시"),
    3306: ("mysql", "MySQL 데이터베이스"),
    3389: ("ms-wbt-server", "윈도우 원격 데스크톱 (RDP)"),
    5432: ("postgresql", "PostgreSQL 데이터베이스"),
    5900: ("vnc", "VNC 원격 화면"),
    8080: ("http-proxy", "웹 (대체 포트)"),
    8443: ("https-alt", "웹 암호화 (대체 포트)"),
}
EXAM_PORTS = [21, 22, 23, 53, 80, 110, 143]       # 수업에서 nmap -p 로 스캔한 포트

ICMP_NAMES = {0: "Echo Reply (ping 응답)", 3: "Destination Unreachable (도달 불가)", 5: "Redirect",
              8: "Echo Request (ping 요청)", 11: "Time Exceeded (TTL 초과 - traceroute 응답)",
              13: "Timestamp Request", 14: "Timestamp Reply"}
IP_PROTOS = {2: "IGMP", 47: "GRE", 50: "ESP", 88: "EIGRP", 89: "OSPF", 112: "VRRP"}
L2_NAMES = {0x8035: "Cisco SLARP (시리얼 링크 keepalive)", 0x2000: "CDP (Cisco 장비 정보 알림)",
            0x0806: "ARP", 0x86DD: "IPv6", 0x88CC: "LLDP"}
QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA",
          33: "SRV", 65: "HTTPS", 255: "ANY"}


def svc(port):
    """포트 번호 -> nmap 서비스 이름 (모르는 포트는 unknown)"""
    return PORTS.get(port, ("unknown", ""))[0]


# ═══════════════════════════════ 3. 공통 도구 ═══════════════════════════════
def payload(p):
    """TCP / UDP 의 데이터 부분 (헤더와 패딩 제외)"""
    try:
        if p.proto == 6 and p.haslayer(TCP):
            t = p[TCP]
            n = p.len - p.ihl * 4 - t.dataofs * 4
            return bytes(t)[t.dataofs * 4: t.dataofs * 4 + max(n, 0)]
        if p.proto == 17 and p.haslayer(UDP):
            u = p[UDP]
            return bytes(u)[8: u.len] if u.len else bytes(u)[8:]
    except Exception:
        pass
    return b""


def nos(items):
    """패킷 번호 범위 문자열  ->  'No. 12~40'"""
    ns = [x if isinstance(x, int) else x.no for x in items]
    if not ns:
        return ""
    a, b = min(ns), max(ns)
    return f"No. {a}" if a == b else f"No. {a}~{b}"


def is_tcp(x):
    return x.ip is not None and x.ip.proto == 6 and x.ip.haslayer(TCP)


def is_icmp(x):
    return x.ip is not None and x.ip.proto == 1 and x.ip.haslayer(ICMP)


def _isdns(i):
    return i.proto == 17 and i.haslayer(UDP) and 53 in (i[UDP].sport, i[UDP].dport)


def _q(d):
    """DNS 질문(첫 번째). scapy 버전에 따라 리스트일 수 있음"""
    q = d.qd
    if isinstance(q, list):
        q = q[0] if q else None
    return q


def _answers(d):
    """DNS 응답 레코드 목록 (scapy 버전별 구조 차이 처리)"""
    an = d.an
    if isinstance(an, list):
        return list(an)
    out = []
    while an is not None and hasattr(an, "rrname"):
        out.append(an)
        an = an.payload if an.payload else None
    return out


def _txt(v):
    return v.decode(errors="ignore").rstrip(".") if isinstance(v, bytes) else str(v).rstrip(".")


def tcp_flows(pkts, port):
    """서버 포트가 port 인 TCP 흐름을 클라이언트 포트별로 묶는다."""
    fl = defaultdict(list)
    for x in pkts:
        if is_tcp(x):
            t = x.ip[TCP]
            if port in (t.sport, t.dport):
                fl[t.sport if t.dport == port else t.dport].append(x)
    return fl


# ═══════════════════════════ 4. 항목별 찾기 ═══════════════════════════
def find_ping(caps):
    """echo request 를 (id 변경 / seq 가 되돌아감) 기준으로 '한 번의 ping 실행'으로 나눈다.
       서로 다른 seq 가 3개 미만이면(스캔 도구의 단발 ICMP 등) ping 이 아님"""
    out = []
    for n, pk in caps.items():
        ic = [x for x in pk if is_icmp(x)]
        reqs = [x for x in ic if x.ip[ICMP].type == 8]
        runs, cur = [], []
        for x in reqs:
            if cur and (x.ip[ICMP].id != cur[-1].ip[ICMP].id or x.ip[ICMP].seq < cur[-1].ip[ICMP].seq
                        or x.ip.dst != cur[-1].ip.dst):
                runs.append(cur); cur = []
            cur.append(x)
        if cur:
            runs.append(cur)
        for run in runs:
            seqs = sorted({x.ip[ICMP].seq for x in run})
            if len(seqs) < 3:
                continue
            t0, t1 = run[0].ts, run[-1].ts + 2.0
            rep = [x for x in ic if x.ip[ICMP].type == 0 and x.ip.src == run[0].ip.dst and x.ip.dst == run[0].ip.src
                   and x.ip[ICMP].id == run[0].ip[ICMP].id and t0 <= x.ts <= t1]
            out.append(dict(file=n, src=run[0].ip.src, dst=run[0].ip.dst, key=(run[0].ip[ICMP].id, tuple(seqs)),
                            req=len(seqs), rep=len({x.ip[ICMP].seq for x in rep}), nos=nos(run + rep)))
    return out


def find_nslookup(caps):
    """nslookup = 도메인 질의 묶음 중 앞뒤 2초 안에 DNS 말고 다른 통신이 없는 것.
       (ftp/ssh/http/ping/nmap 이 이름을 풀 때는 바로 뒤에 TCP/ICMP 가 이어지고,
        traceroute 의 역방향 조회(PTR)와 브라우저의 백그라운드 조회는 제외)"""
    GAP = 2.0
    out = []
    for n, pk in caps.items():
        ipk = [x for x in pk if x.ip]
        other = [x.ts for x in ipk if not _isdns(x.ip)]
        qs = []
        for x in ipk:
            if _isdns(x.ip) and x.ip.haslayer(DNS) and x.ip[DNS].qr == 0:
                q = _q(x.ip[DNS])
                if q is not None and q.qtype != 12:
                    qs.append((x, q))
        bursts, cur = [], []
        for x, q in qs:
            if cur and x.ts - cur[-1][0].ts > GAP:
                bursts.append(cur); cur = []
            cur.append((x, q))
        if cur:
            bursts.append(cur)
        for bst in bursts:
            t0, t1 = bst[0][0].ts, bst[-1][0].ts
            if any(t0 - GAP <= t <= t1 + GAP for t in other):
                continue
            if any(q.qtype == 65 for _, q in bst):           # 브라우저(HTTPS 레코드) 조회
                continue
            if len({q.qname for _, q in bst}) > 3:           # 도메인이 많으면 nslookup 이 아님
                continue
            names, qts, answers, frames = [], set(), [], []
            for x in ipk:
                if not (_isdns(x.ip) and x.ip.haslayer(DNS) and t0 - 0.5 <= x.ts <= t1 + GAP):
                    continue
                d = x.ip[DNS]
                q = _q(d)
                if q is None or q.qtype == 12:
                    continue
                frames.append(x.no)
                if d.qr == 0:
                    names.append(_txt(q.qname)); qts.add(QTYPES.get(q.qtype, str(q.qtype)))
                else:
                    if d.rcode == 3:
                        answers.append((_txt(q.qname), "없는 도메인 (NXDOMAIN)"))
                    for a in _answers(d):
                        answers.append((_txt(a.rrname), _txt(a.rdata)))
            out.append(dict(file=n, domains=sorted(set(names)), qtypes=sorted(qts),
                            answers=list(dict.fromkeys(answers)), server=bst[0][0].ip.dst,
                            client=bst[0][0].ip.src, nos=nos(frames)))
    return out


def _ftp_data(pk, kind, dport, sip, cip):
    """데이터 연결(PASV 포트 / 액티브는 PORT 로 알려준 클라이언트 포트)의 내용을 TCP 순서번호대로 이어 붙인다."""
    if not dport:
        return None
    port = abs(dport)
    src, dst = (sip, cip) if kind == "다운로드" else (cip, sip)
    segs = {}
    for x in pk:
        if is_tcp(x) and x.ip.src == src and x.ip.dst == dst and port in (x.ip[TCP].sport, x.ip[TCP].dport):
            d = payload(x.ip)
            if d:
                segs.setdefault(x.ip[TCP].seq, d)
    return b"".join(segs[k] for k in sorted(segs)) if segs else None


def _preview(b, n=200):
    """파일 내용 미리보기 (글자 파일이면 앞부분, 아니면 크기만)"""
    if not b:
        return None
    t = b.decode("utf-8", errors="replace")
    ok = sum(ch.isprintable() or ch in "\r\n\t" for ch in t) / max(len(t), 1)
    if ok < 0.9:
        return f"(바이너리 파일 {len(b)}바이트)"
    t = t.replace("\r", "").strip()
    return t[:n] + (" ..." if len(t) > n else "")


def find_ftp(caps):
    """FTP(TCP 21) 명령/응답을 시간 순서대로 읽어 로그인, 다운로드/업로드, 데이터 포트를 찾는다."""
    out = []
    for n, pk in caps.items():
        ev, cip, sip = [], None, None                         # ev: (No., 'C'=클라이언트 / 'S'=서버, 한 줄)
        conn = defaultdict(list)                              # 연결(클라이언트 포트)별 패킷 번호
        talked = set()                                        # 실제로 FTP 대화가 오간 연결
        for x in pk:
            if is_tcp(x) and 21 in (x.ip[TCP].sport, x.ip[TCP].dport):
                cport = x.ip[TCP].sport if x.ip[TCP].dport == 21 else x.ip[TCP].dport
                conn[cport].append(x.no)
                if payload(x.ip):
                    talked.add(cport)
                side = "C" if x.ip[TCP].dport == 21 else "S"
                if side == "C":
                    cip, sip = x.ip.src, x.ip.dst
                for ln in payload(x.ip).decode(errors="ignore").splitlines():
                    if ln.strip():
                        ev.append((x.no, side, ln.strip()))
        if not any(s == "C" and l.upper().startswith("USER ") for _, s, l in ev):
            continue
        banner, user, cur, logins, files, dport, pasv = "", None, None, [], [], None, set()
        for no, s, l in ev:
            u = l.upper()
            if s == "S" and l.startswith("220") and not banner:
                banner = l
            elif s == "C" and u.startswith("USER "):
                user = l[5:].strip()
            elif s == "C" and u.startswith("PASS "):
                cur = dict(user=user or "?", pw=l[5:].strip(), no=no, ok=None)
            elif s == "S" and cur and l[:3] in ("230", "530"):
                cur["ok"] = l.startswith("230"); logins.append(cur); cur = None
            elif s == "S" and l.startswith("227"):           # Entering Passive Mode (h1,h2,h3,h4,p1,p2)
                m = re.search(r"(\d+),(\d+),(\d+),(\d+),(\d+),(\d+)", l)
                if m:
                    dport = int(m.group(5)) * 256 + int(m.group(6)); pasv.add(dport)
            elif s == "S" and l.startswith("229"):           # Extended Passive Mode (|||port|)
                m = re.search(r"\|\|\|(\d+)\|", l)
                if m:
                    dport = int(m.group(1)); pasv.add(dport)
            elif s == "C" and u.startswith("PORT "):         # 액티브 모드: 클라이언트가 포트를 알려 줌
                m = re.search(r"(\d+),(\d+),(\d+),(\d+),(\d+),(\d+)", l)
                if m:
                    dport = -(int(m.group(5)) * 256 + int(m.group(6)))
            elif s == "C" and u.startswith(("RETR ", "STOR ", "STOU ")):
                files.append(dict(kind="다운로드" if u.startswith("RETR") else "업로드",
                                  name=l[5:].strip(), no=no, dport=dport, size=None))
            elif s == "S" and l.startswith("150") and files:     # 150 Opening ... for exam.txt (0 bytes)
                m = re.search(r"\((\d+) bytes?\)", l)
                if m:
                    files[-1]["size"] = int(m.group(1))
        if cur:
            logins.append(cur)
        for f in files:
            f["data"] = _ftp_data(pk, f["kind"], f["dport"], sip, cip)
        frames = [no for c in talked for no in conn[c]]       # (스캔 도구가 21번을 찔러 본 패킷은 제외)
        out.append(dict(file=n, client=cip, server=sip, banner=banner, logins=logins, files=files,
                        pasv=pasv, nos=nos(frames)))
    return out


def analyse_ssh_flows(pk):
    """SSH 흐름별로 '서버 응답이 마지막 클라이언트 전송 뒤 얼마 만에 왔나'를 계산.
       - 음수          : 인증 시도 전에 클라이언트가 끊음   -> 접속 확인용 probe
       - 1초 이상 지연  : OpenSSH 의 인증실패 지연(약 2초)   -> 실패
       - 즉시(<1초)    : 지연 없이 바로 응답(작은 메시지)    -> 성공
       흐름마다 클라이언트/서버 배너(SSH-2.0-...)도 함께 저장"""
    res = []
    for cp, v in sorted(tcp_flows(pk, 22).items()):
        c2s = [(x.ts, len(payload(x.ip))) for x in v if x.ip[TCP].dport == 22 and payload(x.ip)]
        s2c = [(x.ts, len(payload(x.ip))) for x in v if x.ip[TCP].sport == 22 and payload(x.ip)]
        if not c2s or not s2c:
            continue
        cb = next((payload(x.ip).split(b"\r\n")[0].decode(errors="ignore") for x in v
                   if x.ip[TCP].dport == 22 and payload(x.ip).startswith(b"SSH-")), "")
        sb = next((payload(x.ip).split(b"\r\n")[0].decode(errors="ignore") for x in v
                   if x.ip[TCP].sport == 22 and payload(x.ip).startswith(b"SSH-")), "")
        if not cb:
            continue
        delay = s2c[-1][0] - c2s[-1][0]
        kind = "probe" if delay < 0 else ("실패" if delay >= 1.0 else "성공")
        first = next(x for x in v if x.ip[TCP].dport == 22).ip
        res.append(dict(port=cp, delay=delay, last_c2s=c2s[-1][1], last_s2c=s2c[-1][1], kind=kind,
                        cbanner=cb, sbanner=sb, cip=first.src, sip=first.dst, frames=[x.no for x in v]))
    return res


def find_hydra_and_ssh(caps):
    hydra, ssh = [], []
    for n, pk in caps.items():
        fl = analyse_ssh_flows(pk)
        if not fl:
            continue
        hyd = [f for f in fl if "libssh" in f["cbanner"].lower()]     # hydra 는 libssh 를 사용
        if len(hyd) >= 3:                                              # + 짧은 접속이 여러 개
            hydra.append(dict(file=n, flows=hyd, attacker=hyd[0]["cip"], victim=hyd[0]["sip"],
                              cbanner=hyd[0]["cbanner"]))
            fl = [f for f in fl if f not in hyd]
        if fl:
            ssh.append(dict(file=n, flows=fl))
    return hydra, ssh


def _dns_name_of(pk, ip, t_end, window=60):
    """t_end 직전 window 초 안에 ip 를 답으로 준 DNS 응답의 도메인 이름 (예: victim.kr)"""
    for x in reversed(pk):
        if not (t_end - window <= x.ts <= t_end):
            continue
        if x.ip and _isdns(x.ip) and x.ip.haslayer(DNS) and x.ip[DNS].qr == 1:
            for a in _answers(x.ip[DNS]):
                if _txt(a.rdata) == ip:
                    return _txt(a.rrname)
    return ""


def find_nmap(caps):
    """포트 스캔 찾기: 같은 출발지 -> 목적지로 시간상 이어진(간격 5초 이하) SYN 묶음에서
       데이터를 주고받지 않은 서로 다른 포트가 SCAN_MIN_PORTS 개 이상이면 스캔으로 본다.
       상태: SYN/ACK 응답 = open(열림),  RST 응답 = closed(닫힘),  응답 없음 = filtered"""
    out = []
    for n, pk in caps.items():
        syns = defaultdict(list)
        for x in pk:
            if is_tcp(x) and x.ip[TCP].flags & 0x17 == SYN:
                syns[(x.ip.src, x.ip.dst)].append(x)
        for (a, v), lst in syns.items():
            groups, cur = [], []
            for x in lst:
                if cur and x.ts - cur[-1].ts > 5.0:
                    groups.append(cur); cur = []
                cur.append(x)
            if cur:
                groups.append(cur)
            for g in groups:
                ports = {x.ip[TCP].dport for x in g}
                t0, t1 = g[0].ts, g[-1].ts + 5.0
                talk = {x.ip[TCP].dport for x in pk if is_tcp(x) and x.ip.src == a and x.ip.dst == v
                        and t0 <= x.ts <= t1 and payload(x.ip)}      # 실제로 데이터를 보낸 포트(정상 접속)
                if len(ports - talk) < SCAN_MIN_PORTS:
                    continue
                op, cl, frames = set(), set(), [x.no for x in g]
                for x in pk:
                    if is_tcp(x) and x.ip.src == v and x.ip.dst == a and t0 <= x.ts <= t1:
                        f, sp = x.ip[TCP].flags, x.ip[TCP].sport
                        if sp not in ports:
                            continue
                        frames.append(x.no)
                        if f & 0x12 == 0x12:
                            op.add(sp)
                        elif f & RST:
                            cl.add(sp)
                out.append(dict(file=n, scanner=a, target=v, name=_dns_name_of(pk, v, g[0].ts),
                                ports=sorted(ports), open=sorted(op), closed=sorted(cl - op),
                                filtered=sorted(ports - op - cl), secs=g[-1].ts - g[0].ts, nos=nos(frames)))
    return out


def find_traceroute(caps):
    """리눅스 traceroute: UDP 33434번 포트부터 프로브마다 +1, 홉당 3개, TTL 1,2,3...
       라우터 응답 = ICMP type 11 (Time Exceeded), 목적지 응답 = ICMP type 3 (Port Unreachable)
       응답 안에 들어 있는 원래 UDP 포트로 몇 번째 홉인지 계산:  홉 = (포트 - 33434) // 3 + 1"""
    out = []
    for n, pk in caps.items():
        pr = [x for x in pk if x.ip and x.ip.proto == 17 and x.ip.haslayer(UDP) and 33434 <= x.ip[UDP].dport <= 33534]
        if not pr:
            continue
        t0, t1 = pr[0].ts, pr[-1].ts
        src, dest = pr[0].ip.src, pr[0].ip.dst
        frames = [x.no for x in pr]
        hopmap, hopno, unreach, unreach_no = {}, {}, [], None
        for x in pk:
            if not (is_icmp(x) and x.ip[ICMP].type in (3, 11) and t0 - 1 <= x.ts <= t1 + 5):
                continue
            try:
                inner = IP(bytes(x.ip[ICMP].payload))
            except Exception:
                continue
            if inner.proto != 17 or not inner.haslayer(UDP) or not (33434 <= inner[UDP].dport <= 33534):
                continue
            hop = (inner[UDP].dport - 33434) // 3 + 1
            frames.append(x.no)
            if x.ip[ICMP].type == 11:
                hopmap.setdefault(hop, x.ip.src); hopno.setdefault(hop, x.no)
            elif x.ip.src == dest:
                unreach.append(hop)
                unreach_no = unreach_no or x.no
        # traceroute 가 홉 이름을 알아내려고 보낸 역방향 DNS(PTR) 질의 = 응답한 홉 주소 (홉 순서대로)
        rdns, dns_srv = [], None
        for x in pk:
            if x.ip and _isdns(x.ip) and x.ip.haslayer(DNS) and x.ip[DNS].qr == 0 and t0 - 1 <= x.ts <= t1 + 45:
                q = _q(x.ip[DNS])
                if q is None or q.qtype != 12:
                    continue
                a = ".".join(reversed(_txt(q.qname).replace(".in-addr.arpa", "").split(".")))
                dns_srv = dns_srv or x.ip.dst
                frames.append(x.no)
                if a not in rdns:
                    rdns.append(a)
        out.append(dict(file=n, src=src, dst=dest, hopmap=hopmap, hopno=hopno,
                        dest_hop=min(unreach) if unreach else None, unreach_no=unreach_no,
                        rdns=rdns, dns_server=dns_srv, nos=nos(frames)))
    return out


def find_http(caps):
    """HTTP 요청(GET/POST ...)과 응답 상태를 찾는다 (포트 상관없이 내용으로 판단)"""
    out = []
    for n, pk in caps.items():
        reqs, server, agent = [], "", ""
        for x in pk:
            if not is_tcp(x):
                continue
            d = payload(x.ip)
            if d.startswith((b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ")):
                ls = d.decode(errors="ignore").split("\r\n")
                host = next((l.split(":", 1)[1].strip() for l in ls if l.lower().startswith("host:")), "")
                agent = agent or next((l.split(":", 1)[1].strip() for l in ls if l.lower().startswith("user-agent:")), "")
                reqs.append(dict(no=x.no, line=ls[0], host=host, port=x.ip[TCP].dport,
                                 key=(x.ip.src, x.ip[TCP].sport), status=""))
            elif d.startswith(b"HTTP/1."):
                ls = d.decode(errors="ignore").split("\r\n")
                server = server or next((l.split(":", 1)[1].strip() for l in ls if l.lower().startswith("server:")), "")
                r = next((q for q in reqs if q["key"] == (x.ip.dst, x.ip[TCP].dport) and not q["status"]), None)
                if r:
                    r["status"] = ls[0].split(" ", 1)[1] if " " in ls[0] else ls[0]
        if reqs:
            out.append(dict(file=n, requests=reqs, server=server, agent=agent))
    return out


def find_cdp(caps):
    """CDP(Cisco 장비가 이웃 장비에게 자기 이름/기종/인터페이스/IP 를 알리는 패킷) 해석.
       반환: {IP: {device, port, platform, file, no}}"""
    found = {}
    for n, pk in caps.items():
        for x in pk:
            if x.l2 != 0x2000 or len(x.l2data) < 4:
                continue
            b, off, info = x.l2data, 4, {"file": n, "no": x.no}
            while off + 4 <= len(b):
                ty, ln = struct.unpack(">HH", b[off:off + 4])
                if ln < 4:
                    break
                v = b[off + 4: off + ln]
                if ty == 1:
                    info["device"] = v.decode(errors="ignore")
                elif ty == 3:
                    info["port"] = v.decode(errors="ignore")
                elif ty == 6:
                    info["platform"] = v.decode(errors="ignore")
                elif ty == 2 and len(v) >= 4:                   # 주소 목록
                    cnt, o = struct.unpack(">I", v[:4])[0], 4
                    for _ in range(cnt):
                        if o + 2 > len(v):
                            break
                        pl = v[o + 1]
                        if o + 4 + pl > len(v):
                            break
                        al = struct.unpack(">H", v[o + 2 + pl: o + 4 + pl])[0]
                        addr = v[o + 4 + pl: o + 4 + pl + al]
                        o += 4 + pl + al
                        if al == 4:
                            info.setdefault("ips", []).append(".".join(map(str, addr)))
                off += ln
            for ip in info.get("ips", []):
                found.setdefault(ip, info)
    return found


def _server_port(a, b, pasv):
    for p in (a, b):
        if p in PORTS or p in pasv:
            return p
    return min(a, b)


def port_summary(caps, pasv):
    """pcap 안의 통신을 '프로토콜 + 포트' 별로 센다.
       TCP 는 데이터가 오간 연결만 (데이터 없이 SYN 만 받은 포트는 따로 센다 = 스캔 흔적)"""
    single = len(caps) == 1
    tcp = defaultdict(lambda: [set(), [], set()])             # 서버포트 -> [연결, No., 파일]
    udp, icmp, oth, l2 = (defaultdict(lambda: [[], set()]) for _ in range(4))
    syn_ports, data_ports = set(), set()
    for n, pk in caps.items():
        for x in pk:
            i = x.ip
            if i is None:
                if x.l2 is not None:
                    l2[x.l2][0].append(x.no); l2[x.l2][1].add(n)
                continue
            if is_tcp(x):
                t = i[TCP]
                if t.flags & 0x17 == SYN:
                    syn_ports.add(t.dport)
                if not payload(i):
                    continue
                sp = _server_port(t.sport, t.dport, pasv)
                cli = (i.dst, t.dport) if sp == t.sport else (i.src, t.sport)
                tcp[sp][0].add((n,) + cli); tcp[sp][1].append(x.no); tcp[sp][2].add(n)
                data_ports.add(sp)
            elif i.proto == 17 and i.haslayer(UDP):
                u = i[UDP]
                k = 53 if 53 in (u.sport, u.dport) else (
                    "traceroute" if 33434 <= u.dport <= 33534 else _server_port(u.sport, u.dport, ()))
                udp[k][0].append(x.no); udp[k][1].add(n)
            elif is_icmp(x):
                icmp[i[ICMP].type][0].append(x.no); icmp[i[ICMP].type][1].add(n)
            else:
                oth[i.proto][0].append(x.no); oth[i.proto][1].add(n)
    where = lambda fr, fs: nos(fr) if single else ", ".join(sorted(fs, key=natkey))
    rows = []
    for p in sorted(tcp):
        if p in PORTS:
            name, desc = PORTS[p]
        elif p in pasv:
            name, desc = "ftp-data", "FTP 데이터 연결 (PASV 로 정한 포트)"
        else:
            name, desc = "unknown", ""
        rows.append((f"TCP {p}", name, len(tcp[p][0]), where(tcp[p][1], tcp[p][2]), desc))
    for k in sorted(udp, key=lambda k: (k == "traceroute", k if isinstance(k, int) else 0)):
        if k == "traceroute":
            rows.append(("UDP 33434~", "traceroute", len(udp[k][0]), where(*udp[k]), "traceroute 프로브 (TTL 1,2,3... 로 보냄)"))
        else:
            name, desc = PORTS.get(k, ("unknown", ""))
            rows.append((f"UDP {k}", name, len(udp[k][0]), where(*udp[k]), desc))
    for ty in sorted(icmp):
        rows.append((f"ICMP type {ty}", "icmp", len(icmp[ty][0]), where(*icmp[ty]), ICMP_NAMES.get(ty, "")))
    for pr in sorted(oth):
        rows.append((f"IP proto {pr}", IP_PROTOS.get(pr, "?").lower(), len(oth[pr][0]), where(*oth[pr]), IP_PROTOS.get(pr, "")))
    for t in sorted(l2):
        rows.append(("L2 0x%04X" % t, "non-ip", len(l2[t][0]), where(*l2[t]), L2_NAMES.get(t, "")))
    return rows, syn_ports - data_ports


# ═══════════════════════════ 5. 네트워크 구성 복원 ═══════════════════════════
def locate_captures(caps, client, server, n_routers):
    """서버 -> 클라이언트 패킷의 TTL 로 '어느 링크에서 캡처했는지' 계산.
       서버 초기 TTL 64, 라우터를 k개 지났으면 TTL = 64 - k  ->  링크 번호 = n_routers - k
       (링크 0 = PC-R1, 링크 i = Ri-R(i+1), 링크 n = Rn-서버).  반환: {링크: [파일 이름]}"""
    by = defaultdict(list)
    for n, pk in caps.items():
        ttls = Counter(x.ip.ttl for x in pk if x.ip and x.ip.src == server and x.ip.dst == client)
        for ttl, c in ttls.items():
            if c < 2:
                continue
            init = 64 if ttl <= 64 else 128 if ttl <= 128 else 255
            link = n_routers - (init - ttl)
            if 0 <= link <= n_routers and n not in by[link]:
                by[link].append(n)
    return by


def fill_hops(hopmap, rdns, dst, n, client):
    """홉 1~n 의 라우터 주소 정리: ICMP Time Exceeded 로 확인된 홉 -> 남은 자리는 역방향 DNS 조회 순서로 채움
       -> 그래도 모르면 임의 값(첫 홉은 PC 대역의 .254)"""
    hops = [hopmap.get(i + 1) for i in range(n)]
    extra = [a for a in rdns if a != dst and a not in hops]
    for i in range(n):
        if hops[i] is None and extra:
            hops[i] = extra.pop(0)
    guessed = [i for i in range(n) if hops[i] is None]
    for i in guessed:
        hops[i] = (str(ipaddress.ip_network(client + "/24", strict=False).network_address + 254) if i == 0
                   else "172.16.%d.2" % i)
    return hops + [dst], guessed


def short_if(name):
    """Serial1/0 -> s1/0,  FastEthernet0/0 -> f0/0"""
    m = re.match(r"([A-Za-z]+)\s*([\d/.:]+)", name or "")
    if not m:
        return name
    pre = {"serial": "s", "fastethernet": "f", "gigabitethernet": "g", "ethernet": "e"}.get(m.group(1).lower(), m.group(1))
    return pre + m.group(2)


def build_topology(client, server, hops, cdp):
    """홉 주소(라우터 N대 + 서버)로 라우터별 인터페이스를 구성.
       hops[0] = R1 의 PC쪽 주소,  hops[i] = R(i+1) 의 이전 라우터쪽 주소 (traceroute 는 들어온 인터페이스로 응답)
       시리얼 링크는 /30 으로 가정 -> 반대편 주소는 같은 /30 의 나머지 주소.
       CDP 에 같은 IP 가 있으면 그 장비 이름 / 인터페이스 이름을 그대로 사용."""
    n = len(hops) - 1

    def p30(ip):
        a = int(ipaddress.ip_address(ip)); base = a & ~3
        peer = base + 2 if a - base == 1 else (base + 1 if a - base == 2 else a + 1)
        return str(ipaddress.ip_address(base)), str(ipaddress.ip_address(peer))

    cli_net = ipaddress.ip_network(hops[0] + "/24", strict=False)
    srv_net = ipaddress.ip_network(server + "/24", strict=False)
    srv_gw = str(srv_net.network_address + 254)
    routers = []
    for i in range(n):
        ifs = []
        if i == 0:
            ifs.append(dict(name="f0/0", ip=hops[0], plen=24, net=str(cli_net.network_address), lan=True))
        else:
            ifs.append(dict(name="s1/1", ip=hops[i], plen=30, net=p30(hops[i])[0], lan=False))
        if i < n - 1:
            ifs.append(dict(name="s1/0", ip=p30(hops[i + 1])[1], plen=30, net=p30(hops[i + 1])[0], lan=False))
        else:
            ifs.append(dict(name="f0/1" if n == 1 else "f0/0", ip=srv_gw, plen=24,
                            net=str(srv_net.network_address), lan=True))
        routers.append(dict(name=f"R{i+1}", ifs=ifs, platform=""))
    for r in routers:                                       # CDP 로 확인된 이름/인터페이스 반영
        for x in r["ifs"]:
            c = cdp.get(x["ip"])
            if c:
                x["cdp"] = True
                if c.get("port"):
                    x["name"] = short_if(c["port"])
                if c.get("device"):
                    r["name"] = c["device"]
                r["platform"] = c.get("platform", r["platform"])
    for i, r in enumerate(routers):                         # 연결 상대 이름
        r["ifs"][0]["to"] = "PC" if i == 0 else routers[i - 1]["name"]
        r["ifs"][-1]["to"] = "Server" if i == n - 1 else routers[i + 1]["name"]
    links = [f"LAN {cli_net.network_address}/24"] + [f"serial {p30(hops[i])[0]}/30" for i in range(1, n)] \
        + [f"LAN {srv_net.network_address}/24"]
    return dict(n=n, routers=routers, links=links, srv_gw=srv_gw)


def draw_ascii(client, server, topo, dns_box, by):
    def cap(l):
        fs = sorted(by.get(l, []), key=natkey)
        return "   <- 캡처: " + ", ".join(fs) if fs else ""
    L = ["", f"  [PC {client}]", "      |", f"      |  {topo['links'][0]}{cap(0)}", "      |"]
    for i, r in enumerate(topo["routers"]):
        L.append(f"  [{r['name']}]  " + "  /  ".join(f"{x['name']}={x['ip']}{'*' if x.get('cdp') else ''}" for x in r["ifs"]))
        L += ["      |", f"      |  {topo['links'][i+1]}{cap(i+1)}", "      |"]
    L.append(f"  [Server {server}]" + (f"    [DNS {dns_box}]" if dns_box else ""))
    return "\n".join(L)


def draw_png(path, client, server, topo, dns_box, by):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        from matplotlib.patches import FancyBboxPatch
    except ImportError:
        return False
    n = topo["n"]; step = 3.6; w = 2.0
    W = 0.4 + (n + 1) * step + 3.6
    fig, ax = plt.subplots(figsize=(W, 5.2)); ax.axis("off"); ax.set_xlim(0, W); ax.set_ylim(0, 5.2)

    def box(x, y, bw, h, t, c):
        ax.add_patch(FancyBboxPatch((x, y), bw, h, boxstyle="round,pad=0.05", fc=c, ec="black", lw=1.5))
        ax.text(x + bw / 2, y + h / 2, t, ha="center", va="center", fontsize=9, fontweight="bold")

    xs = [0.2 + i * step for i in range(n + 1)]
    box(xs[0], 2.1, w, 1.0, f"Client\n{client}", "#cfe8ff")
    for i, r in enumerate(topo["routers"]):
        box(xs[i + 1], 2.1, w, 1.0, f"Router {r['name']}\n" +
            "\n".join(f"{x['name']} {x['ip']}{'*' if x.get('cdp') else ''}" for x in r["ifs"]), "#ffe6a8")

    def cap(l):
        fs = sorted((f.rsplit(".", 1)[0] for f in by.get(l, [])), key=natkey)
        return ("capture: " + ", ".join(fs)) if fs else ""

    vx = xs[-1] + w + 1.6
    for l in range(n + 1):
        a_ = xs[l] + w; b_ = xs[l + 1] if l < n else vx
        ax.plot([a_, b_], [2.6, 2.6], "k-", lw=2)
        ax.text((a_ + b_) / 2, 2.8, topo["links"][l].replace(" ", "\n", 1), ha="center", fontsize=8)
        if cap(l):
            ax.text((a_ + b_) / 2, 1.5, cap(l), ha="center", fontsize=8, color="crimson")
    if dns_box:
        box(vx + 0.4, 3.0, 2.3, 1.0, f"Server\n{server}", "#c9f2c7")
        box(vx + 0.4, 1.2, 2.3, 1.0, f"DNS\n{dns_box}", "#eeeeee")
        ax.plot([vx, vx], [1.7, 3.5], "k-", lw=2)
        ax.plot([vx, vx + 0.4], [3.5, 3.5], "k-", lw=2); ax.plot([vx, vx + 0.4], [1.7, 1.7], "k-", lw=2)
    else:
        box(vx + 0.4, 2.1, 2.3, 1.0, f"Server\n{server}", "#c9f2c7")
        ax.plot([vx, vx + 0.4], [2.6, 2.6], "k-", lw=2)
    ax.text(W / 2, 4.8, "Exam network (reconstructed from pcap)", ha="center", fontsize=13, fontweight="bold")
    ax.text(W / 2, 0.4, "red = link where the capture was taken   |   * = interface/IP confirmed by CDP packets",
            ha="center", fontsize=8)
    fig.savefig(path, dpi=150, bbox_inches="tight")
    return True


def gns3_config(client, server, topo, guessed, dns=None):
    """pcap 에서 복원한 구성으로 GNS3(Cisco IOS) 설정 만들기
       [A] 인터페이스 + DHCP(R1, PC 대역)   [B] 정적 라우팅   [C] 동적 라우팅(OSPF)"""
    rs, n = topo["routers"], topo["n"]
    mask = lambda p: str(ipaddress.ip_network(f"0.0.0.0/{p}").netmask)
    wild = lambda p: str(ipaddress.ip_network(f"0.0.0.0/{p}").hostmask)
    nets = [rs[0]["ifs"][0]] + [rs[i]["ifs"][0] for i in range(1, n)] + [rs[-1]["ifs"][-1]]   # 네트워크 0..n (왼쪽부터)
    gw = rs[0]["ifs"][0]["ip"]
    cnet = ipaddress.ip_network(f"{gw}/{rs[0]['ifs'][0]['plen']}", strict=False)
    out = []
    plats = sorted({r["platform"] for r in rs if r["platform"]})
    if plats:
        hint = "  ->  GNS3 c7200 템플릿 (slot 1 에 시리얼 모듈 PA-4T+)" if any("72" in p for p in plats) else ""
        out.append(f"  라우터 기종(CDP): {', '.join(plats)}{hint}")
    cab = [f"PC e0 <-> {rs[0]['name']} {rs[0]['ifs'][0]['name']}"]
    cab += [f"{r['name']} {r['ifs'][-1]['name']} <-> {rs[i + 1]['name']} {rs[i + 1]['ifs'][0]['name']}" for i, r in enumerate(rs[:-1])]
    cab += [f"{rs[-1]['name']} {rs[-1]['ifs'][-1]['name']} <-> Server e0"]
    out.append("  [케이블] " + ",  ".join(cab))

    out.append("\n  ---------- [A] 인터페이스 + DHCP  (먼저, 공통) ----------")
    for i, r in enumerate(rs):
        d = [f"  [{r['name']}]  " + ", ".join(f"{x['name']}->{x['to']}" for x in r["ifs"]),
             "enable", "configure terminal", f"hostname {r['name']}"]
        for x in r["ifs"]:
            d += [f"interface {x['name']}", f" ip address {x['ip']} {mask(x['plen'])}", " no shutdown", " exit"]
        if i == 0:                                          # PC 대역 DHCP (R1)
            c = ipaddress.ip_address(client)
            if c in cnet and int(c) - int(cnet.network_address) > 1:     # pcap 과 같은 PC 주소를 받도록 앞 주소 제외
                d.append(f"ip dhcp excluded-address {cnet.network_address + 1} {c - 1}")
            d += [f"ip dhcp excluded-address {gw}", "ip dhcp pool LAN1",
                  f" network {cnet.network_address} {cnet.netmask}", f" default-router {gw}"]
            d += ([f" dns-server {dns}"] if dns else []) + [" exit"]
        out.append("\n".join(d))

    out.append("\n  ---------- [B] 정적 라우팅  (A 다음, configure terminal 상태에서) ----------")
    out.append("  규칙: ip route [직접 연결 안 된 네트워크] [마스크] [다음 라우터 주소]")
    for i, r in enumerate(rs):
        d = [f"  [{r['name']}]"]
        for j, x in enumerate(nets):
            if j in (i, i + 1):                             # 자기에게 붙어 있는 네트워크는 필요 없음
                continue
            nh = rs[i - 1]["ifs"][-1]["ip"] if j < i else rs[i + 1]["ifs"][0]["ip"]
            d.append(f"ip route {x['net']} {mask(x['plen'])} {nh}")
        if len(d) == 1:
            d.append("(직접 연결된 네트워크뿐이라 필요 없음)")
        out.append("\n".join(d))

    out.append("\n  ---------- [C] 동적 라우팅 OSPF  (B 대신 사용) ----------")
    out.append("  규칙: network [자기에게 붙어 있는 네트워크] [와일드카드 = 마스크 뒤집기] area 0")
    for i, r in enumerate(rs):
        d = [f"  [{r['name']}]", "router ospf 1", f" router-id {i+1}.{i+1}.{i+1}.{i+1}"]
        d += [f" network {x['net']} {wild(x['plen'])} area 0" for x in r["ifs"]]
        d += [f" passive-interface {x['name']}" for x in r["ifs"] if x["lan"]]
        d.append(" exit")
        out.append("\n".join(d))

    out.append("\n  저장: 각 라우터에서  end  ->  write memory")
    out.append("  ※ B 와 C 를 둘 다 넣으면 정적 경로(S)가 우선이라 OSPF 경로(O)가 안 보임."
               "  C 를 확인할 땐 B 명령 앞에 no 를 붙여 지우기")
    out.append(f"\n  [호스트]\n  PC     : DHCP (R1 이 {client} 을 주도록 앞 주소를 제외해 둠)   또는 고정 {client}/{cnet.prefixlen}, 게이트웨이 {gw}\n"
               f"  Server : {server}/24, 게이트웨이 {topo['srv_gw']}" + (f", DNS {dns}" if dns else ""))
    out.append("  [확인]  show ip interface brief (up/up),  show ip route (정적 S / OSPF O),"
               "  show ip ospf neighbor (FULL),  show ip dhcp binding (R1)")
    out.append(f"          PC 에서 traceroute {server}  ->  " + " -> ".join([r["ifs"][0]["ip"] for r in rs] + [server]))
    if guessed:
        out.append(f"  ※ traceroute 에서 안 보인 홉 R{', R'.join(str(i+1) for i in guessed)} 의 주소는 임의 값입니다. 시험 기준에 맞게 수정하세요.")
    return "\n".join(out)


# ═══════════════════════════ 6. 메인: 정답 출력 ═══════════════════════════
def main():
    try:
        sys.stdout.reconfigure(errors="replace")             # 윈도우 콘솔에서 특수문자 때문에 멈추지 않게
    except Exception:
        pass
    target = sys.argv[1] if len(sys.argv) > 1 else "."
    if os.path.isfile(target):                               # pcap 파일 하나를 직접 지정
        files, folder = [target], (os.path.dirname(target) or ".")
    else:                                                    # 폴더 안의 pcap / pcapng 전부
        folder = target
        files = sorted(glob.glob(os.path.join(folder, "*.pcap")) + glob.glob(os.path.join(folder, "*.pcapng")),
                       key=lambda f: natkey(os.path.basename(f)))
    if not files:
        sys.exit("pcap 파일을 찾지 못했습니다: " + target)
    caps = {}
    for f in files:
        try:
            caps[os.path.basename(f)] = read_pcap(f)
        except Exception as e:
            print(f"읽기 실패: {f}  ({e})")
    if not caps:
        sys.exit("읽을 수 있는 pcap 이 없습니다.")
    for pk in caps.values():
        pk.sort(key=lambda x: x.ts)                          # 시간 순서로 분석 (No. 는 원래 번호 그대로)
    single = len(caps) == 1
    where = lambda r, s: s if single else f"파일 {r['file']} {s}"

    # ── 먼저 전부 찾기 ──
    ping, ns, ftp = find_ping(caps), find_nslookup(caps), find_ftp(caps)
    hydra, ssh = find_hydra_and_ssh(caps)
    nm, tr, http, cdp = find_nmap(caps), find_traceroute(caps), find_http(caps), find_cdp(caps)
    pasv = {p for r in ftp for p in r["pasv"]}

    lines = []
    P = lambda s="": (print(s), lines.append(s))

    def H(num, title, proto, wfilter=""):
        P(f"\n[{num}] {title}  -  {proto}")
        if wfilter:
            P(f"     Wireshark 필터: {wfilter}")

    P("=" * 76)
    P(f" 분석 대상: {', '.join(caps)}   (패킷 {sum(len(v) for v in caps.values())}개)")
    P(" No. = Wireshark 의 No.(패킷 번호)")
    P("=" * 76)

    # [0] 포트 요약
    H(0, "이 pcap 에 들어 있는 프로토콜 / 포트", "어떤 통신이 몇 번 포트로 오갔는지 (개수: TCP 는 연결 수, 나머지는 패킷 수)")
    rows, scan_like = port_summary(caps, pasv)
    P(f"  {'구분':<12} {'서비스':<12} {'개수':>5}   {'위치':<20} 설명")
    for a, b, c, d, e in rows:
        P(f"  {a:<14} {b:<14} {c:>5}   {d:<22} {e}")
    if len(scan_like) >= SCAN_MIN_PORTS:
        P(f"  + 데이터 없이 SYN 만 받은 TCP 포트 {len(scan_like)}개 -> 포트 스캔 흔적 ([5] nmap 참고)")

    # [1] ping
    H(1, "ping", "ICMP Echo Request(type 8) -> Echo Reply(type 0)   ※ 포트 번호 없음", "icmp.type == 8 || icmp.type == 0")
    for r in ping:
        P(f"  {where(r, r['nos'])}: 출발지 {r['src']} -> 목적지 {r['dst']}   (요청 {r['req']}개 / 응답 {r['rep']}개)")
        if r["rep"] == 0:
            P("     -> 응답(Echo Reply)이 하나도 없음: 서버가 ping 을 막아 둔 상태일 수 있음")
            P("        (예: 서버에서 sysctl -w net.ipv4.icmp_echo_ignore_all=1)")
    dup = defaultdict(list)
    for r in ping:
        dup[(r["src"], r["dst"], r["key"])].append(r["file"])
    for fs in dup.values():
        if len(fs) > 1:
            P(f"  ※ {', '.join(fs)} 는 같은 ping 을 서로 다른 링크에서 캡처한 것 ([9] 참고)")
    if not ping:
        P("  (찾지 못함)")

    # [2] nslookup
    H(2, "nslookup", "DNS 질의/응답  -  UDP 53", "dns")
    for r in ns:
        P(f"  {where(r, r['nos'])}: {r['client']} -> DNS 서버 {r['server']}   조회 도메인 = {', '.join(r['domains'])}"
          f"  ({' / '.join(r['qtypes'])} 질의)")
        for name, ip in r["answers"]:
            P(f"     응답: {name} -> {ip}")
    if not ns:
        P("  (찾지 못함)")

    # [3] ftp
    H(3, "ftp", "TCP 21 = 명령/로그인,  파일 내용 = 데이터 연결 (PASV 포트 또는 액티브 TCP 20)", "ftp || ftp-data")
    for r in ftp:
        P(f"  {where(r, r['nos'])}: {r['client']} -> {r['server']}:21   {r['banner']}")
        for L in r["logins"]:
            res = "성공 (230)" if L["ok"] else ("실패 (530)" if L["ok"] is False else "결과 안 보임")
            P(f"     로그인 No. {L['no']}: 아이디 {L['user']} / 비밀번호 {L['pw']}  -> {res}")
        for f in r["files"]:
            dp = (f"PASV 데이터 포트 TCP {f['dport']}" if f["dport"] and f["dport"] > 0 else
                  "액티브 모드 (서버 TCP 20)" if f["dport"] else "데이터 포트 모름")
            sz = len(f["data"]) if f["data"] else f["size"]
            size = "" if sz is None else (", 0바이트 = 빈 파일" if sz == 0 else f", {sz}바이트")
            P(f"     {f['kind']} No. {f['no']}: {f['name']}   ({dp}{size})")
            pv = _preview(f["data"])
            if pv:
                for ln in pv.splitlines()[:5]:
                    P(f"        내용 | {ln}")
        ok = [L for L in r["logins"] if L["ok"]]
        if ok:
            dl = ", ".join(f["name"] for f in r["files"] if f["kind"] == "다운로드") or "-"
            P(f"  -> 아이디 {ok[-1]['user']} / 비밀번호 {ok[-1]['pw']} / 다운로드 파일 {dl}")
    if not ftp:
        P("  (찾지 못함)")

    # [4] hydra
    H(4, "hydra", "SSH(TCP 22) 로그인 무차별 대입 - 비밀번호를 바꿔 가며 계속 접속", 'ssh.protocol contains "libssh"')
    for r in hydra:
        fl = r["flows"]
        ok = [f for f in fl if f["kind"] == "성공"]
        bad = [f for f in fl if f["kind"] == "실패"]
        pr = [f for f in fl if f["kind"] == "probe"]
        frames = [no for f in fl for no in f["frames"]]
        avg = sum(f["delay"] for f in bad) / max(len(bad), 1)
        P(f"  {where(r, nos(frames))}: {r['attacker']} -> {r['victim']}:22   SSH 로그인 무차별 대입(Brute-force / 사전 대입) 공격")
        P(f"     근거: 클라이언트 배너가 '{r['cbanner']}' (hydra 는 libssh 사용),")
        P(f"           TCP 접속 {len(fl)}개 (접속 확인 {len(pr)} + 로그인 시도 {len(ok) + len(bad)})가 거의 동시에 발생")
        P(f"     결과: 실패 {len(bad)}회 (서버가 약 {avg:.1f}초 지연 후 {bad[0]['last_s2c'] if bad else '-'}바이트 응답), 성공 {len(ok)}회")
        for f in ok:
            P(f"     성공한 접속: {nos(f['frames'])}  (클라이언트 포트 {f['port']}, 지연 없이 {f['last_s2c']}바이트 응답 후 종료)"
              f"   Wireshark: tcp.port == {f['port']}")
        P(f"  -> 공격 {'성공' if ok else '실패'}   (SSH 는 암호화되어 성공한 아이디/비밀번호는 패킷에서 볼 수 없음)")
    if not hydra:
        P("  (찾지 못함)")

    # [5] nmap
    H(5, "nmap", "포트 스캔: 여러 포트에 SYN -> SYN/ACK 오면 open(열림), RST 오면 closed(닫힘)",
      "tcp.flags.syn == 1 && tcp.flags.ack == 0")
    for r in nm:
        nm_name = f" ({r['name']})" if r["name"] else ""
        P(f"  {where(r, r['nos'])}: {r['scanner']} -> {r['target']}{nm_name}   TCP 포트 {len(r['ports'])}개 스캔 ({r['secs']:.1f}초)")
        P(f"     근거: 짧은 시간에 서로 다른 포트 {len(r['ports'])}개로 SYN 을 보내고 데이터는 주고받지 않음")
        show = r["ports"] if len(r["ports"]) <= 30 else sorted(r["open"] + (r["filtered"] if len(r["filtered"]) <= 20 else []))
        P("     PORT        STATE      SERVICE")
        for p in show:
            st = "open" if p in r["open"] else ("closed" if p in r["closed"] else "filtered")
            P(f"     {str(p) + '/tcp':<11} {st:<10} {svc(p)}")
        if len(r["ports"]) > 30:
            hid = [f"closed {len(r['closed'])}개"] + ([f"filtered {len(r['filtered'])}개"] if len(r["filtered"]) > 20 else [])
            P(f"     (표시 안 함: {', '.join(hid)})")
        P(f"  -> 열린 포트 {len(r['open'])}개: " + (", ".join(f"{p}({svc(p)})" for p in r["open"]) or "없음"))
    if not nm:
        P("  (찾지 못함)")

    # [6] traceroute  (+ [9] 에 쓸 구성 계산)
    H(6, "traceroute", "UDP 33434번부터 TTL 1,2,3... -> 라우터는 ICMP type 11, 목적지는 ICMP type 3 으로 응답",
      "(udp.dstport >= 33434 && udp.dstport <= 33534) || icmp.type == 11 || icmp.type == 3")
    best = max(tr, key=lambda r: (len(r["rdns"]), len(r["hopmap"]), r["dest_hop"] is not None)) if tr else None
    topo, hops, guessed, n_r, same = None, [], [], 0, []
    if best:
        same = [r for r in tr if r["src"] == best["src"] and r["dst"] == best["dst"]]
        for r in tr:
            P(f"  {where(r, r['nos'])}: {r['src']} -> {r['dst']}")
        hopmap, hopsrc = {}, {}
        for r in same:
            for h, ip in r["hopmap"].items():
                if h not in hopmap:
                    hopmap[h] = ip; hopsrc[h] = where(r, f"No. {r['hopno'][h]}")
        dest_hop = next((r["dest_hop"] for r in [best] + same if r["dest_hop"]), None)
        unreach = next((where(r, f"No. {r['unreach_no']}") for r in [best] + same if r["unreach_no"]), "")
        rdns = best["rdns"] or next((r["rdns"] for r in same if r["rdns"]), [])
        if dest_hop:
            n_r = dest_hop - 1
        else:
            n_r = max(max(hopmap) if hopmap else 0, len([a for a in rdns if a != best["dst"]]))
        if n_r >= 1:
            hops, guessed = fill_hops(hopmap, rdns, best["dst"], n_r, best["src"])
            topo = build_topology(best["src"], best["dst"], hops, cdp)
            for i in range(n_r):
                how = (f"ICMP Time Exceeded {hopsrc[i + 1]}" if i + 1 in hopsrc else
                       "임의 값 (패킷에 안 보임)" if i in guessed else
                       "역방향 DNS 조회로 확인 - 응답은 캡처 지점 앞이라 안 보임")
                P(f"     {i + 1}홉  {hops[i]:<16} {topo['routers'][i]['name']:<4} ({how})")
            P(f"     {n_r + 1}홉  {best['dst']:<16} 목적지 " + (f"(ICMP Port Unreachable {unreach})" if unreach else ""))
            P(f"  -> 라우터 {n_r}개")
    else:
        P("  (찾지 못함)")

    # [7] http
    H(7, "http", "웹 요청/응답  -  TCP 80", "http")
    for r in http:
        for q in r["requests"]:
            port = "" if q["port"] == 80 else f"  (TCP {q['port']})"
            st = f"  -> {q['status']}" if q["status"] else ""
            P(f"  {where(r, 'No. %d' % q['no'])}: {q['line']}   Host: {q['host']}{port}{st}")
        if r["server"]:
            P(f"     웹 서버 프로그램: {r['server']}")
        if r["agent"]:
            P(f"     브라우저: {r['agent']}")
    if not http:
        P("  (찾지 못함)")

    # [8] ssh
    H(8, "ssh", "원격 접속(암호화)  -  TCP 22", "ssh")
    for r in ssh:
        groups = defaultdict(list)
        for f in r["flows"]:
            groups[(f["cip"], f["cbanner"], f["sip"], f["sbanner"])].append(f)
        for (cip, cb, sip, sb), fl in groups.items():
            P(f"  {where(r, nos([no for f in fl for no in f['frames']]))}: {cip} -> {sip}:22   (접속 {len(fl)}개)")
            P(f"     클라이언트: {cb}")
            P(f"     서버      : {sb}")
    if ssh:
        P("     ※ SSH 는 암호화되어 아이디/비밀번호/명령 내용은 패킷에서 볼 수 없음")
    else:
        P("  (찾지 못함)")
    if hydra:
        P("  (참고: libssh 로 접속한 hydra 공격 패킷은 [4] 에서 따로 분류)")

    # [9] 네트워크 구성
    H(9, "네트워크 구성", "traceroute 홉 + CDP(라우터 정보) + TTL(캡처 위치)", "cdp")
    if cdp:
        P("  CDP 로 확인된 라우터 정보 (Cisco 장비가 이웃에게 자기 이름/인터페이스/IP 를 알리는 패킷)")
        for ip, c in sorted(cdp.items(), key=lambda kv: (kv[1].get("device", ""), kv[1].get("port", ""))):
            P(f"    {c.get('device', '?'):<6} {c.get('port', '?'):<12} {ip:<16} {c.get('platform', '')}   ({where(c, 'No. %d' % c['no'])})")
    png = None
    if topo:
        client, server = best["src"], best["dst"]
        dns_srv = best["dns_server"]
        dns_box = dns_png = ""
        if dns_srv and dns_srv != server:
            replied = any(x.ip and x.ip.src == dns_srv and _isdns(x.ip) for pk in caps.values() for x in pk)
            dns_box = dns_srv + ("" if replied else " (응답 없음)")
            dns_png = dns_srv + ("" if replied else " (no reply)")      # 그림에는 영어 (윈도우 글꼴에서 한글 깨짐 방지)
        by = locate_captures(caps, client, server, n_r)
        P(draw_ascii(client, server, topo, dns_box, by))
        P("\n  * = CDP 패킷으로 확인된 인터페이스 이름과 IP")
        guess = []
        r1 = topo["routers"][0]["ifs"][0]
        if not r1.get("cdp"):
            guess.append(f"{topo['routers'][0]['name']} {r1['name']} {r1['ip']} " +
                         ("(traceroute 역방향 DNS 로 확인, 인터페이스 이름은 추정)" if 0 not in guessed else "(추정)"))
        last = topo["routers"][-1]["ifs"][-1]
        if not last.get("cdp"):
            guess.append(f"{topo['routers'][-1]['name']} {last['name']} {last['ip']} (서버 게이트웨이, 추정)")
        guess.append("서브넷 마스크 /24(LAN), /30(시리얼) (추정)")
        P("  - 추정한 값: " + "; ".join(guess))
        P("  - 캡처 위치: 서버->클라이언트 패킷의 TTL(64 - 지나온 라우터 수)로 계산")
        dns_ok = Counter(x.ip.src for pk in caps.values() for x in pk           # 실제로 답을 준 DNS 서버
                         if x.ip and _isdns(x.ip) and x.ip.haslayer(DNS) and x.ip[DNS].qr == 1 and x.ip[UDP].sport == 53)
        cfg = gns3_config(client, server, topo, guessed, dns_ok.most_common(1)[0][0] if dns_ok else None)
        P("\n[9-1] GNS3 라우터 설정 (복사해서 각 라우터 콘솔에 붙여넣기)")
        P(cfg)
        cfg_path = os.path.join(folder, "gns3_config.txt")
        with open(cfg_path, "w", encoding="utf-8") as f:
            f.write(cfg + "\n")
        P(f"\n  GNS3 설정 파일 저장: {cfg_path}")
        png = os.path.join(folder, "network_topology.png")
        if draw_png(png, client, server, topo, dns_png, by):
            P(f"\n  구성도 그림 저장: {png}")
        else:
            png = None
    else:
        P("  (traceroute 가 없어서 라우터 구성을 만들 수 없음)")

    # 포트 암기표
    P("\n[참고] 포트 암기표 (nmap 결과의 SERVICE 이름)")
    for p in EXAM_PORTS:
        P(f"  {p:<5} {svc(p):<12} {PORTS[p][1]}")
    P("  그 밖에: " + ", ".join(f"{p} {svc(p)}" for p in (20, 25, 69, 111, 443, 445, 993, 995, 2049, 3306, 3389, 8080)))

    # 정답 요약
    def ans(items):
        return " / ".join(items) if items else "찾지 못함"
    S = ["1. ping       : " + ans([f"{where(r, r['nos'])}  출발지 {r['src']} -> 목적지 {r['dst']}" for r in ping]),
         "2. nslookup   : " + ans([f"{where(r, r['nos'])}  조회 도메인 {', '.join(r['domains'])}" for r in ns])]
    fa = []
    for r in ftp:
        ok = [L for L in r["logins"] if L["ok"]]
        L = ok[-1] if ok else (r["logins"][-1] if r["logins"] else None)
        dl = ", ".join(f["name"] for f in r["files"] if f["kind"] == "다운로드") or "-"
        if L:
            fa.append(f"{where(r, r['nos'])}  아이디 {L['user']} / 비밀번호 {L['pw']} / 다운로드 {dl}")
    S.append("3. ftp        : " + ans(fa))
    S.append("4. hydra      : " + ans([f"{where(r, nos([no for f in r['flows'] for no in f['frames']]))}  SSH(TCP 22) 무차별 대입 공격 -> "
                                     f"{'성공' if any(f['kind'] == '성공' for f in r['flows']) else '실패'}" for r in hydra]))
    S.append("5. nmap       : " + ans([f"{where(r, r['nos'])}  열린 포트 {len(r['open'])}개: "
                                     + ", ".join(f"{p}({svc(p)})" for p in r["open"]) for r in nm]))
    S.append("6. traceroute : " + (ans([f"{where(r, r['nos'])}" for r in same]) + f"  라우터 {n_r}개 ({' -> '.join(hops)})"
                                   if topo else ans([])))
    S.append("7. http       : " + ans([f"{where(r, nos([q['no'] for q in r['requests']]))}  {r['requests'][0]['line']}"
                                     f" (Host: {r['requests'][0]['host']})" for r in http]))
    sa = []
    for r in ssh:
        f0 = r["flows"][0]
        sa.append(f"{where(r, nos([no for f in r['flows'] for no in f['frames']]))}  {f0['cip']} -> {f0['sip']}:22")
    S.append("8. ssh        : " + ans(sa))
    S.append("9. 구성도     : 위 [9] 참고" + (f"  (그림: {png})" if png else ""))
    P("\n" + "=" * 76)
    P(" 정답 요약")
    P("=" * 76)
    for s in S:
        P("  " + s)

    with open(os.path.join(folder, "analysis_result.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


if __name__ == "__main__":
    main()
