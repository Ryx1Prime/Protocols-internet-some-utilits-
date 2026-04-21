import socket
import struct
import select
import sys
import re
import os
import time


def checksum(data):
    #rfc 1071 - computing the internet checksum
    s = 0
    for i in range(0, len(data) - 1, 2):
        s += (data[i] << 8) + data[i + 1]
    if len(data) % 2:
        s += data[-1] << 8
    s = (s >> 16) + (s & 0xffff)
    s += (s >> 16)
    return socket.htons(~s & 0xffff)


def sdelat_paket(pid, seq):
    hdr = struct.pack("BBHHH", 8, 0, 0, pid, seq)
    payload = b"hello"
    hdr = struct.pack("BBHHH", 8, 0, checksum(hdr + payload), pid, seq)
    return hdr + payload


def nash_paket(raw, pid, seq):
    if len(raw) < 28:
        return False
    tip = raw[20]
    if tip == 0:
        got_pid = struct.unpack("H", raw[24:26])[0]
        got_seq = struct.unpack("H", raw[26:28])[0]
        return got_pid == pid and got_seq == seq
    if tip == 11:
        if len(raw) < 56:
            return False
        got_pid = struct.unpack("H", raw[52:54])[0]
        got_seq = struct.unpack("H", raw[54:56])[0]
        return got_pid == pid and got_seq == seq
    return False


def lokalniy(ip):
    #rfc 1918
    if ip.startswith("127.") or ip.startswith("10."):
        return True
    if ip.startswith("192.168.") or ip.startswith("169.254."):
        return True
    parts = ip.split(".")
    if len(parts) == 4 and parts[0] == "172":
        try:
            if 16 <= int(parts[1]) <= 31:
                return True
        except ValueError:
            pass
    return False


def whois(server, query):
    #rfc 3912
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect((server, 43))
        s.send((query + "\r\n").encode())
        otvet = b""
        while True:
            kusok = s.recv(4096)
            if not kusok:
                break
            otvet += kusok
        s.close()
        return otvet.decode(errors="ignore")
    except Exception:
        return ""


def uznat_info(ip):
    tekst = whois("whois.iana.org", ip)
    m = re.search(r"refer:\s*(\S+)", tekst, re.I)
    server = m.group(1) if m else "whois.ripe.net"

    tekst = whois(server, ip)

    ref = re.search(r"ReferralServer:\s*whois://(\S+)", tekst, re.I)
    if ref:
        tmp = whois(ref.group(1), ip)
        if tmp:
            tekst = tmp

    nazvanie = nomer_as = country = None

    m = re.search(r"netname:\s*(.+)", tekst, re.I)
    if m:
        nazvanie = m.group(1).strip()

    for pattern in [r"origin:\s*AS(\d+)", r"OriginAS:\s*AS(\d+)", r"OriginAS:\s*(\d+)"]:
        m = re.search(pattern, tekst, re.I)
        if m:
            nomer_as = m.group(1)
            break

    m = re.search(r"country:\s*([A-Za-z]{2})", tekst, re.I)
    if m:
        country = m.group(1).upper()

    return nazvanie, nomer_as, country


def get_hop(sock, pid, ttl, dest):
    ip = None
    for attempt in range(3):
        seq = ttl * 100 + attempt
        sock.sendto(sdelat_paket(pid, seq), (dest, 0))
        deadline = time.time() + 3 # 1 января 1970 года
        while time.time() < deadline:
            left = deadline - time.time()
            if not left:
                break
            if not select.select([sock], [], [], left)[0]:
                break
            try:
                raw, addr = sock.recvfrom(1024)
            except Exception:
                break
            if nash_paket(raw, pid, seq):
                ip = addr[0]
                break
        if ip:
            break
    return ip


def main():
    if len(sys.argv) != 2:
        print("usage: sudo python3 tracert.py <address>")
        sys.exit(1)

    addr = sys.argv[1]

    try:
        dest = socket.gethostbyname(addr)
    except socket.gaierror:
        print(addr + " is invalid")
        sys.exit(1)

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except PermissionError:
        print("Недостаточно прав. Запустите через sudo.")
        sys.exit(1)

    pid = os.getpid() & 0xFFFF

    for ttl in range(1, 31):
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
        ip = get_hop(sock, pid, ttl, dest)

        if ip is None:
            print(str(ttl) + ". *")
            print()
            sys.stdout.flush()
            continue

        print(str(ttl) + ". " + ip)
        sys.stdout.flush()

        if lokalniy(ip):
            print("local")
        else:
            nazvanie, nomer_as, country = uznat_info(ip)
            stroka = ""
            if nazvanie:
                stroka = nazvanie
            if nomer_as:
                stroka = stroka + ", " + nomer_as if stroka else nomer_as
            if country:
                stroka = stroka + ", " + country if stroka else country
            if stroka:
                print(stroka)

        print()
        sys.stdout.flush()

        if ip == dest:
            break

    sock.close()


if __name__ == "__main__":
    main()