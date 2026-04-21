import argparse
import concurrent.futures
import socket

#UDP Payload Probing

NTP_PROBE = b'\x1b' + 47 * b'\0'
# TODO               Id    стандартный запрос  всего один вопрос(счётчик вопросов) точки не ставятся домен бьётся на части и перед каждой частью ставим длину
DNS_PROBE = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06google\x03com\x00\x00\x01\x00\x01'


def scan_tcp(ip, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.0)
    try:
        temp = s.connect_ex((ip, port))
        if temp == 0:
            try:
                banner = s.recv(1024)
                if banner:
                    res = identify_protocol(banner, port)
                    if res: return res
                s.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                response = s.recv(1024)
                if response:
                    res = identify_protocol(response, port)
                    return res if res else f"TCP {port}"

                return f"TCP {port}"
            except (socket.timeout, OSError):
                try:
                    s.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    response = s.recv(1024)
                    res = identify_protocol(response, port)
                    return res if res else f"TCP {port}"
                except:
                    return f"TCP {port}"
        else:
            return None
    except Exception:
        return None
    finally:
        s.close()

def identify_protocol(data, port):
    data_upper = data.upper()
    if b"HTTP" in data_upper:
        return f"TCP {port} HTTP"
    elif b"SMTP" in data_upper or b"220" in data_upper:
        return f"TCP {port} SMTP"
    elif b"+OK" in data_upper:
        return f"TCP {port} POP3"
    elif b"* OK" in data_upper:
        return f"TCP {port} IMAP"

    return None

def scan_udp(ip, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1.5)
    try:
        s.connect((ip, port))
        try:
            s.send(NTP_PROBE)
            data = s.recv(1024)
            if len(data) >= 48 and (data[0] & 0x07) == 4:
                return f"UDP {port} NTP"
        except socket.timeout:
            pass
        try:
            s.send(DNS_PROBE)
            data = s.recv(1024)
            if len(data) > 2 and data[:2] == b'\x12\x34':
                return f"UDP {port} DNS"
        except socket.timeout:
            pass
        return None
    except (ConnectionResetError, ConnectionRefusedError):
        return None
    except Exception:
        return None
    finally:
        s.close()


def run_scanner(target, start_p, count, do_tcp, do_udp):
    with concurrent.futures.ThreadPoolExecutor(max_workers=200) as prorab:
        futures = {}
        end_p = start_p + count
        for port_i in range(start_p, end_p):
            if do_tcp:
                task = prorab.submit(scan_tcp, target, port_i)
                futures[task] = port_i
            if do_udp:
                task = prorab.submit(scan_udp, target, port_i)
                futures[task] = port_i

        for future in concurrent.futures.as_completed(futures):
            try:
                res = future.result()
                if res:
                    print(res)
            except Exception:
                pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('-t', '--tcp', action='store_true')
    parser.add_argument('-u', '--udp', action='store_true')
    parser.add_argument('--start', type=int, default=1)
    parser.add_argument('--count', type=int, default=1000)
    parser.add_argument('our_host')
    args = parser.parse_args()

    if not args.tcp and not args.udp:
        parser.error("ОШИБКА! Вы не указали какие порты надо сканировать")

    end_port = args.start + args.count - 1
    if end_port > 65535:
        parser.error("ОШИБКА! Нельзя отсканировать порты из указанного вами диапазона")

    run_scanner(args.our_host, args.start, args.count, args.tcp, args.udp)


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print("\n!!!Сканирование было остановлено (CTRL + C)")
    except Exception:
        print("Что то пошло не так, возможно, надо запустить с sudo...")


# python3 port_scan.py 1.1.1.1 -t --start 1 --count 1000
# sudo python3 port_scan.py 8.8.8.8 -u --start 1 --count 1000
# IMAP: MAIL: python3 port_scan.py 217.69.139.90 -t --start 1 --count 1000
# POP3: MAIL: python3 port_scan.py 94.100.180.74 -t --start 1 --count 1000
# SMTP: MAIL: python3 port_scan.py 154.18.236.98 -t --start 1 --count 1000
# UDP/ NTP: sudo python3 port_scan.py 216.239.35.0 -u --start 123 --count 1
