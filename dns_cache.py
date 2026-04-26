import argparse
import struct
import socket
import time
import threading

def type_to_str(query_type):
    mapping = {1: 'A', 2: 'NS', 5: 'CNAME', 12: 'PTR', 15: 'MX', 28: 'AAAA'}
    return mapping.get(query_type, str(query_type))

def decode_name(data, offset):
    parts = []
    curr_offset = offset
    jumped = False
    original_offset = offset
    while True:
        if curr_offset >= len(data): break
        length = data[curr_offset]
        if length == 0:
            if not jumped:
                original_offset = curr_offset + 1
            break
        elif length >= 192:
            if not jumped:
                original_offset = curr_offset + 2
            jumped = True
            pointer = struct.unpack("!H", data[curr_offset:curr_offset+2])[0]
            curr_offset = pointer & 0x3FFF
        else:
            curr_offset += 1
            parts.append(data[curr_offset : curr_offset + length].decode('utf-8', errors='ignore'))
            curr_offset += length
            if not jumped:
                original_offset = curr_offset
    return ".".join(parts), original_offset

def encode_name(domain):
    if not domain:
        return b'\x00'
    res = b''
    for part in domain.split('.'):
        if part:
            res += bytes([len(part)]) + part.encode('utf-8')
    res += b'\x00'
    return res

def our_responce_from_cache(data, curr_offset, cached_answers):
    time_passed = int(time.time() - cached_answers[0]["timestamp"])
    if cached_answers[0]["ttl"] - time_passed <= 0:
        return None
    transaction_id = struct.unpack("!H", data[:2])[0]
    client_flags = struct.unpack("!H", data[2:4])[0]
    flags = client_flags | 0x8000
    questions_count = 1
    answers_count = len(cached_answers)
    header = struct.pack("!HHHHHH", transaction_id, flags, questions_count, answers_count, 0, 0)
    
    question = data[12:curr_offset]
    
    answers_bytes = b""
    for ans in cached_answers:
        new_ttl = ans['ttl'] - int(time.time() - ans['timestamp'])
        
        if ans['type'] in (2, 5, 12):
            rdata_bytes = encode_name(ans['data'])
        elif ans['type'] == 15:
            pref, mx_dom = ans['data']
            rdata_bytes = struct.pack("!H", pref) + encode_name(mx_dom)
        else:
            rdata_bytes = ans['data']
            
        record_header = struct.pack("!HHIH", ans['type'], ans['rclass'], new_ttl, len(rdata_bytes))
        answers_bytes += encode_name(ans['domain']) + record_header + rdata_bytes
    
    return header + question + answers_bytes

def build_servfail_response(data, curr_offset):
    transaction_id = struct.unpack("!H", data[:2])[0]
    client_flags = struct.unpack("!H", data[2:4])[0]
    flags = client_flags | 0x8000 | 0x0002
    questions_count = 1
    header = struct.pack("!HHHHHH", transaction_id, flags, questions_count, 0, 0, 0)
    question = data[12:curr_offset]
    return header + question

def ask_forwarder(data, forwarder_ip, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2)
    try:
        s.sendto(data, (forwarder_ip, port))
        return s.recvfrom(1024)[0]
    except Exception:
        return None
    finally:
        s.close()

def extract_request(data):
    domain, curr_offset = decode_name(data, 12)
    query_type, query_class = struct.unpack("!HH", data[curr_offset : curr_offset + 4])
    return domain, query_type, query_class, curr_offset + 4

def handle_client(data, addr, s, forwarder, f_port, CACHE, ACTIVE_QUERIES):
    domain, query_type, query_class, curr_offset = extract_request(data)
    req_key = (domain, query_type, query_class)
    
    transaction_id = struct.unpack("!H", data[:2])[0]
    query_id = (transaction_id, domain, query_type, query_class)
    
    if query_id in ACTIVE_QUERIES:
        error_packet = build_servfail_response(data, curr_offset)
        s.sendto(error_packet, addr)
        print(f"{addr[0]}, {type_to_str(query_type)}, {domain}, error (LOOP DETECTED)")
        return
        
    ACTIVE_QUERIES.add(query_id)
    
    try:
        is_cached = False
        if req_key in CACHE:
            final_packet = our_responce_from_cache(data, curr_offset, CACHE[req_key])
            if final_packet is None:
                del CACHE[req_key]
            else:
                s.sendto(final_packet, addr)
                print(f"{addr[0]}, {type_to_str(query_type)}, {domain}, cache")
                is_cached = True
                
        if not is_cached:
            response = ask_forwarder(data, forwarder, f_port)
            if response:
                s.sendto(response, addr)
                print(f"{addr[0]}, {type_to_str(query_type)}, {domain}, forwarder")
                
                try:
                    header_data = struct.unpack("!HHHHHH", response[:12])
                    total_records = header_data[3] + header_data[4] + header_data[5]
                    offset = curr_offset
                    
                    packet_records = {}

                    for _ in range(total_records):
                        if offset >= len(response): break
                        record_domain, offset = decode_name(response, offset)
                        record_type, record_class, record_ttl, data_length = struct.unpack("!HHIH", response[offset:offset+10])
                        offset += 10
                        
                        if record_type in (2, 5, 12):
                            cached_data, _ = decode_name(response, offset)
                        elif record_type == 15:
                            pref = struct.unpack("!H", response[offset:offset+2])[0]
                            mx_dom, _ = decode_name(response, offset+2)
                            cached_data = (pref, mx_dom)
                        else:
                            cached_data = response[offset : offset + data_length]
                            
                        offset += data_length
                        
                        cache_key = (record_domain, record_type, record_class)
                        if cache_key not in packet_records:
                            packet_records[cache_key] = []
                            
                        packet_records[cache_key].append({
                            "domain": record_domain,
                            "type": record_type,
                            "rclass": record_class,
                            "ttl": record_ttl,
                            "data": cached_data,
                            "timestamp": time.time()
                        })
                        
                    for k, v in packet_records.items():
                        CACHE[k] = v
                        
                except Exception:
                    error_packet = build_servfail_response(data, curr_offset)
                    s.sendto(error_packet, addr)
                    print(f"{addr[0]}, {type_to_str(query_type)}, {domain}, error (SERVFAIL)")
            else:
                error_packet = build_servfail_response(data, curr_offset)
                s.sendto(error_packet, addr)
                print(f"{addr[0]}, {type_to_str(query_type)}, {domain}, error (SERVFAIL)")
    finally:
        ACTIVE_QUERIES.discard(query_id)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("-p", "--port", type=int, default=53)
    parser.add_argument("-f", "--forwarder", type=str, default="8.8.8.8")
    args = parser.parse_args()
    port = args.port
    forwarder_str = args.forwarder
    
    f_parts = forwarder_str.split(":")
    forwarder = f_parts[0]
    f_port = int(f_parts[1]) if len(f_parts) > 1 else 53

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('0.0.0.0', port))
    
    print("Server started successfully.")
    
    CACHE = {}
    ACTIVE_QUERIES = set()
    
    while True:
        data, addr = s.recvfrom(1024)
        threading.Thread(target=handle_client, args=(data, addr, s, forwarder, f_port, CACHE, ACTIVE_QUERIES)).start()

if __name__ == "__main__":
    main()