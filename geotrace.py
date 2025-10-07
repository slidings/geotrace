# Python 3.12.4
# Usage: sudo python3 geotrace.py <target_hostname>

import socket, sys
import ipaddress
import ssl
import re
import struct
import argparse
import time
# For geolocation API
from urllib.request import urlopen, Request  
import json
import select


# ------------------------------------------------
# ---------- IP and TCP header builders ----------
# ------------------------------------------------
def checksum(msg):
    '''
    Computes the checksum of the given message.
    '''
    s = 0
    # loop taking 2 characters at a time
    for i in range(0, len(msg), 2):
        w = (msg[i] << 8) + msg[i+1]
        s = s + w
     
    s = (s>>16) + (s & 0xffff)
    #s = s + (s >> 16);
    #complement and mask to 4 byte short
    s = ~s & 0xffff
    return s


def ip_header(src_ip, dest_ip, ttl):
    '''
    Builds an IP header.
    '''
    # IP header fields
    ihl = 5                             # Internet Header Length
    version = 4                         # IPv4
    ver_ihl = (version << 4) + ihl      # To load version and IHL into one byte
    tos = 0                             # Type of Service, not used
    tot_len = 20 + 20                   # total length = IP header + payload (Should be 20 from TCP header)
    id = 54321                          # Random id, could be anything
    frag_off = 0                        # Fragment offset field
    ttl = ttl                           # Time to live
    protocol = socket.IPPROTO_TCP       # Protocol
    check = 0                           # Checksum (initially 0)
    saddr = socket.inet_aton (src_ip)   # source ip address
    daddr = socket.inet_aton (dest_ip)  # destination ip address

    # Pack with standard struct pack
    ip_header = struct.pack('!BBHHHBBH4s4s' ,
                      ver_ihl,
                      tos, 
                      tot_len, 
                      id, 
                      frag_off, 
                      ttl, 
                      protocol, 
                      check, # Temporary checksum
                      saddr, 
                      daddr)
    
    # Calculate actual checksum
    chksum = checksum(ip_header)

    # Repack the header with the correct checksum
    ip_header = struct.pack('!BBHHHBBH4s4s' ,
                     ver_ihl,
                     tos, 
                     tot_len, 
                     id, 
                     frag_off, 
                     ttl, 
                     protocol, 
                     chksum,
                     saddr, 
                     daddr)
    
    return ip_header

def tcp_header(src_ip, dest_ip, src_port, dest_port):
    '''
    Builds a TCP header.
    '''
    # TCP header fields
    tcp_seq = 0                           # Sequence number
    tcp_ack_seq = 0                       # Acknowledgement number
    tcp_doff = 5                          # Data offset (Header length = 5 * 4 = 20 bytes)
    tcp_flags = 0b00000010                # Flags
    tcp_window = socket.htons(5840)       # Window size
    tcp_check = 0                         # Checksum
    tcp_urg_ptr = 0                       # Urgent pointer
    offset_res = (tcp_doff << 4) + 0      # Combined data offset and reserved bits
  
    # Pack the TCP header with a temporary checksum
    tcp_header = struct.pack('!HHLLBBHHH' , 
                             src_port, 
                             dest_port, 
                             tcp_seq, 
                             tcp_ack_seq, 
                             offset_res,
                             tcp_flags, 
                             tcp_window, 
                             tcp_check, 
                             tcp_urg_ptr)
    
    # Pseudo header for checksum
    pseudo_header = struct.pack('!4s4sBBH', 
                         socket.inet_aton(src_ip),
                         socket.inet_aton(dest_ip),
                         0, 
                         socket.IPPROTO_TCP,
                         len(tcp_header))
    
    chksum = checksum(pseudo_header + tcp_header)

    # Repack the TCP header with the correct checksum
    tcp_header = struct.pack('!HHLLBBHHH', 
                      src_port, 
                      dest_port, 
                      tcp_seq, 
                      tcp_ack_seq, 
                      offset_res,
                      tcp_flags, 
                      tcp_window, 
                      chksum, 
                      tcp_urg_ptr)
    
    return tcp_header

# ------------------------------------------------
# ------------- Geolocation API ------------------
# ------------------------------------------------

# Using ip-api.com
def geolocate(ip):
    '''
        Returns a string: (country, org/isp, as)
    '''
    url = f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,zip,lat,lon,isp,org,as,query"
    try:
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_private or ip_obj.is_loopback:
            return "Private Address"
    except ValueError:
        return "Invalid IP"
    try:
        req = Request(url, headers={'User-Agent': 'Mozilla/5.0'})
        with urlopen(req, timeout=5) as r:
            response = json.load(r)
            if response['status'] == 'success':
                # Parse and print relevant information
                parts = []
                if response.get('country'):
                    parts.append(response['country'])
                # Check if ISP and Org are the same or different
                isp = response.get('isp')
                org = response.get('org')

                if isp and org:
                    if isp == org:
                        parts.append(isp)
                    else:
                        parts.append(org)
                elif isp:
                    parts.append(isp)
                elif org:
                    parts.append(org)

                if response.get('as'):
                    parts.append(response['as'])
                location = ', '.join(map(str, parts))
                return location
            else:
                print(f"Geolocation API error")
    except Exception as e:
        print(f"Error occurred while fetching geolocation: {e}")

# ------------------------------------------------
# -------------- Helper classes ------------------
# ------------------------------------------------

class Probe:
    """
    Small struct for storing probe data.
    """
    def __init__(self, src_ip, dst_ip, src_port, dst_port, seq, ttl, sent_time):
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.seq = seq
        self.ttl = ttl
        self.sent_time = sent_time

# ------------------------------------------------
# ----------- Packet receiving fn -----------------
# ------------------------------------------------

def extract_ip_from_header(ip_header_bytes):
    """
    Return (src_ip, dst_ip, proto). Assumes at least 20 bytes.
    """
    # Check if IP header is at least 20 bytes
    if not ip_header_bytes or len(ip_header_bytes) < 20:
        return (None, None, None)
    
    ver_ihl, tos, totlen, identification, flags_frag, ttl, proto, chk, src, dst = struct.unpack('!BBHHHBBH4s4s', ip_header_bytes[:20])
    src_ip = socket.inet_ntoa(src)
    dst_ip = socket.inet_ntoa(dst)

    return (src_ip, dst_ip, proto)

def extract_tcp_from_header(transport_bytes):
    """
    Given first 8 bytes of TCP header: return (src_port, dst_port, seq_or_zero) where available.
    """
    # Check if we have at least 4 bytes for ports
    if not transport_bytes or len(transport_bytes) < 4:
        return (None, None, None)
    
    src_port, dst_port = struct.unpack('!HH', transport_bytes[:4])

    # if TCP, next 4 bytes include seq
    if len(transport_bytes) >= 8:
        seq = struct.unpack('!L', transport_bytes[4:8])[0]
        return (src_port, dst_port, seq)
    
    return (src_port, dst_port, None)

# Format of ICMP packet:
# [Outer IP Header][ICMP Header][Embedded IP Header][Embedded TCP Header]
def parse_icmp_packet(packet):
    '''
    Parse ICMP packet to extract (icmp_type, icmp_code, embedded_ip_header_bytes, embedded_transport_bytes)
    '''
    # Check the size of the packet from outer IP header
    outer_ihl = (packet[0] & 0x0F) * 4

    if len(packet) < outer_ihl + 8:  # Minimum size to contain ICMP header
        print("Packet too short to contain ICMP header")
        return (None, None, None, None)

    # Extract ICMP header (starts after IP header)
    icmp_offset = outer_ihl
    icmp_header = packet[icmp_offset:icmp_offset+8]
    icmp_type, icmp_code, icmp_checksum, icmp_rest = struct.unpack('!BBHI', icmp_header)

    # Extract the embedded IP header inside the ICMP payload
    embedded_ip_offset = icmp_offset + 8
    
    # Check if the packet is long enough to contain the embedded IP header (at least 20 bytes)
    if len(packet) < embedded_ip_offset + 20:
        return (icmp_type, icmp_code, None, None)  # Return without embedded headers
    
    embedded_ip = packet[embedded_ip_offset:embedded_ip_offset+20]  # Extract the embedded 20-byte IP header
    
    # Check if the packet is long enough to contain the embedded IP header and first 8 bytes of transport header
    if len(packet) < embedded_ip_offset + 28:
        return (icmp_type, icmp_code, embedded_ip, None)  # Return without transport header
    
    # Get the inner IP header length (Should be 20)
    embedded_ihl = (embedded_ip[0] & 0x0F) * 4

    transport_offset = embedded_ip_offset + embedded_ihl
    embedded_transport = packet[transport_offset:transport_offset+8]

    return (icmp_type, icmp_code, embedded_ip, embedded_transport)

# --------------------------------------------------
# ------------------- Main Logic -------------------
# --------------------------------------------------
def resolve_hostname(hostname):
    ''' 
    Resolves a hostname to an IP address.
    '''
    try:
        return socket.gethostbyname(hostname)
    except socket.gaierror as e:
        print(f"Error resolving hostname {hostname}: {e}")
        sys.exit(1)

def get_local_ip(dest_ip):
    '''
    Determines the local IP address used to reach a specific destination IP.
    '''
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # arbitrary port (53 = DNS), doesn't actually send anything
        s.connect((dest_ip, 53))
        local_ip = s.getsockname()[0]
    finally:
        s.close()
    return local_ip

def geotrace(target_host):
    '''
    Main function to perform geotrace to the target host.
    '''
    dest_ip = resolve_hostname(target_host)
    src_ip = get_local_ip(dest_ip)
    
    # Maximum 30 hops
    for ttl in range(1, 31):
        try:    
            # Receiver sockets for ICMP and TCP
            recv_icmp_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
            recv_tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)

            # Timeouts to prevent blocking
            recv_icmp_sock.settimeout(3)
            recv_tcp_sock.settimeout(3)

            # Sender raw socket for building own IP header and TCP header
            send_tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
            send_tcp_sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)

            recv_tcp_sock.bind((src_ip, 0))
            recv_icmp_sock.bind((src_ip, 0))

        except PermissionError:
            print("Root privileges are required to create raw sockets.")
            sys.exit(1)
        except Exception as e:
            print("Error creating sockets")
            sys.exit(1)

        #################
        # Sending phase #
        #################
        reached = False
        total_hops = None
        probes = []
        timeout_time = None
        for probe_num in range(3):
            # Create TCP SYN packet with current TTL
            current_ttl = ttl
            src_port = 12345 + ttl * 3 + probe_num     # Unique source port for matching responses
            dest_port = 80                             # Commonly used port (HTTP)
            packet = ip_header(src_ip, dest_ip, ttl=current_ttl) + tcp_header(src_ip, dest_ip, src_port, dest_port)
            
            # Send the packet
            send_time = time.time()
            send_tcp_sock.sendto(packet, (dest_ip, 0)) # Port number ignored for raw socket
            probes.append(Probe(src_ip, dest_ip, src_port, dest_port, seq=0, ttl=current_ttl, sent_time=send_time))

            # Wait for responses
            timeout_time = send_time + 1
        
        ###################
        # Receiving phase #
        ###################
        
        rtts = []           # Store RTTs for averaging
        packets = []        # Unprocessed packets, stores (sock, packet, addr, recv_time)
        while time.time() < timeout_time and len(packets) < 3: # Expecting responses to 3 probes
            # Use select to wait for data on either socket, (src, read, write, timeout)
            ready_socks, _, _ = select.select([recv_icmp_sock, recv_tcp_sock], [], [], max(0, timeout_time - time.time()))
            for sock in ready_socks:
                try:
                    packet, addr = sock.recvfrom(65535)
                    recv_time = time.time()
                    packets.append((sock, packet, addr, recv_time))
                except socket.timeout:
                    print("Socket timed out, moving on...")
                    continue
                except Exception as e:
                    print(f"Error receiving packet: {e}")
                    continue

        responses = []   # Processed packets, stores (ttl, ip, rtt, type, geolocation)
        time.sleep(0.2)  # Small delay to ensure all packets are received

        for sock, packet, addr, recv_time in packets:
            if sock == recv_icmp_sock:
                # ICMP packet received, parse it
                icmp_type, icmp_code, embedded_ip, embedded_transport = parse_icmp_packet(packet)
                # Extract embedded IP and TCP headers
                src_ip, dst_ip, proto = extract_ip_from_header(embedded_ip)
                src_port, _, _ = extract_tcp_from_header(embedded_transport)

                # Match ICMP response to sent probes
                for probe in probes:
                    # Src port is unique per probe, extra check for packet's source ip
                    if probe.src_port == src_port:
                        rtt = (recv_time - probe.sent_time) * 1000  # in ms
                        rtts.append(rtt)
                        # Intermediate hop
                        if icmp_type == 11:  # Time Exceeded
                            # Intermediate hop
                            geolocation = geolocate(addr[0])
                            responses.append((probe.ttl, addr[0], rtt, "ICMP", geolocation))

                        if icmp_type == 3:  # Reached destination (Port Unreachable)
                            reached = True
                            total_hops = probe.ttl
                        
                        # Matched response, no need to check other probes
                        break
                    else:
                        pass
                        # print(f"Probe src_port {probe.src_port} did not match response src_port {src_port}")

            elif sock == recv_tcp_sock:
                # TCP packet received
                version_ihl = packet[0]
                ihl = (version_ihl & 0x0F) * 4

                src_port, dst_port, seq = extract_tcp_from_header(packet[ihl:ihl+20])  # Skip outer IP header
                for probe in probes:
                    if probe.src_port == dst_port and probe.dst_port == src_port:
                        rtt = (recv_time - probe.sent_time) * 1000  # in ms
                        rtts.append(rtt)

                        responses.append((probe.ttl, addr[0], rtt, "TCP", geolocate(addr[0])))
                        if addr[0] == dest_ip:
                            reached = True
                            total_hops = probe.ttl
                        
                        # Matched response, no need to check other probes
                        break

        ####################
        # processing phase #
        ####################

        # Calculate min/avg/max RTTs and geolocation for this hop
        min_rtt = min(rtts) if rtts else None
        avg_rtt = sum(rtts) / len(rtts) if rtts else None
        max_rtt = max(rtts) if rtts else None

        # Print results for this hop
        if responses:
            # Use the first response's IP and geolocation for display
            first_response = responses[0]
            hop_ip = first_response[1]
            geolocation = first_response[4]

            print(
                f"Hop {ttl}: {hop_ip} ({geolocation}) - "
                f"min/avg/max = {min_rtt:.2f}/{avg_rtt:.2f}/{max_rtt:.2f} ms"
            )
        else:
            # No responses received for this hop
            print(f"Hop {ttl}: * * *")

        # Destination reached
        if reached:
            print("----------------------")
            print("Total hops:", total_hops)
            break

        # Cleanup
        send_tcp_sock.close()
        recv_icmp_sock.close()
        recv_tcp_sock.close()

# Usage: sudo python3 geotrace.py <target_hostname>
def main():
    # Command line argument parsing
    parser = argparse.ArgumentParser(description="Geotrace a target host")
    parser.add_argument("target", nargs="?", help="Target hostname")
    args = parser.parse_args()

    try:
        # If no argument is given, ask the user
        if not args.target:
            args.target = input("Enter target hostname: ")
        geotrace(args.target)
    except Exception as e:
        print(f"An error occurred: {e}")

if __name__ == "__main__":
    main()  

