#!/usr/bin/env python3

import subprocess
import xml.etree.ElementTree as ET
import os
import sys
import argparse
import csv

def scan_host(host, output_dir="sslscan_results"):
    """Scan a single host using sslscan and save XML output"""
    os.makedirs(output_dir, exist_ok=True)
    display_host = f"{host}:443" if ':' not in host else host
    xml_file = os.path.join(output_dir, f"{display_host.replace(':', '_').replace('/', '_')}.xml")
    
    print(f"[*] Scanning {display_host}...")
    try:
        result = subprocess.run(["sslscan", f"--xml={xml_file}", host], capture_output=True, text=True, timeout=60)
        if result.returncode == 0:
            print(f"[+] Scan completed for {display_host}")
            return xml_file, display_host
        print(f"[-] Scan failed for {display_host}: {result.stderr}")
    except subprocess.TimeoutExpired:
        print(f"[-] Scan timed out for {display_host}")
    except FileNotFoundError:
        print("[-] Error: sslscan not found. Please install sslscan.")
    except Exception as e:
        print(f"[-] Error scanning {display_host}: {e}")
    return None, display_host

def parse_protocols(xml_file):
    """Parse XML file and extract enabled protocols"""
    deprecated = ['ssl 2', 'ssl 3', 'tls 1.0', 'tls 1.1']
    try:
        root = ET.parse(xml_file).getroot()
        protocols = []
        for proto in root.findall('.//protocol[@enabled="1"]'):
            name = f"{proto.get('type').upper()} {proto.get('version')}"
            protocols.append(name + " (Deprecated)" if name.lower() in deprecated else name)
        return protocols
    except Exception as e:
        print(f"[-] Error parsing protocols: {e}")
        return []

def load_cipher_weaknesses(csv_file):
    """Load cipher weaknesses from CSV file"""
    cipher_db = {}
    rows_with, rows_without = 0, 0
    try:
        with open(csv_file, 'r', encoding='utf-8') as f:
            content = f.read()
            if content.startswith('\ufeff'):
                content = content[1:]
            
            for i, line in enumerate(content.strip().split('\n')):
                if i == 0: continue
                parts = line.split(',')
                if len(parts) < 3: continue
                
                openssl, iana = parts[0].strip(), parts[1].strip()
                weakness = ','.join(parts[2:]).strip()
                
                rows_with += 1 if weakness else 0
                rows_without += 0 if weakness else 1
                
                if openssl and weakness: cipher_db[openssl] = weakness
                if iana and weakness: cipher_db[iana] = weakness
        
        print(f"[+] Loaded {len(cipher_db)} cipher entries from {csv_file}")
        print(f"[+] CSV rows with weaknesses: {rows_with}, without: {rows_without}\n")
        return cipher_db
    except Exception as e:
        print(f"[-] Error loading cipher weaknesses: {e}")
        return {}

def parse_ciphers(xml_file, cipher_db):
    """Parse XML file and extract accepted ciphers with their weaknesses"""
    try:
        root = ET.parse(xml_file).getroot()
        results = []
        for cipher in root.findall('.//cipher'):
            status = cipher.get('status')
            if status not in ['accepted', 'preferred']: continue
            
            name = cipher.get('cipher')
            bits = int(cipher.get('bits', 0))
            csv_weakness = cipher_db.get(name, '')
            
            if csv_weakness or bits < 128:
                results.append({
                    'name': name, 'version': cipher.get('sslversion'),
                    'bits': str(bits), 'status': status, 'csv_weakness': csv_weakness
                })
        return results
    except Exception as e:
        print(f"[-] Error parsing ciphers: {e}")
        return []

def main():
    parser = argparse.ArgumentParser(description='SSLScan Protocol Analyzer')
    parser.add_argument('-f', '--file', required=True, help='File containing list of hosts')
    parser.add_argument('-c', '--ciphers', help='CSV file containing cipher weaknesses')
    args = parser.parse_args()
    
    cipher_db = load_cipher_weaknesses(args.ciphers) if args.ciphers else {}
    
    if not os.path.exists(args.file):
        print(f"[-] Error: File '{args.file}' not found")
        sys.exit(1)
    
    try:
        with open(args.file, 'r') as f:
            hosts = [line.strip() for line in f if line.strip() and not line.startswith('#')]
    except Exception as e:
        print(f"[-] Error reading hosts file: {e}")
        sys.exit(1)
    
    if not hosts:
        print("[-] No hosts found in file")
        sys.exit(1)
    
    print(f"[*] Found {len(hosts)} host(s) to scan\n")
    
    protocol_results, cipher_results = {}, {}
    for host in hosts:
        xml_file, display_host = scan_host(host)
        if xml_file:
            protocol_results[display_host] = parse_protocols(xml_file)
            if cipher_db:
                cipher_results[display_host] = parse_ciphers(xml_file, cipher_db)
        else:
            protocol_results[display_host] = []
            cipher_results[display_host] = []
        print()
    
    # Print protocol summary
    print("=" * 80)
    print("ENABLED PROTOCOLS SUMMARY")
    print("=" * 80)
    for host, protocols in protocol_results.items():
        print(f"\n{host}:")
        if protocols:
            for proto in protocols:
                marker = "[!]" if "(Deprecated)" in proto else "[+]"
                print(f"  {marker} {proto}")
        else:
            print("  [-] No enabled protocols found or scan failed")
    
    # Print cipher summary
    if cipher_db and cipher_results:
        print("\n" + "=" * 80)
        print("OFFERED CIPHERS SUMMARY")
        print("=" * 80)
        for host, ciphers in cipher_results.items():
            print(f"\n{host}:")
            if not ciphers:
                print("  [+] No weak ciphers found - all ciphers are secure")
                continue
            
            print(f"  [!] Found {len(ciphers)} cipher(s) with known weaknesses:\n")
            print(f"  {'Cipher':<50} {'Protocol':<10} {'Key Length':<16} {'Weaknesses'}")
            print(f"  {'-'*50} {'-'*10} {'-'*16} {'-'*50}")
            
            for c in ciphers:
                pref = " [PREFERRED]" if c['status'] == 'preferred' else ""
                cipher_name = f"{c['name']}{pref}"
                bits = int(c['bits'])
                key_len = f"{c['bits']} bits" + (" (Weak)" if bits < 128 else "")
                weaknesses = c['csv_weakness'] if c['csv_weakness'] else ""
                print(f"  {cipher_name:<50} {c['version']:<10} {key_len:<16} {weaknesses}")
    
    # Generate and display consolidated report
    if cipher_db and (protocol_results or cipher_results):
        print("\n" + "=" * 100)
        print("CONSOLIDATED FINDINGS - FOR PENETRATION TEST REPORT")
        print("=" * 100)
        
        # Consolidate deprecated protocols
        deprecated_protocols = {}
        for host, protocols in protocol_results.items():
            for proto in protocols:
                if "(Deprecated)" in proto:
                    proto_clean = proto.replace(" (Deprecated)", "")
                    if proto_clean not in deprecated_protocols:
                        deprecated_protocols[proto_clean] = []
                    deprecated_protocols[proto_clean].append(host)
        
        # Consolidate weak ciphers
        weak_ciphers = {}
        for host, ciphers in cipher_results.items():
            for c in ciphers:
                bits = int(c['bits'])
                weakness_parts = []
                if c['csv_weakness']: weakness_parts.append(c['csv_weakness'])
                if bits < 128: weakness_parts.append(f"Weak key length ({bits} bits)")
                full_weakness = "; ".join(weakness_parts)
                
                key = (c['name'], full_weakness)
                if key not in weak_ciphers:
                    weak_ciphers[key] = {'hosts': set(), 'protocols': set()}
                weak_ciphers[key]['hosts'].add(host)
                weak_ciphers[key]['protocols'].add(c['version'])
        
        # Calculate totals
        total_hosts = len(protocol_results)
        total_weak_protocols = len(deprecated_protocols)
        total_weak_ciphers = len(weak_ciphers)
        
        # Print summary table
        print("\nSUMMARY")
        print("-" * 50)
        print(f"{'Total Hosts Scanned:':<30} {total_hosts}")
        print(f"{'Total Weak Protocols in Use:':<30} {total_weak_protocols}")
        print(f"{'Total Weak Ciphers in Use:':<30} {total_weak_ciphers}")
        print("-" * 50)
        
        if deprecated_protocols:
            print("\nDEPRECATED PROTOCOLS")
            print("-" * 100)
            print(f"{'Affected Hosts':<70} {'Protocol'}")
            print(f"{'-'*70} {'-'*20}")
            for proto in sorted(deprecated_protocols.keys()):
                hosts_list = ", ".join(deprecated_protocols[proto])
                print(f"{hosts_list:<70} {proto}")
        
        # Consolidate weak ciphers (already done above)
        
        if weak_ciphers:
            print("\n\nWEAK CIPHERS")
            print("-" * 150)
            print(f"{'Affected Hosts':<50} {'Cipher':<30} {'Protocol':<30} {'Weaknesses'}")
            print(f"{'-'*50} {'-'*30} {'-'*30} {'-'*50}")
            for (cipher, weakness), data in sorted(weak_ciphers.items()):
                hosts_list = ", ".join(sorted(data['hosts']))
                protocols_list = ", ".join(sorted(data['protocols']))
                print(f"{hosts_list:<50} {cipher:<30} {protocols_list:<30} {weakness}")
        
        # Save to CSV
        report_file = "sslscan_report.csv"
        try:
            with open(report_file, 'w', newline='', encoding='utf-8') as csvfile:
                writer = csv.writer(csvfile)
                
                # Deprecated protocols
                writer.writerow(['DEPRECATED PROTOCOLS'])
                writer.writerow(['Affected Hosts', 'Protocol'])
                for proto in sorted(deprecated_protocols.keys()):
                    writer.writerow([", ".join(deprecated_protocols[proto]), proto])
                
                writer.writerow([])
                
                # Weak ciphers
                writer.writerow(['WEAK CIPHERS'])
                writer.writerow(['Affected Hosts', 'Cipher', 'Protocol', 'Weaknesses'])
                for (cipher, weakness), data in sorted(weak_ciphers.items()):
                    hosts_list = ", ".join(sorted(data['hosts']))
                    protocols_list = ", ".join(sorted(data['protocols']))
                    writer.writerow([hosts_list, cipher, protocols_list, weakness])
            
            print(f"\n{'='*100}")
            print(f"[+] The above consolidated findings have been saved to: {report_file}")
            print(f"{'='*100}")
        except Exception as e:
            print(f"\n[-] Error generating CSV report: {e}")
    
    print("\n" + "=" * 80)
    print(f"XML files saved in: sslscan_results/")
    print("=" * 80)

if __name__ == "__main__":
    main()
