import subprocess
import json
import sys
import requests
from datetime import datetime
import socket
import dns.resolver
from ipwhois import IPWhois
from collections import Counter
import networkx as nx
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches

def run_amass(domain):
    """
    Run Amass enumeration to discover subdomains
    Amass stores results in a database, so we need to:
    1. Run 'amass enum' to discover subdomains
    2. Run 'amass subs' to extract results from the database
    """
    print(f"Starting Amass enumeration for {domain}")

    # Get the directory where this script is located
    import os
    script_dir = os.path.dirname(os.path.abspath(__file__))
    # amass.exe is in the parent directory of the script
    amass_path = os.path.join(script_dir, '..', 'amass.exe')
    amass_path = os.path.abspath(amass_path)

    # Config file path
    config_path = os.path.join(script_dir, '..', 'config.yaml')
    config_path = os.path.abspath(config_path)

    print(f"Using Amass at: {amass_path}")
    if os.path.exists(config_path):
        print(f"Using config file: {config_path}")

    try:
        # Step 1: Run amass enum to discover and store subdomains in database
        print(f"Running amass enumeration (this may take up to 5 minutes)")

        enum_cmd = [amass_path, 'enum', '-d', domain, '-timeout', '5', '-nocolor']

        # Add config file if it exists
        if os.path.exists(config_path):
            enum_cmd.extend(['-config', config_path])

        # Run enumeration (results are stored in database)
        # Don't capture output so progress bars are visible to user
        enum_result = subprocess.run(
            enum_cmd,
            timeout=360,  # 6 minutes timeout
            capture_output=False,  # Let progress bars show in console
            text=True
        )

        print(f"\nEnumeration complete. Extracting results from database")

        # Step 2: Extract results from the database using 'amass subs'
        subs_cmd = [amass_path, 'subs', '-d', domain, '-names', '-nocolor']

        subs_result = subprocess.run(
            subs_cmd,
            timeout=60,  # Should be quick
            capture_output=True,
            text=True
        )

        if subs_result.returncode != 0:
            print(f"Failed to extract subdomains (return code: {subs_result.returncode})")
            if subs_result.stderr:
                print(f"Error: {subs_result.stderr[:500]}")
            return []

        # Parse subdomains from output
        if subs_result.stdout:
            lines = subs_result.stdout.strip().split('\n')
            subdomains = [line.strip() for line in lines if line.strip() and '.' in line]

            if subdomains:
                print(f"Found {len(subdomains)} subdomains")
                return subdomains
            else:
                print("No subdomains found")
                return []
        else:
            print("No results extracted from database")
            return []

    except subprocess.TimeoutExpired:
        print("Amass enumeration timed out after 6 minutes")
        print("Attempting to extract partial results")

        # Try to extract whatever was found before timeout
        try:
            subs_cmd = [amass_path, 'subs', '-d', domain, '-names', '-nocolor']
            subs_result = subprocess.run(subs_cmd, timeout=60, capture_output=True, text=True)

            if subs_result.stdout:
                lines = subs_result.stdout.strip().split('\n')
                subdomains = [line.strip() for line in lines if line.strip() and '.' in line]
                if subdomains:
                    print(f"Found {len(subdomains)} subdomains (partial results)")
                    return subdomains
        except:
            pass

        return []
    except Exception as e:
        print(f"Error running Amass: {e}")
        return []

def check_subdomain_active(subdomain):
    """
    Check if a subdomain is active by making HTTP/HTTPS requests
    """
    protocols = ['https', 'http']

    for protocol in protocols:
        try:
            url = f"{protocol}://{subdomain}"
            response = requests.get(url, timeout=5, allow_redirects=True)

            if response.status_code < 500:  # Any response less than 500 means it's responding
                return {
                    'active': True,
                    'status_code': response.status_code,
                    'protocol': protocol
                }
        except requests.exceptions.RequestException:
            continue
        except Exception as e:
            # Catch any other unexpected errors
            print(f"Error checking {subdomain}: {e}")
            continue

    return {
        'active': False,
        'status_code': None,
        'protocol': None
    }

def resolve_dns(subdomain):
    """
    Resolve subdomain to IP addresses and get DNS information
    """
    try:
        # Get IP addresses using socket
        ip_info = socket.gethostbyname_ex(subdomain)
        ips = ip_info[2]

        dns_data = {
            'resolved': True,
            'ips': ips,
            'cname': None
        }

        # Try to get CNAME record
        try:
            resolver = dns.resolver.Resolver()
            resolver.timeout = 3
            resolver.lifetime = 3
            cname_records = resolver.resolve(subdomain, 'CNAME')
            if cname_records:
                dns_data['cname'] = str(cname_records[0]).rstrip('.')
        except:
            pass

        return dns_data

    except socket.gaierror:
        # DNS resolution failed
        return {
            'resolved': False,
            'ips': [],
            'cname': None
        }
    except Exception as e:
        print(f"DNS resolution error for {subdomain}: {e}")
        return {
            'resolved': False,
            'ips': [],
            'cname': None
        }

def lookup_whois(ip):
    """
    Perform WHOIS lookup on an IP address to get organization and network info
    """
    try:
        obj = IPWhois(ip)
        result = obj.lookup_rdap(depth=1)

        # Helper function to safely get values and ensure they're not None
        def safe_get(value, default='Unknown'):
            return value if value is not None else default

        network = result.get('network', {})

        whois_data = {
            'organization': safe_get(network.get('name'), 'Unknown'),
            'country': safe_get(network.get('country'), 'Unknown'),
            'cidr': safe_get(network.get('cidr'), 'Unknown'),
            'asn': f"AS{safe_get(result.get('asn'), 'Unknown')}",
            'asn_description': safe_get(result.get('asn_description'), 'Unknown')
        }

        return whois_data

    except Exception as e:
        print(f"WHOIS lookup error for {ip}: {e}")
        return {
            'organization': 'Unknown',
            'country': 'Unknown',
            'cidr': 'Unknown',
            'asn': 'Unknown',
            'asn_description': 'Unknown'
        }

def validate_subdomains(subdomains):
    """
    Validate each subdomain to check if it's active, resolve DNS, and collect IPs for WHOIS
    """
    print(f"\nValidating {len(subdomains)} subdomains")
    validated_results = []
    all_ips = []

    for i, subdomain in enumerate(subdomains, 1):
        try:
            print(f"Checking {i}/{len(subdomains)}: {subdomain}")

            # Check if subdomain is active
            status = check_subdomain_active(subdomain)

            # Resolve DNS
            dns_info = resolve_dns(subdomain)

            # Collect IPs for later WHOIS lookup
            if dns_info['resolved'] and dns_info['ips']:
                all_ips.extend(dns_info['ips'])

            result = {
                'subdomain': subdomain,
                'active': status['active'],
                'status_code': status['status_code'],
                'protocol': status['protocol'],
                'dns': dns_info
            }

            validated_results.append(result)
        except Exception as e:
            # If validation fails for a subdomain, mark it as inactive and continue
            print(f"Error validating {subdomain}: {e}")
            validated_results.append({
                'subdomain': subdomain,
                'active': False,
                'status_code': None,
                'protocol': None,
                'dns': {
                    'resolved': False,
                    'ips': [],
                    'cname': None
                }
            })

    return validated_results, all_ips

def perform_whois_lookups(ips):
    """
    Perform WHOIS lookups on unique IP addresses
    """
    unique_ips = list(set(ips))
    print(f"\nPerforming WHOIS lookup on {len(unique_ips)} unique IPs")

    whois_cache = {}

    for i, ip in enumerate(unique_ips, 1):
        print(f"WHOIS lookup {i}/{len(unique_ips)}: {ip}")
        whois_cache[ip] = lookup_whois(ip)

    return whois_cache

def analyze_infrastructure(results, whois_cache):
    """
    Analyze infrastructure based on DNS and WHOIS data
    """
    analysis = {
        'total_ips': 0,
        'unique_ips': 0,
        'organizations': Counter(),
        'countries': Counter(),
        'asns': Counter(),
        'cloud_services': [],
        'shared_ips': []
    }

    # Collect all IPs
    all_ips = []
    for result in results:
        if result['dns']['resolved']:
            all_ips.extend(result['dns']['ips'])

    analysis['total_ips'] = len(all_ips)
    analysis['unique_ips'] = len(set(all_ips))

    # Analyze organizations, countries, and ASNs
    for ip, whois_data in whois_cache.items():
        org = whois_data.get('organization', 'Unknown') or 'Unknown'
        country = whois_data.get('country', 'Unknown') or 'Unknown'
        asn = whois_data.get('asn', 'Unknown') or 'Unknown'

        if org != 'Unknown':
            analysis['organizations'][org] += 1
        if country != 'Unknown':
            analysis['countries'][country] += 1
        if asn != 'Unknown':
            analysis['asns'][asn] += 1

    # Identify cloud services
    cloud_keywords = {
        'AWS': ['Amazon', 'AWS', 'AMAZON'],
        'Google Cloud': ['Google', 'GCP', 'GOOGLE'],
        'Microsoft Azure': ['Microsoft', 'Azure', 'MSFT'],
        'Cloudflare': ['Cloudflare', 'CLOUDFLARENET'],
        'Akamai': ['Akamai'],
        'DigitalOcean': ['DigitalOcean'],
        'Linode': ['Linode'],
        'Fastly': ['Fastly']
    }

    detected_services = Counter()
    for ip, whois_data in whois_cache.items():
        org = whois_data.get('organization', 'Unknown') or 'Unknown'
        asn_desc = whois_data.get('asn_description', 'Unknown') or 'Unknown'

        for service, keywords in cloud_keywords.items():
            if any(keyword.lower() in org.lower() or keyword.lower() in asn_desc.lower() for keyword in keywords):
                detected_services[service] += 1

    analysis['cloud_services'] = [
        f"{count} IPs on {service}"
        for service, count in detected_services.most_common()
    ]

    # Find shared IPs (IPs hosting multiple subdomains)
    ip_counter = Counter(all_ips)
    analysis['shared_ips'] = [
        f"IP {ip} hosts {count} subdomains"
        for ip, count in ip_counter.most_common(10) if count > 1
    ]

    return analysis

def generate_network_graph(domain, results, whois_cache, output_path):
    """
    Generate a visual network graph showing relationships between domain, subdomains, and IPs
    """
    print("\nGenerating network visualization")

    try:
        # Create directed graph
        G = nx.Graph()

        # Add main domain as central node
        G.add_node(domain, node_type='domain', label=domain)

        # Track nodes for coloring
        domain_nodes = [domain]
        active_subdomain_nodes = []
        inactive_subdomain_nodes = []
        ip_nodes = []
        org_nodes = []

        # Add subdomains and their IPs
        for result in results:
            subdomain = result['subdomain']
            is_active = result['active']

            # Add subdomain node
            G.add_node(subdomain, node_type='subdomain', active=is_active, label=subdomain)

            # Connect subdomain to main domain
            G.add_edge(domain, subdomain)

            # Track for coloring
            if is_active:
                active_subdomain_nodes.append(subdomain)
            else:
                inactive_subdomain_nodes.append(subdomain)

            # Add IP nodes if DNS resolved
            if result['dns']['resolved'] and result['dns']['ips']:
                for ip in result['dns']['ips']:
                    # Add IP node if not already present
                    if ip not in G:
                        G.add_node(ip, node_type='ip', label=ip)
                        ip_nodes.append(ip)

                        # Add organization node from WHOIS
                        if ip in whois_cache:
                            org = whois_cache[ip].get('organization', 'Unknown') or 'Unknown'
                            if org != 'Unknown' and org and len(org) < 30:
                                org_label = f"{org[:25]}..." if len(org) > 25 else org
                                if org not in G:
                                    G.add_node(org, node_type='organization', label=org_label)
                                    org_nodes.append(org)
                                G.add_edge(ip, org)

                    # Connect subdomain to IP
                    G.add_edge(subdomain, ip)

        # Create figure with larger size
        plt.figure(figsize=(20, 14))

        # Use spring layout for better visualization
        pos = nx.spring_layout(G, k=2, iterations=50, seed=42)

        # Draw nodes with different colors based on type
        nx.draw_networkx_nodes(G, pos, nodelist=domain_nodes,
                              node_color='gold', node_size=3000,
                              node_shape='s', alpha=0.9, label='Domain')

        nx.draw_networkx_nodes(G, pos, nodelist=active_subdomain_nodes,
                              node_color='lightgreen', node_size=1500,
                              alpha=0.8, label='Active Subdomains')

        nx.draw_networkx_nodes(G, pos, nodelist=inactive_subdomain_nodes,
                              node_color='lightcoral', node_size=1500,
                              alpha=0.8, label='Inactive Subdomains')

        nx.draw_networkx_nodes(G, pos, nodelist=ip_nodes,
                              node_color='lightblue', node_size=800,
                              alpha=0.7, label='IP Addresses')

        nx.draw_networkx_nodes(G, pos, nodelist=org_nodes,
                              node_color='plum', node_size=1200,
                              alpha=0.7, label='Organizations')

        # Draw edges
        nx.draw_networkx_edges(G, pos, alpha=0.3, edge_color='gray', width=1)

        # Draw labels (only for domain, subdomains, and orgs to avoid clutter)
        labels_to_draw = {}
        for node in G.nodes():
            node_type = G.nodes[node].get('node_type', '')
            if node_type in ['domain', 'subdomain', 'organization']:
                label = G.nodes[node].get('label', node)
                # Truncate long subdomain labels
                if node_type == 'subdomain' and len(label) > 30:
                    label = label[:27] + '...'
                labels_to_draw[node] = label

        nx.draw_networkx_labels(G, pos, labels_to_draw, font_size=8, font_weight='bold')

        # Add title and legend
        plt.title(f'Network Graph for {domain}\n{len(active_subdomain_nodes)} Active, {len(inactive_subdomain_nodes)} Inactive Subdomains | {len(ip_nodes)} Unique IPs | {len(org_nodes)} Organizations',
                  fontsize=14, fontweight='bold', pad=20)

        plt.legend(loc='upper left', fontsize=10, framealpha=0.9)
        plt.axis('off')
        plt.tight_layout()

        # Save the graph
        plt.savefig(output_path, format='png', dpi=150, bbox_inches='tight')
        plt.close()
        print(f"Network graph saved to: {output_path}")
        return True

    except Exception as e:
        print(f"Error generating network graph: {e}")
        import traceback
        traceback.print_exc()
        try:
            plt.close()
        except:
            pass
        return False

def generate_report(domain, results, whois_cache, infrastructure):
    """
    Generate a summary report with statistics
    """
    total_subdomains = len(results)
    active_subdomains = [r for r in results if r['active']]
    inactive_subdomains = total_subdomains - len(active_subdomains)
    resolved_subdomains = [r for r in results if r['dns']['resolved']]

    report = {
        'domain': domain,
        'scan_date': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'statistics': {
            'total_discovered': total_subdomains,
            'active_subdomains': len(active_subdomains),
            'inactive_subdomains': inactive_subdomains,
            'resolved_subdomains': len(resolved_subdomains),
            'total_ips': infrastructure['total_ips'],
            'unique_ips': infrastructure['unique_ips']
        },
        'active_subdomains_list': [r['subdomain'] for r in active_subdomains],
        'detailed_results': results,
        'infrastructure': {
            'top_organizations': dict(infrastructure['organizations'].most_common(5)),
            'countries': dict(infrastructure['countries']),
            'top_asns': dict(infrastructure['asns'].most_common(5)),
            'cloud_services': infrastructure['cloud_services'],
            'shared_ips': infrastructure['shared_ips']
        },
        'whois_data': whois_cache,
        'findings': {
            'interesting_subdomains': [],
            'potential_risks': []
        }
    }
    
    # Identify interesting subdomains
    interesting_keywords = ['admin', 'dev', 'test', 'staging', 'api', 'vpn', 'mail', 'ftp']
    for result in results:
        subdomain = result['subdomain']
        for keyword in interesting_keywords:
            if keyword in subdomain.lower():
                report['findings']['interesting_subdomains'].append({
                    'subdomain': subdomain,
                    'keyword': keyword,
                    'active': result['active']
                })
                break
    
    # Add potential security risks
    if any('dev' in r['subdomain'].lower() or 'test' in r['subdomain'].lower() 
           for r in active_subdomains):
        report['findings']['potential_risks'].append(
            "Development/Test subdomains are active and publicly accessible"
        )
    
    if any('admin' in r['subdomain'].lower() for r in active_subdomains):
        report['findings']['potential_risks'].append(
            "Admin panel subdomain is publicly accessible"
        )
    
    return report

def save_results(report, output_file):
    """
    Save the results to a JSON file
    """
    try:
        with open(output_file, 'w') as f:
            json.dump(report, f, indent=4)
        print(f"\nResults saved to {output_file}")
        return True
    except Exception as e:
        print(f"Error saving results: {e}")
        import traceback
        traceback.print_exc()
        return False

def main():
    """
    Main function to orchestrate the reconnaissance process
    """
    # Check if domain argument is provided
    if len(sys.argv) < 2:
        print("Usage: python recon.py <domain>")
        print("Example: python recon.py example.com")
        sys.exit(1)
    
    domain = sys.argv[1]

    print(f"Starting reconnaissance for domain: {domain}")
    
    # Step 1: Run Amass to discover subdomains
    subdomains = run_amass(domain)

    if not subdomains:
        print("No subdomains found")
        sys.exit(1)
    
    # Step 2: Validate subdomains and collect IPs
    validated_results, all_ips = validate_subdomains(subdomains)

    # Step 3: Perform WHOIS lookups on unique IPs
    whois_cache = {}
    if all_ips:
        whois_cache = perform_whois_lookups(all_ips)

    # Step 4: Analyze infrastructure
    infrastructure = analyze_infrastructure(validated_results, whois_cache)

    # Step 5: Generate report
    report = generate_report(domain, validated_results, whois_cache, infrastructure)

    # Step 6: Save results
    import os
    # Use absolute path based on script location
    script_dir = os.path.dirname(os.path.abspath(__file__))
    outputs_dir = os.path.join(script_dir, '..', 'outputs')
    outputs_dir = os.path.abspath(outputs_dir)
    os.makedirs(outputs_dir, exist_ok=True)
    output_file = os.path.join(outputs_dir, f"{domain}_results.json")

    if not save_results(report, output_file):
        print("Failed to save results")
        sys.exit(1)

    # Step 7: Generate network visualization
    graph_output_file = os.path.join(outputs_dir, f"{domain}_network_graph.png")
    generate_network_graph(domain, validated_results, whois_cache, graph_output_file)

    # Step 8: Print summary
    print(f"\nTotal subdomains discovered: {report['statistics']['total_discovered']}")
    print(f"Active subdomains: {report['statistics']['active_subdomains']}")
    print(f"Inactive subdomains: {report['statistics']['inactive_subdomains']}")
    print(f"DNS resolved: {report['statistics']['resolved_subdomains']}")
    print(f"Total IPs: {report['statistics']['total_ips']}")
    print(f"Unique IPs: {report['statistics']['unique_ips']}")

    if report['infrastructure']['cloud_services']:
        print("\nCloud services detected:")
        for service in report['infrastructure']['cloud_services']:
            print(f"  {service}")

    if report['infrastructure']['top_organizations']:
        print("\nTop hosting organizations:")
        for org, count in list(report['infrastructure']['top_organizations'].items())[:5]:
            print(f"  {org}: {count} IPs")

    if report['infrastructure']['countries']:
        print("\nGeographic distribution:")
        for country, count in list(report['infrastructure']['countries'].items())[:5]:
            print(f"  {country}: {count} IPs")

    if report['findings']['interesting_subdomains']:
        print(f"\nInteresting subdomains found: {len(report['findings']['interesting_subdomains'])}")
        for item in report['findings']['interesting_subdomains'][:5]:
            print(f"  {item['subdomain']} ({item['keyword']})")

    if report['findings']['potential_risks']:
        print("\nPotential security risks:")
        for risk in report['findings']['potential_risks']:
            print(f"  {risk}")

    print(f"\nResults saved to: {output_file}")
    print("Scan completed successfully")
    sys.exit(0)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nScan interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"\nFatal error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)