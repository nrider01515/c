"""
Experiment 8 - Basic Shodan search.
Searches Shodan, prints device details, and exports IP + vulnerabilities to CSV.

Setup:
    sudo apt install python3-shodan
Replace SHODAN_API_KEY with your key (do NOT commit a real key).
"""
import csv
import shodan

SHODAN_API_KEY = 'your_shodan_api_key'   # paste your key here
api = shodan.Shodan(SHODAN_API_KEY)

try:
    query = 'port:23 country:IN'
    results = api.search(query)
    print(f"Results found: {results['total']}")

    for result in results['matches']:
        print(f"IP: {result['ip_str']}")
        print(result['data'])
        print(f"Hostnames: {result.get('hostnames', [])}")
        print(f"Organization: {result.get('org', 'N/A')}")
        print(f"Ports: {result.get('port', 'N/A')}")
        print(f"Vulnerabilities: {result.get('vulns', [])}")
        print("-" * 50)

    with open('shodan_report.csv', 'w', newline='') as file:
        writer = csv.writer(file)
        writer.writerow(["IP", "Vulnerabilities"])
        for result in results['matches']:
            vulns = result.get('vulns', 'None')
            if isinstance(vulns, (list, dict)):
                vulns = ', '.join(vulns)
            writer.writerow([result['ip_str'], vulns])

except shodan.APIError as e:
    print(f"Error: {e}")
