import os
import sys
sys.path.insert(0, r'C:\BCT2')
from app import run_url_security_scan

for url in ['https://www.google.com', 'https://www.amazon.com']:
    print('URL:', url)
    try:
        result = run_url_security_scan(url)
        print('overall_score:', result['overall_score'], 'risk_level:', result['risk_level'])
        print('scores:', result['scores'])
        print('Vulnerability findings:')
        for f in result['findings']:
            if f['category'] == 'Vulnerability' and f['status'] != 'pass':
                print(' -', f['severity'], f['title'])
        print('\n')
    except Exception as exc:
        print('ERROR:', exc)
        print('\n')
