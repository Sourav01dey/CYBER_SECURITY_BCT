import os
import sys
import tempfile
sys.path.insert(0, r'c:\BCT2')
from app import create_app

with tempfile.NamedTemporaryFile(suffix='.db', delete=False) as handle:
    temp_db_path = handle.name

os.environ['GEO_DB_PATH'] = temp_db_path

app = create_app()
app.config['TESTING'] = True
client = app.test_client()

register_response = client.post('/geo-auth/api/register', json={
    'username': 'geouser',
    'password': 'geoPass123',
    'points': [
        {'lat': 10.0, 'lng': 20.0},
        {'lat': 11.0, 'lng': 21.0},
        {'lat': 12.0, 'lng': 22.0},
    ],
})
print('register', register_response.status_code, register_response.get_json())

login_response = client.post('/geo-auth/api/login', json={
    'username': 'geouser',
    'password': 'geoPass123',
    'points': [
        {'lat': 10.0, 'lng': 20.0},
        {'lat': 11.0, 'lng': 21.0},
        {'lat': 12.0, 'lng': 22.0},
    ],
})
print('login', login_response.status_code, login_response.get_json())

redirect_response = client.get('/geo-auth/after-login', follow_redirects=False)
print('redirect', redirect_response.status_code, redirect_response.headers.get('Location'))
