from app import create_app

app = create_app()
client = app.test_client()
resp = client.get('/')
print(resp.status_code)
print(resp.data[:200].decode('utf-8', 'ignore'))
