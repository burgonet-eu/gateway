
import logging
import uuid
import requests
import yaml

log = logging.getLogger(__name__)

# Load configuration
with open('conf.yml') as f:
    config = yaml.safe_load(f)

ADMIN_URL = f"http://{config['admin_host']}:{config['admin_port']}"
TEST_TOKENS = {
    str(uuid.uuid4()): "test_user1",
    str(uuid.uuid4()): "test_user2"
}

def setup_module():
    """Setup module-level test fixtures."""
    # Create test tokens
    token_data = {"tokens": TEST_TOKENS}
    response = requests.post(f'{ADMIN_URL}/tokens', json=token_data)
    log.debug("Setup response: %s", response.text)
    assert response.status_code == 200, "Failed to create test tokens"

def teardown_module():
    """Teardown module-level test fixtures."""
    # Delete test tokens
    token_data = {"tokens": list(TEST_TOKENS.keys())}
    response = requests.delete(f'{ADMIN_URL}/tokens', json=token_data)
    assert response.status_code == 200, "Failed to delete test tokens"

def find_tokens(user):
    """Return the descriptions of the tokens of a user."""
    response = requests.get(f'{ADMIN_URL}/tokens')
    assert response.status_code == 200
    return [token for token in response.json() if token["user"] == user]

def test_create_tokens():
    """Test creating new tokens."""
    new_token = str(uuid.uuid4())
    token_data = {"tokens": {new_token: "new_user"}}
    
    response = requests.post(f'{ADMIN_URL}/tokens', json=token_data)
    assert response.status_code == 200, "Failed to create new token"
    
    # Verify token was created, without being disclosed
    created = response.json()["tokens"][0]
    assert created in find_tokens("new_user"), "New token not found in token list"
    assert new_token.startswith(created["prefix"])
    assert new_token not in requests.get(f'{ADMIN_URL}/tokens').text
    requests.delete(f'{ADMIN_URL}/tokens', json={"ids": [created["id"]]})

def test_delete_tokens():
    """Test deleting tokens."""
    # Create a token to delete
    temp_token = str(uuid.uuid4())
    response = requests.post(f'{ADMIN_URL}/tokens', json={"tokens": {temp_token: "temp_user"}})
    token_id = response.json()["tokens"][0]["id"]
    
    # Delete the token
    response = requests.delete(f'{ADMIN_URL}/tokens', json={"ids": [token_id]})
    assert response.status_code == 200, "Failed to delete token"
    
    # Verify token was deleted
    assert token_id not in [token["id"] for token in find_tokens("temp_user")], "Token was not deleted"

def test_list_tokens():
    """Test listing all tokens."""
    response = requests.get(f'{ADMIN_URL}/tokens')
    assert response.status_code == 200, "Failed to list tokens"
    
    tokens = response.json()
    assert isinstance(tokens, list), "Tokens should be a list"
    users = [token["user"] for token in tokens]
    assert all(user in users for user in TEST_TOKENS.values()), "Test tokens missing from list"

def test_groups():
    """Test setting and deleting the groups of a user."""
    response = requests.post(f'{ADMIN_URL}/groups', json={"groups": {"test_user1": ["it", "hr"]}})
    assert response.status_code == 200, response.text
    assert {"user": "test_user1", "groups": ["hr", "it"]} in requests.get(f'{ADMIN_URL}/groups').json()

    response = requests.delete(f'{ADMIN_URL}/groups', json={"users": ["test_user1"]})
    assert response.status_code == 200, response.text
    assert "test_user1" not in [entry["user"] for entry in requests.get(f'{ADMIN_URL}/groups').json()]

def test_usage_stats():
    """Test retrieving usage statistics."""
    periods = ["minutely", "hourly", "daily", "weekly", "monthly"]
    
    for period in periods:
        response = requests.get(f'{ADMIN_URL}/usage/{period}')
        assert response.status_code == 200, f"Failed to get {period} usage stats"
        
        stats = response.json()
        assert isinstance(stats, list), f"Expected list for {period} stats"
        if stats:  # Stats might be empty
            assert isinstance(stats[0], dict), f"Expected dict items in {period} stats"

def test_invalid_token_operations():
    """Test invalid token operations."""
    # Test creating invalid token
    response = requests.post(f'{ADMIN_URL}/tokens', json={"tokens": {"": "invalid"}})
    assert response.status_code != 200, "Should reject empty token"
    
    # Test token that's too short
    short_token = "a" * 31  # 31 characters
    response = requests.post(f'{ADMIN_URL}/tokens', json={"tokens": {short_token: "short_token_user"}})
    assert response.status_code == 400, "Should reject token shorter than 32 characters"
    assert "Token is too short" in response.text, "Error message should indicate token is too short"
    
    # Test deleting non-existent token
    response = requests.delete(f'{ADMIN_URL}/tokens', json={"tokens": ["non-existent-token"]})
    assert response.status_code == 200, "Deleting non-existent token should succeed"

def test_static_assets():
    """Test serving of static assets."""
    # Test index.html
    response = requests.get(f'{ADMIN_URL}/')
    assert response.status_code == 200
    assert 'text/html' in response.headers['Content-Type']
    assert '<title>Burgonet Gateway</title>' in response.text
    
    # Test logo.png
    response = requests.get(f'{ADMIN_URL}/logo.png')
    assert response.status_code == 200
    assert 'image/png' in response.headers['Content-Type']
    assert len(response.content) > 0

def test_invalid_routes():
    """Test handling of invalid routes."""
    # Test non-existent route
    response = requests.get(f'{ADMIN_URL}/nonexistent')
    assert response.status_code == 404
    assert response.json()['error'] == 'Not Found'
    
    # Test invalid method
    response = requests.post(f'{ADMIN_URL}/usage')
    assert response.status_code == 404

def test_invalid_json():
    """Test handling of invalid JSON requests."""
    # Test malformed JSON
    response = requests.post(
        f'{ADMIN_URL}/tokens',
        data='{"invalid": json}',
        headers={'Content-Type': 'application/json'}
    )
    assert response.status_code == 400
    assert 'Invalid JSON' in response.text

def test_usage_stats_edge_cases():
    """Test edge cases for usage statistics."""
    # Test empty usage stats
    response = requests.get(f'{ADMIN_URL}/usage')
    assert response.status_code == 200
    assert isinstance(response.json(), list)
    
    # Test invalid period
    response = requests.get(f'{ADMIN_URL}/usage/invalid')
    assert response.status_code == 404
