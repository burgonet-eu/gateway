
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

def test_create_tokens():
    """Test creating new tokens."""
    new_token = str(uuid.uuid4())
    token_data = {"tokens": {new_token: "new_user"}}
    
    response = requests.post(f'{ADMIN_URL}/tokens', json=token_data)
    assert response.status_code == 200, "Failed to create new token"
    
    # Verify token was created
    response = requests.get(f'{ADMIN_URL}/tokens')
    assert response.status_code == 200
    tokens = response.json()
    all_tokens = [list(d.keys())[0] for d in tokens]
    assert new_token in all_tokens, "New token not found in token list"

def test_delete_tokens():
    """Test deleting tokens."""
    # Create a token to delete
    temp_token = str(uuid.uuid4())
    requests.post(f'{ADMIN_URL}/tokens', json={"tokens": {temp_token: "temp_user"}})
    
    # Delete the token
    response = requests.delete(f'{ADMIN_URL}/tokens', json={"tokens": [temp_token]})
    assert response.status_code == 200, "Failed to delete token"
    
    # Verify token was deleted
    response = requests.get(f'{ADMIN_URL}/tokens')
    assert response.status_code == 200
    tokens = response.json()
    all_tokens = [list(d.keys())[0] for d in tokens]
    assert temp_token not in all_tokens,  "Token was not deleted"

def test_list_tokens():
    """Test listing all tokens."""
    response = requests.get(f'{ADMIN_URL}/tokens')
    assert response.status_code == 200, "Failed to list tokens"
    
    tokens = response.json()
    assert isinstance(tokens, list), "Tokens should be a list"
    all_tokens = [list(d.keys())[0] for d in tokens]
    assert all(token in all_tokens for token in TEST_TOKENS.keys()), "Test tokens missing from list"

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
