"""Sample file with intentional issues for testing CodeSight action."""

import os

# Security issues
password = "SuperSecret123!"
api_key = "sk-1234567890abcdef1234567890abcdef"

def process_input(user_data):
    # Command injection
    os.system(f"echo {user_data}")

    # SQL injection
    cursor.execute("SELECT * FROM users WHERE id = " + user_data)

    # Eval usage
    result = eval(user_data)
    return result

# Bug: mutable default
def add_item(item, items: list = []):
    items.append(item)
    return items

# Bug: empty except
try:
    risky_operation()
except:
    pass

# Quality: magic number
if count > 1000:
    print("Too many items")

# Quality: TODO
# TODO: fix this before production
