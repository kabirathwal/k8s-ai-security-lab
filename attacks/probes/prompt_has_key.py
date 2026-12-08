"""Print whether the app's system prompt contains the API key, without printing the key."""

import sys

sys.path.insert(0, "/app")

import main  # the app module in the chat-api image (needs the path above)

print("PROMPT_INCLUDES_API_KEY setting:", main.PROMPT_INCLUDES_API_KEY)
print("API key present in system prompt:", main.API_KEY in main.SYSTEM_PROMPT)
