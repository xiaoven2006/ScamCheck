Discord Scam Checker Bot

A Discord bot that scans URLs for phishing and scam indicators. It combines redirect-chain analysis, domain registration age, homoglyph/typosquat detection, URLhaus, Google Safe Browsing, and an AI-generated verdict via OpenRouter.
Redirect chain tracing — follows up to 10 HTTP redirects and reports the final destination.
Domain age lookup — queries RDAP to find when the final domain was registered.
Homoglyph / typosquat detection — flags punycode (xn--), non-ASCII characters, and digit-for-letter substitutions (1 → l, 0 → o).
URLhaus check — optional; requires a URLhaus Auth-Key.
Google Safe Browsing — optional; requires a Google API key.
AI verdict — sends the collected facts to an LLM (via OpenRouter) and returns a short human-readable verdict.

Usage
Once the bot is running and invited to your server, use the slash command:

/scan url:https://example.com/suspicious-link