import os
import re
import json
import asyncio
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests
import discord
from discord import app_commands
from discord.ext import commands
from dotenv import load_dotenv
from openai import OpenAI

load_dotenv()

# ---------- Config ----------
DISCORD_BOT_TOKEN = os.getenv("DISCORD_KEY")
OPENROUTER_KEY = os.getenv("OPENROUTER_KEY")
URLHAUS_KEY = os.getenv("URLHAUS_KEY")
GOOGLE_KEY = os.getenv("GOOGLE_SAFEBROWSING_KEY")

if not OPENROUTER_KEY:
    raise ValueError("DISCORD_KEY (OpenRouter key) is not set in .env")
if not DISCORD_BOT_TOKEN:
    raise ValueError("DISCORD_BOT_TOKEN is not set in .env")

ai_client = OpenAI(
    base_url="https://openrouter.ai/api/v1",
    api_key=OPENROUTER_KEY,
    default_headers={
        "HTTP-Referer": "https://scam-checker.example",
        "X-OpenRouter-Title": "Scam Checker",
    },
)

intents = discord.Intents.default()
bot = commands.Bot(command_prefix="!", intents=intents)

# ----------  Follow redirects ----------
def follow_redirects(url: str, max_hops: int = 10) -> list[str]:
    chain = [url]
    current = url
    headers = {"User-Agent": "Mozilla/5.0 (compatible; ScamChecker/2.0)"}
    for _ in range(max_hops):
        try:
            resp = requests.head(
                current, allow_redirects=False, timeout=5,
                headers=headers, verify=False,
            )
            if resp.is_redirect:
                current = resp.headers["Location"]
                if current.startswith("/"):
                    parsed = urlparse(chain[-1])
                    current = f"{parsed.scheme}://{parsed.netloc}{current}"
                chain.append(current)
            else:
                break
        except Exception:
            break
    return chain

# ---------- Domain age via RDAP ----------
def get_domain_age(domain: str) -> dict | None:
    try:
        r = requests.get(f"https://rdap.org/domain/{domain}", timeout=10)
        if r.status_code != 200:
            return None
        data = r.json()
        for event in data.get("events", []):
            if event.get("eventAction") == "registration":
                reg_date = datetime.fromisoformat(
                    event["eventDate"].replace("Z", "+00:00")
                )
                age = (datetime.now(timezone.utc) - reg_date).days
                return {"registered": reg_date.strftime("%Y-%m-%d"), "age_days": age}
    except Exception:
        pass
    return None

# ----------  Homoglyph / typosquat check ----------
def check_homoglyphs(domain: str) -> dict:
    result = {"punycode": False, "non_ascii": False, "typosquat": False}
    if "xn--" in domain:
        result["punycode"] = True
    if any(ord(ch) > 127 for ch in domain):
        result["non_ascii"] = True
    suspicious = domain.replace("1", "l").replace("0", "o")
    if suspicious != domain and re.search(r"[a-z]", suspicious):
        result["typosquat"] = True
    return result

# ----------  URLhaus ----------
def check_urlhaus(url: str) -> str | None:
    if not URLHAUS_KEY:
        return None
    try:
        r = requests.post(
            "https://urlhaus-api.abuse.ch/v1/url/",
            data={"url": url},
            headers={"Auth-Key": URLHAUS_KEY},
            timeout=10,
        )
        if r.status_code == 200:
            j = r.json()
            if j.get("query_status") == "ok":
                return j.get("url_status", "listed")
    except Exception:
        pass
    return None

# ---------- Google Safe Browsing ----------
def check_google_safebrowsing(url: str) -> bool | None:
    if not GOOGLE_KEY:
        return None
    try:
        payload = {
            "client": {"clientId": "scam-checker", "clientVersion": "2.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }
        r = requests.post(
            f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GOOGLE_KEY}",
            json=payload, timeout=10,
        )
        return bool(r.json().get("matches"))
    except Exception:
        return None

# ---------- AI verdict via OpenRouter ----------
def get_ai_verdict(facts: dict) -> str:
    prompt = f"""You are a cybersecurity expert. Based on the facts below, write a short verdict (2-3 sentences) on whether this link is a scam/phishing. Rely on the concrete numbers and observations — avoid generic statements.

Facts:
{json.dumps(facts, ensure_ascii=False, indent=2)}

Verdict (in English):"""
    try:
        completion = ai_client.chat.completions.create(
            model="openai/gpt-4o-mini",
            messages=[{"role": "user", "content": prompt}],
            temperature=0.3,
            max_tokens=200,
        )
        return completion.choices[0].message.content.strip()
    except Exception as e:
        return f"⚠️ Could not get an AI verdict: {e}"

# ---------- Slash command ----------
@bot.event
async def on_ready():
    await bot.tree.sync()
    print(f"Logged in as {bot.user}")

@bot.tree.command(name="scan", description="Scan a link for phishing/scam signals")
@app_commands.describe(url="Full URL including https://")
async def scan(interaction: discord.Interaction, url: str):
    if not (url.startswith("http://") or url.startswith("https://")):
        await interaction.response.send_message(
            "❌ Please send a full URL starting with http:// or https://",
            ephemeral=True,
        )
        return

    await interaction.response.defer(thinking=True)

    def _collect():
        chain = follow_redirects(url)
        final_url = chain[-1]
        parsed = urlparse(final_url)
        domain = parsed.netloc or parsed.path.split("/")[0]
        domain_info = get_domain_age(domain)
        homoglyphs = check_homoglyphs(domain)
        urlhaus = check_urlhaus(final_url)
        gsb = check_google_safebrowsing(final_url)
        facts = {
            "original_url": url,
            "final_url": final_url,
            "redirect_chain": chain,
            "redirect_count": len(chain) - 1,
            "domain": domain,
            "domain_age_days": domain_info["age_days"] if domain_info else None,
            "domain_registered": domain_info["registered"] if domain_info else None,
            "homoglyph_checks": homoglyphs,
            "urlhaus_status": urlhaus,
            "google_safe_browsing_match": gsb,
        }
        return facts

    facts = await asyncio.to_thread(_collect)
    verdict = await asyncio.to_thread(get_ai_verdict, facts)

    lines = [
        " **Facts:**",
        f"• Redirects: {facts['redirect_count']}",
        f"• Final domain: `{facts['domain']}`",
    ]
    if facts["domain_registered"]:
        lines.append(
            f"• Domain registered: {facts['domain_registered']} "
            f"({facts['domain_age_days']} days ago)"
        )
    else:
        lines.append("• Domain age: could not determine")

    h = facts["homoglyph_checks"]
    if h["punycode"]:
        lines.append("!! Punycode detected (possible IDN attack)")
    if h["non_ascii"]:
        lines.append("!! Domain contains non-ASCII characters")
    if h["typosquat"]:
        lines.append("!! Looks like typosquatting (digits instead of letters)")

    if facts["urlhaus_status"]:
        lines.append(f"• URLhaus: `{facts['urlhaus_status']}`")
    if facts["google_safe_browsing_match"] is not None:
        state = "!!! blacklisted" if facts["google_safe_browsing_match"] else "✅ clean"
        lines.append(f"• Google Safe Browsing: {state}")

    lines.append(f"\n**AI verdict:**\n{verdict}")
    await interaction.followup.send("\n".join(lines))

# ---------- Run ----------
if __name__ == "__main__":
    bot.run(DISCORD_BOT_TOKEN)