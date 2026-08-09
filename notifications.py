"""Multi-channel notifications (ezXSS-style): Slack, Discord, Telegram,
and a generic webhook. Fired when a blind XSS payload executes so you learn
about it even when you're not watching the dashboard.

Settings shape (all optional):
  {
    "slack_webhook":   "https://hooks.slack.com/services/...",
    "discord_webhook": "https://discord.com/api/webhooks/...",
    "telegram_token":  "123:ABC",
    "telegram_chat":   "123456",
    "webhook_url":     "https://your-endpoint/hook"   # gets raw JSON
  }
"""

import json
import threading

import requests


def _post(url, payload=None, json_body=None):
    try:
        requests.post(url, data=payload, json=json_body, timeout=8)
    except Exception:
        pass  # never let alerting break the collector


def _text(event):
    field = event.get("field") or f"token {event.get('token','?')}"
    url = event.get("exec_url") or "(DNS-only, no URL)"
    return (
        "🎯 Blind XSS fired!\n"
        f"• Injection point: {field}\n"
        f"• Vulnerable URL: {url}\n"
        f"• Protocol: {event.get('protocol','?')}\n"
        f"• Source IP: {event.get('remote_addr','?')}\n"
        f"• Capture: {'yes (screenshot+DOM)' if event.get('has_capture') else 'no'}"
    )


def notify(settings, event):
    """Fire all configured channels in the background (non-blocking)."""
    if not settings:
        return
    text = _text(event)

    def run():
        if settings.get("slack_webhook"):
            _post(settings["slack_webhook"], json_body={"text": text})
        if settings.get("discord_webhook"):
            _post(settings["discord_webhook"], json_body={"content": text})
        if settings.get("telegram_token") and settings.get("telegram_chat"):
            _post(
                f"https://api.telegram.org/bot{settings['telegram_token']}/sendMessage",
                json_body={"chat_id": settings["telegram_chat"], "text": text},
            )
        if settings.get("webhook_url"):
            _post(settings["webhook_url"], json_body=event)

    threading.Thread(target=run, daemon=True).start()
