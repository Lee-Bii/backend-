# backend-<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>System Log Monitor</title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet" />
  <link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.0/font/bootstrap-icons.css" rel="stylesheet" />
  <style>
    :root { --bs-dark-rgb: 33,37,41; }
    .dark-mode {
      background-color: #212529 !important;
      color: #f8f9fa !important;
    }
    .dark-mode .table { --bs-table-bg: #2c3034; --bs-table-color: #f8f9fa; }
    .dark-mode .table-striped > tbody > tr:nth-of-type(odd) { --bs-table-accent-bg: #343a40; }
    .dark-mode .navbar { background-color: #1a1d20…
# app.py
from flask import Flask, jsonify, render_template
from flask_cors import CORS
import re
import os
from datetime import datetime
from collections import deque
import threading
import time
import requests  # <-- NEW: for IP geolocation

app = Flask(_name_)
CORS(app)

# === CONFIG ===
LOG_FILE = "/var/log/auth.log"
GEO_API = "http://ip-api.com/json/{}?fields=country,countryCode"
# === END CONFIG ===

LOG_CACHE = deque(maxlen=100)
LOCK = threading.Lock()

# Regex patterns
PATTERNS = {
    'failed': re.compile(
        r'(\w+\s+\d+\s+\d+:\d+:\d+)\s+\S+\s+sshd\[\d+\]:\s+'
        r'Failed password for (invalid user )?(\S+) from (\S+)'
    ),
    'accepted': re.compile(
        r'(\w+\s+\d+\s+\d+:\d+:\d+)\s+\S+\s+sshd\[\d+\]:\s+'
        r'Accepted password for (\S+) from (\S+)'
    ),
    'invalid': re.compile(
        r'(\w+\s+\d+\s+\d+:\d+:\d+)\s+\S+\s+sshd\[\d+\]:\s+'
        r'invalid user (\S+) from (\S+)'
    )
}

# === IP Geo Cache (avoid hitting API every time) ===
GEO_CACHE = {}

def get_geo(ip):
    if ip in ["127.0.0.1", "0.0.0.0", "::1"]:
        return "Local", "LOC"
    if ip in GEO_CACHE:
        return GEO_CACHE[ip]
    try:
        resp = requests.get(GEO_API.format(ip), timeout=3)
        data = resp.json()
        country = data.get("country", "Unknown")
        code = data.get("countryCode", "??")
        GEO_CACHE[ip] = (country, code)
        return country, code
    except:
        return "Unknown", "??"

def parse_line(line):
    line = line.strip()
    for event_type, pattern in PATTERNS.items():
        match = pattern.search(line)
        if match:
            groups = match.groups()
            timestamp_raw = " ".join(groups[0].split()[:3])
            try:
                dt = datetime.strptime(timestamp_raw + " " + str(datetime.now().year),
                                     "%b %d %H:%M:%S %Y")
                timestamp = dt.strftime("%Y-%m-%d %H:%M:%S")
            except:
                timestamp = timestamp_raw

            if event_type == 'failed':
                username = groups[2]
                ip = groups[3]
            elif event_type == 'accepted':
                username = groups[1]
                ip = groups[2]
            elif event_type == 'invalid':
                username = groups[1]
                ip = groups[2]
            else:
                continue

            country, code = get_geo(ip)

            return {
                "time": timestamp,
                "ip": ip,
                "username": username,
                "event": event_type.capitalize(),
                "country": country,
                "flag": code
            }
    return None

# === Log Tailer ===
def tail_log_file():
    if not os.path.exists(LOG_FILE): return
    with open(LOG_FILE, "r") as f:
        f.seek(0, 2)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.1)
                continue
            entry = parse_line(line)
            if entry:
                with LOCK:
                    LOG_CACHE.append(entry)

def load_initial_logs():
    if not os.path.exists(LOG_FILE): return
    with open(LOG_FILE, "r") as f:
        for line in f.readlines()[-500:]:
            entry = parse_line(line)
            if entry:
                with LOCK:
                    LOG_CACHE.append(entry)

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/logs")
def get_logs():
    with LOCK:
        logs = list(LOG_CACHE)
    return jsonify(logs)

if _name_ == "_main_":
    load_initial_logs()
    threading.Thread(target=tail_log_file, daemon=True).start()
    app.run(host="0.0.0.0", port=5000, debug=False)
