#!/usr/bin/env python3
"""
Parse windsurf.history.txt into a structured, sanitized JSON feed for the transparency dashboard.
Redacts: API keys, secrets, tokens, private keys, wallet seeds, mnemonics, credentials.
"""
import json
import re
from pathlib import Path
from datetime import datetime

HISTORY_PATH = Path("/Users/alep/Downloads/windsurf.history.txt")
OUTPUT_PATH = Path("/Users/alep/Downloads/profit-dashboard/history_data.json")

SECRET_PATTERNS = [
    (re.compile(r'api_key\s*=\s*["\'][^"\']+["\']', re.IGNORECASE), 'api_key = "***REDACTED***"'),
    (re.compile(r'api_secret\s*=\s*["\'][^"\']+["\']', re.IGNORECASE), 'api_secret = "***REDACTED***"'),
    (re.compile(r'["\']?[a-f0-9]{64}["\']?', re.IGNORECASE), '"***HEX64_REDACTED***"'),
    (re.compile(r'["\']?[a-f0-9]{40}["\']?', re.IGNORECASE), '"***HEX40_REDACTED***"'),
    (re.compile(r'["\']?[a-f0-9]{32}["\']?', re.IGNORECASE), '"***HEX32_REDACTED***"'),
    (re.compile(r'secret[=:]\s*["\'][^"\']+["\']', re.IGNORECASE), 'secret = "***REDACTED***"'),
    (re.compile(r'token[=:]\s*["\'][^"\']+["\']', re.IGNORECASE), 'token = "***REDACTED***"'),
    (re.compile(r'key[=:]\s*["\'][^"\']{16,}["\']', re.IGNORECASE), 'key = "***REDACTED***"'),
    (re.compile(r'private[_\-]?key\s*[=:]\s*["\'][^"\']+["\']', re.IGNORECASE), 'private_key = "***REDACTED***"'),
    (re.compile(r'password\s*[=:]\s*["\'][^"\']+["\']', re.IGNORECASE), 'password = "***REDACTED***"'),
    (re.compile(r'mnemonic\s*[=:]\s*["\'][^"\']+["\']', re.IGNORECASE), 'mnemonic = "***REDACTED***"'),
    (re.compile(r'seed\s*[=:]\s*["\'][^"\']+["\']', re.IGNORECASE), 'seed = "***REDACTED***"'),
    (re.compile(r'Bearer\s+[a-zA-Z0-9_\-\.]+', re.IGNORECASE), 'Bearer ***REDACTED***'),
    (re.compile(r'basic\s+[a-zA-Z0-9=]+', re.IGNORECASE), 'Basic ***REDACTED***'),
]

EMAIL_PATTERN = re.compile(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+')
IP_PATTERN = re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b')

def sanitize(text: str) -> str:
    for pattern, replacement in SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    text = EMAIL_PATTERN.sub('***EMAIL_REDACTED***', text)
    text = IP_PATTERN.sub('***IP_REDACTED***', text)
    # Redact home directory paths for privacy
    text = text.replace('/Users/alep/', '~/')
    return text

def classify_block(lines):
    text = '\n'.join(lines)
    # User prompt detection
    if lines and not lines[0].startswith(' ') and not lines[0].startswith('\t') and not lines[0].startswith('Command'):
        if any(k in text for k in ['?', 'Can you', 'Please', 'fix', 'create', 'run', 'make', 'show', 'extract', 'build']):
            return 'prompt'
    # Terminal command
    if any(l.startswith('Command ') for l in lines):
        return 'terminal'
    # File edit
    if any(l.endswith('.py') or l.endswith('.js') or l.endswith('.ts') or l.endswith('.tsx') or l.endswith('.json') or l.endswith('.md') or l.endswith('.html') for l in lines[:3]):
        if any(k in text for k in ['+', '-', 'new', 'edit']):
            return 'file_edit'
    # Response / explanation
    if any(l.startswith('✅') or l.startswith('🔧') or l.startswith('🚀') or l.startswith('❌') or l.startswith('📊') or l.startswith('🛡️') for l in lines):
        return 'response'
    if any(l.startswith('I ') or l.startswith('Let me') or l.startswith('Perfect!') or l.startswith('Here') for l in lines):
        return 'response'
    # Traceback / error
    if any(l.startswith('Traceback') or l.startswith('  File ') or l.startswith('    ') for l in lines):
        return 'error'
    # Default
    return 'log'

def parse_history():
    raw = HISTORY_PATH.read_text(encoding='utf-8', errors='ignore')
    # Split into blocks separated by blank lines or Feedback/Command markers
    blocks = []
    current = []
    for line in raw.splitlines():
        stripped = line.rstrip()
        if stripped == '':
            if current:
                blocks.append(current)
                current = []
        elif stripped in ('Feedback submitted', 'Configure', 'Using legacy terminal', '%'):
            if current:
                blocks.append(current)
                current = []
            # Skip these meta lines unless they follow content
        else:
            current.append(stripped)
    if current:
        blocks.append(current)

    interactions = []
    for idx, block in enumerate(blocks):
        if not block:
            continue
        btype = classify_block(block)
        content = sanitize('\n'.join(block))
        interactions.append({
            'id': idx + 1,
            'type': btype,
            'lines': len(block),
            'timestamp': datetime.utcnow().isoformat() + 'Z',  # placeholder since log lacks real timestamps
            'content': content,
        })

    # Build stats
    stats = {
        'total_blocks': len(interactions),
        'prompts': sum(1 for i in interactions if i['type'] == 'prompt'),
        'responses': sum(1 for i in interactions if i['type'] == 'response'),
        'file_edits': sum(1 for i in interactions if i['type'] == 'file_edit'),
        'terminal_commands': sum(1 for i in interactions if i['type'] == 'terminal'),
        'errors': sum(1 for i in interactions if i['type'] == 'error'),
        'total_lines': sum(i['lines'] for i in interactions),
    }

    SHELL_CMDS = {'cd', 'python', 'python3', 'pip', 'node', 'npm', 'yarn', 'mkdir', 'chmod', 'ls', 'cat', 'mv', 'cp', 'rm'}
    files = set()
    for i in interactions:
        if i['type'] == 'file_edit':
            first = i['content'].split('\n')[0].strip()
            # skip shell commands and things without dots
            if first in SHELL_CMDS:
                continue
            if '.' in first and not first.startswith('+') and not first.startswith('-'):
                # take first token
                token = first.split()[0]
                if token not in SHELL_CMDS:
                    files.add(token)
        # Also look for explicit file mentions in prompts/responses
        if i['type'] in ('prompt', 'response', 'log'):
            for match in re.finditer(r'\b[\w_\-]+\.(py|js|ts|tsx|json|md|html|css|yml|yaml|toml|txt|sh)\b', i['content']):
                files.add(match.group(0))

    # Extract mentioned coins / symbols
    coins = sorted(set(re.findall(r'\b[A-Z]{2,8}_USDT\b', raw)))

    return {
        'meta': {
            'generated_at': datetime.utcnow().isoformat() + 'Z',
            'source': 'windsurf.history.txt',
            'note': 'Secrets, emails, IPs, and absolute paths have been redacted for public publication.',
        },
        'stats': stats,
        'files_created_or_modified': sorted(files),
        'symbols_referenced': coins,
        'interactions': interactions,
    }

if __name__ == '__main__':
    data = parse_history()
    OUTPUT_PATH.write_text(json.dumps(data, indent=2), encoding='utf-8')
    print(f"Wrote {len(data['interactions'])} interactions to {OUTPUT_PATH}")
    print(f"Stats: {json.dumps(data['stats'], indent=2)}")
