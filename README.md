# thescan

AI-powered static code analysis and security scanning tool, built on top of the `theagent` framework. Deeply inspects local files or cloned Git repositories for malicious intents, security vulnerabilities, and securely manages the evaluation history to be fully resilient against interruptions.

## Features

- **AI-Powered Analysis**: Uses LLMs to understand code context and detect subtle vulnerabilities
- **Multiple Targets**: Scan local directories or remote Git repositories
- **Incremental Scanning**: Tracks scanned files to resume after interruptions
- **Detailed Reports**: Generates markdown vulnerability reports for each issue found
- **Smart Filtering**: Ignores binary files, large files, and common non-source directories

## Installation

```bash
pip install thescan
```

## Setup

Create a `.env` file in your working directory:

```bash
PROVIDER=openai
OPENAI_API_KEY=your_api_key_here
```

## CLI Usage

```bash
# Scan a remote Git repository
thescan https://github.com/username/repo

# Scan a local directory
thescan ./my-project

# Custom reports directory
thescan ./my-project --reports-dir ./security-reports
```

## Python Integration

```python
from thescan import Scanner

scanner = Scanner(target="https://github.com/some/repo")
scanner.run()
```

## How It Works

1. **Target Resolution**: Clones Git repos or resolves local paths
2. **File Discovery**: Walks the directory tree, filtering out binaries and ignored dirs
3. **AI Analysis**: Sends each file to the `theagent` LLM with a security-focused system prompt
4. **Report Generation**: Creates markdown reports for any vulnerabilities found
5. **Progress Tracking**: Saves scanned file state to resume interrupted scans

## What It Detects

- Malicious code (data exfiltration, telemetry, backdoors)
- Security vulnerabilities (SQL injection, XSS, RCE, CSRF)
- Hardcoded credentials and exposed API keys
- Insecure practices and configurations

## License

MIT
