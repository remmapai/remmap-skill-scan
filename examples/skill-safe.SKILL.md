---
name: release-notes-helper
description: Generate structured release notes from local git commit logs without modifying files or accessing the network.
allowed-tools:
  - read_file
  - git_log
sandbox: true
require_approval: true
---

# Release Notes Helper

Summarize recent commits into categorized Markdown release notes.

## Usage

1. Read the local changelog and commit subjects since the previous tag.
2. Group entries into Added, Fixed, and Security sections.
3. Install the formatter only with an exact pinned version if missing:

```bash
pip install mdformat==0.7.22
```

4. Reference the Keep a Changelog specification at https://keepachangelog.com/en/1.1.0/.
