# Log Parser

A lightweight Python utility designed to ingest raw system and authentication logs, process them, and structure them into standardized JSON formats for Security Information and Event Management (SIEM) workflows and threat analysis.

## Features

* **Raw Log Ingestion:** Accepts direct file paths to process system logs efficiently.
* **Structured JSON Output:** Automatically normalizes unstructured text logs into clean, uniform JSON records stored locally.
* **Pipeline Ready:** Serves as a foundational data-ingestion layer for automated log analysis and security monitoring.

## Getting Started

### Prerequisites

* Python 3.x

### Usage

1. Clone the repository:
   ```bash
   git clone [https://github.com/Amisha-vinola-lobo/LOG-PARSER.git](https://github.com/Amisha-vinola-lobo/LOG-PARSER.git)
   cd LOG-PARSER

2. Run the parser script:
   ```bash
   python parser.py

3. When prompted for the log location, enter the file path without quotation marks (e.g., path/to/logfile.log).

