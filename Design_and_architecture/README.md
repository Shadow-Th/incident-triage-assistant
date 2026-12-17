# AI Incident Triage Assistant (Vertical Slice)

Runnable 2-hour vertical slice for triaging noisy incident alerts with evidence citations, explicit uncertainty reporting, safe mock tools, human-approval gates on high-impact actions, and JSONL trace logging.

## Run Instructions
```bash
git clone https://github.com/Shadow-Th/incident-triage-assistant.git
cd incident-triage-assistant
python -m venv .venv
.\.venv\Scripts\Activate.ps1  
python eval_runner.py