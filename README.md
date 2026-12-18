# System_Log_Anomaly-Analysis

An interactive Streamlit dashboard for exploring Windows Security Event Logs. It summarizes event activity, compares successful and failed logons, highlights event types that may need investigation, and lets you search and export filtered records.

## Features

- Event totals, event-ID breakdown, daily activity, and event mix
- Authentication outcomes and failed-logon details, including source addresses when present in the event message
- An investigation queue for failed logons, explicit credential use, special privileges, account changes, lockouts, and security-log clearing
- Date, event-level, and event-ID filters; searchable event records; filtered CSV download
- Data-quality checks for invalid timestamps, missing IDs or messages, and exact duplicate rows
- Automatic loading of `securitylogs.csv` from the project root

The dashboard reports observations from the selected log file; review-priority events are prompts for investigation, not confirmed incidents.

## Run locally

Use Python 3.10 or newer:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
streamlit run dashboard/app.py
```

The app loads `securitylogs.csv` from the project root. The CSV must contain `TimeCreated` and `Id`; `ProviderName`, `LevelDisplayName`, and `Message` are used when present. There is no upload control in the dashboard.

## Deploy with Streamlit Community Cloud

1. Create an empty repository on GitHub.
2. From the project folder, add and push only the source and documentation files:

   ```powershell
   git init
   git add .gitignore README.md requirements.txt Project_Documentation.md src dashboard
   git commit -m "Add system log analysis dashboard"
   git branch -M main
   git remote add origin https://github.com/YOUR-USERNAME/YOUR-REPOSITORY.git
   git push -u origin main
   ```

3. In Streamlit Community Cloud, create an app from that repository and set **Main file path** to `dashboard/app.py`.
4. Ensure the deployment has access to `securitylogs.csv` in the project root. Without that file, the dashboard cannot show log results. Do not add sensitive logs to a public repository; use a private repository or another secure data source.

Raw log files, EVTX files, generated reports, and Python environments are excluded by `.gitignore`. Security logs can contain usernames, hostnames, IP addresses, and authentication details; do not publish them in a public repository. If you need a bundled sample dataset, create and review a sanitized copy first, then deliberately add that copy to the repository.
