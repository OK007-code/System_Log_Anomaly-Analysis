
import pandas as pd
import os

# Load security logs
base_path = os.path.dirname(os.path.dirname(__file__))
file_path = os.path.join(base_path, "securitylogs.csv")

df = pd.read_csv(file_path)

# Convert timestamp
df["TimeCreated"] = pd.to_datetime(
    df["TimeCreated"], errors="coerce"
)

df["Id"] = pd.to_numeric(df["Id"], errors="coerce")

print("\n===== FAILED LOGIN TIMELINE =====")

# Extract failed logins
failed = df[df["Id"] == 4625].copy()

if failed.empty:
    print("No failed login events found.")

else:
    failed = failed.sort_values("TimeCreated")

    for _, row in failed.iterrows():
        print("\nTimestamp:", row["TimeCreated"])
        print("Event ID:", row["Id"])
        print("Description:", str(row["Message"])[:500])

# Event frequency by date
print("\n===== DAILY EVENT SUMMARY =====")

df["Date"] = df["TimeCreated"].dt.date

daily = df.groupby("Date").size()

print(daily)

# Save failed login report
failed.to_csv(
    os.path.join(base_path, "reports_failed_logins.csv"),
    index=False
)

print("\nTimeline analysis completed.")
