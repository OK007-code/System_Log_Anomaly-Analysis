
import pandas as pd
import os

base_path = os.path.dirname(os.path.dirname(__file__))
file_path = os.path.join(base_path, "securitylogs.csv")

df = pd.read_csv(file_path)

df["Id"] = pd.to_numeric(df["Id"], errors="coerce")

events = {
    4624: "Successful Login",
    4625: "Failed Login",
    4634: "Account Logoff",
    4648: "Explicit Credentials Used",
    4672: "Special Privileges Assigned",
    4720: "User Account Created",
    4722: "User Account Enabled",
    4726: "User Account Deleted",
    4732: "Security Group Membership Changed",
    4740: "Account Locked Out",
    1102: "Security Log Cleared"
}

print("\n===== SECURITY EVENT DETECTION =====")

for event_id, description in events.items():
    count = (df["Id"] == event_id).sum()

    print(f"{description}: {count}")

print("\n===== INVESTIGATION SUMMARY =====")

failed = df[df["Id"] == 4625]

if len(failed) > 0:
    print("Failed login events found:", len(failed))
else:
    print("No failed login events found in this dataset.")

account_creation = df[df["Id"] == 4720]
print("Account creation events:", len(account_creation))

log_clearing = df[df["Id"] == 1102]
print("Security log clearing events:", len(log_clearing))

print("\nDETECTION COMPLETED")