
import pandas as pd
import os

base_path = os.path.dirname(os.path.dirname(__file__))
file_path = os.path.join(base_path, "securitylogs.csv")

df = pd.read_csv(file_path)

df["Id"] = pd.to_numeric(df["Id"], errors="coerce")

print("\n===== SECURITY RISK ANALYSIS =====")

rules = {
    4625: (
        "Failed Login",
        "Investigate account and authentication details"
    ),
    4672: (
        "Special Privileges",
        "Verify whether privileged access was authorized"
    ),
    4648: (
        "Explicit Credentials",
        "Review the process and account involved"
    ),
    4720: (
        "Account Created",
        "Verify account creation authorization"
    ),
    4732: (
        "Group Membership Changed",
        "Review the group membership modification"
    ),
    1102: (
        "Security Log Cleared",
        "Investigate the log clearing event"
    )
}

for event_id, (name, action) in rules.items():

    count = (df["Id"] == event_id).sum()

    if count > 0:
        print("\nEvent:", name)
        print("Event ID:", event_id)
        print("Occurrences:", count)
        print("Follow-up:", action)

print("\n===== ANALYSIS FINISHED =====")
