
import pandas as pd
import os

base_path = os.path.dirname(os.path.dirname(__file__))

df = pd.read_csv(
    os.path.join(base_path, "securitylogs.csv")
)

df["Id"] = pd.to_numeric(df["Id"], errors="coerce")

event_names = {
    4624: "Successful Login",
    4625: "Failed Login",
    4634: "Account Logoff",
    4648: "Explicit Credentials Used",
    4672: "Special Privileges Assigned",
    4720: "User Account Created",
    4722: "User Account Enabled",
    4726: "User Account Deleted",
    4732: "Group Membership Changed",
    4740: "Account Locked Out",
    1102: "Security Log Cleared"
}

summary = df["Id"].value_counts().rename_axis(
    "Event ID"
).reset_index(name="Count")

summary["Event Description"] = (
    summary["Event ID"].map(event_names)
    .fillna("Other Event")
)

summary["Investigation Status"] = summary["Event ID"].map(
    lambda x: "Requires Review"
    if x in [4625, 4648, 4672, 4720, 4732, 4740, 1102]
    else "Informational"
)

output_path = os.path.join(
    base_path, "security_investigation_report.csv"
)

summary.to_csv(output_path, index=False)

print("\n===== FINAL REPORT GENERATED =====")
print(summary.to_string(index=False))
print("\nSaved to:", output_path)
