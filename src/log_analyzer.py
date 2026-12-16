
import pandas as pd
import os

print("=" * 45)
print("       SYSTEM LOG ANALYSIS")
print("=" * 45)

# Load Security Logs
base_path = os.path.dirname(os.path.dirname(__file__))
file_path = os.path.join(base_path, "securitylogs.csv")

df = pd.read_csv(file_path)

# Convert Event ID
df["Id"] = pd.to_numeric(df["Id"], errors="coerce")

# Convert timestamps
df["TimeCreated"] = pd.to_datetime(
    df["TimeCreated"], errors="coerce"
)

print("\n1. TOTAL SECURITY EVENTS")
print("Total Events:", len(df))

print("\n2. EVENT ID SUMMARY")
print(df["Id"].value_counts().head(15))

print("\n3. LOG DATE RANGE")
print("First Event:", df["TimeCreated"].min())
print("Last Event:", df["TimeCreated"].max())

print("\n4. EVENT LEVEL SUMMARY")
print(df["LevelDisplayName"].value_counts())

print("\n5. FIRST FIVE RECORDS")
print(df.head().to_string(index=False))

print("\nANALYSIS COMPLETED")
