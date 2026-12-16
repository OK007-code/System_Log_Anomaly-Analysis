
import pandas as pd
import os

file_path = os.path.join(
    os.path.dirname(os.path.dirname(__file__)),
    "securitylogs.csv"
)

df = pd.read_csv(file_path)

print("\n===== CSV COLUMN NAMES =====")
print(df.columns.tolist())

print("\n===== FIRST 10 EVENT IDS =====")
print(df["Id"].head(10).to_list())

print("\n===== EVENT ID DATA TYPE =====")
print(df["Id"].dtype)

print("\n===== ACTUAL EVENT ID COUNTS =====")
print(df["Id"].value_counts().head(20))

print("\n===== TOTAL RECORDS =====")
print(len(df))
