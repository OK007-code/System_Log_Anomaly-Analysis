SYSTEM LOG ANALYSIS
1. Abstract

System Log Analysis is a cybersecurity project designed to monitor and analyse Windows Security Event Logs. The project uses Python to process log data, identify important security events, detect unusual authentication patterns and generate investigation reports.

2. Introduction

System logs contain information about operating system activities, user authentication, account management and security-related events.

Analysing these logs helps identify unusual activities and supports cybersecurity monitoring and investigation.

3. Objectives
Collect Windows Security Event Logs.
Convert EVTX files into CSV format.
Analyse Windows Event IDs.
Identify failed login attempts.
Examine privileged account activities.
Analyse event timestamps.
Generate security recommendations.
Develop an interactive dashboard.
4. Technologies Used
Operating System: Windows
Programming Language: Python
IDE: Visual Studio Code
Dataset: Windows Security Event Logs
Libraries: Pandas, NumPy, Matplotlib, Seaborn, Streamlit and Plotly.
5. Methodology
Collect Windows Security Event Logs using Event Viewer.
Export logs in EVTX format.
Convert EVTX files into CSV format.
Load CSV data using Python Pandas.
Analyse important Windows Event IDs.
Identify failed login attempts and other security events.
Analyse event timestamps.
Generate security recommendations.
Visualize results using a Streamlit dashboard.
6. Event IDs Analysed
Event ID	Description
4624	Successful Login
4625	Failed Login
4634	Account Logoff
4648	Explicit Credentials Used
4672	Special Privileges Assigned
4720	User Account Created
4722	User Account Enabled
4726	User Account Deleted
4732	Security Group Membership Changed
4740	Account Locked Out
1102	Security Log Cleared
7. Results and Findings

The initial analysis of the collected Windows Security Logs identified:

563 successful login events.
4 failed login events.
79 account logoff events.
57 explicit credential usage events.
512 special privilege events.

Four failed login attempts were observed within a seven-second period. These events were selected for further investigation.

No account creation, account deletion, account lockout or security log clearing events were found in the analysed dataset.

8. Security Recommendations
Investigate repeated failed login attempts.
Verify privileged account activities.
Review explicit credential usage.
Monitor account management events.
Regularly review Windows Security Logs.
Maintain appropriate security auditing.
9. Conclusion

The System Log Analysis project demonstrates how Windows Security Event Logs can be collected, processed and analysed using Python.

The project identifies important security events, examines authentication failures, provides investigation recommendations and presents findings through an interactive dashboard.

This approach supports basic security monitoring and helps improve awareness of unusual system activities.

10. Future Scope
Real-time log monitoring.
Advanced anomaly detection.
Automated email alerts.
Integration with SIEM platforms.
Machine learning-based security analysis.