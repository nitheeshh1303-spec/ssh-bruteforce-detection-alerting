# ssh-bruteforce-detection-alerting
Automated SSH Brute Force Detection and Alerting System using Kali Linux
# SSH Brute Force Detection and Alerting System

## Project Overview

The SSH Brute Force Detection and Alerting System is a cybersecurity project designed to detect unauthorized SSH login attempts by monitoring Linux authentication logs. The system identifies repeated failed login attempts from the same source IP address and generates alerts when a predefined threshold is exceeded, helping security teams detect and respond to potential brute force attacks in real time.

## Objectives

- Monitor SSH authentication activity.
- Detect brute force attack patterns.
- Identify suspicious source IP addresses.
- Generate alerts for security incidents.
- Improve visibility into unauthorized access attempts.

## Features

- Real-time SSH log monitoring
- Detection of failed SSH login attempts
- Source IP address tracking
- Configurable alert threshold
- Automated alert generation
- Incident logging and reporting
- Compatible with Kali Linux and other Linux distributions

## Technologies Used

- Python
- Linux (Kali Linux)
- OpenSSH
- System Authentication Logs
- Regular Expressions (Regex)
- rsyslog / syslog

## Working Principle

1. The system continuously monitors SSH authentication logs.
2. Failed login attempts are extracted and analyzed.
3. The source IP address of each failed attempt is identified.
4. The number of failed attempts from each IP is tracked.
5. When the number of failed attempts exceeds the configured threshold, an alert is generated.
6. Security-relevant information is recorded for further investigation.

## Security Use Cases

- Detection of SSH brute force attacks
- Monitoring unauthorized access attempts
- Early warning for credential-based attacks
- Support for Security Operations Center (SOC) monitoring
- Incident detection and response activities

## Skills Demonstrated

- Cybersecurity Monitoring
- Threat Detection
- Log Analysis
- Incident Response
- Linux Administration
- Python Scripting
- Security Event Analysis
- SSH Security

## Learning Outcomes

Through this project, I gained hands-on experience in:

- Analyzing Linux authentication logs
- Detecting brute force attack patterns
- Developing security automation scripts
- Implementing alerting mechanisms
- Understanding SSH security threats
- Applying cybersecurity monitoring techniques

## Future Enhancements

- Email Alert Integration
- Telegram Alert Notifications
- Web-Based Dashboard
- SIEM Integration
- IP Reputation Checking
- Automated IP Blocking
- Real-Time Threat Intelligence Integration

## Conclusion

This project demonstrates the practical implementation of security monitoring and threat detection techniques by identifying SSH brute force attacks and generating timely alerts. It highlights fundamental cybersecurity concepts such as log analysis, attack detection, incident monitoring, and security automation, making it relevant for SOC Analyst, Cybersecurity Analyst, and Information Security roles.

## Author

Nitheesh A

Cybersecurity Enthusiast | SOC Analyst Aspirant | Security Researcher
