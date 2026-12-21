# AEGIS AI – Intelligent Enterprise Security Agent

AEGIS AI is a Python-based cybersecurity prototype designed to demonstrate automated security event analysis, anomaly detection, risk assessment, incident correlation, and simulated incident response.

## Project Overview

AEGIS AI analyzes synthetic security logs and identifies potentially suspicious activity using machine learning and rule-based risk scoring.

The project includes a Streamlit dashboard for monitoring incidents and reviewing security events.

## Key Features

- Synthetic security log generation
- Machine learning-based anomaly detection using Isolation Forest
- Rule-based risk scoring
- Security event correlation
- Incident creation and management
- Incident status tracking and audit trail
- Security analytics dashboard
- Threat intelligence indicator management
- Role-based access control (Admin and Analyst)
- Simulated incident response
- Security notifications and response history

## Technologies Used

- Python 3.12
- Pandas
- Scikit-learn
- Streamlit
- Plotly
- Joblib
- CSV and JSON data storage

## Project Structure

```text
AEGIS.AI/
├── backend/
├── config/
├── dashboard/
├── data/
├── models/
├── aegis_main.py
├── detect_event.py
├── event_correlation.py
├── generate_logs.py
├── incident_logger.py
├── risk_engine.py
├── train_model.py
├── test_incident_logger.py
├── security_events.csv
├── README.md
└── .gitignore
```

## Running the Project

1. Install Python 3.12.
2. Install the required dependencies:

```bash
pip install pandas scikit-learn joblib streamlit plotly streamlit-autorefresh
```

3. Run the Streamlit dashboard from the project root:

```bash
py -3.12 -m streamlit run dashboard/app.py
```

## Security and Testing

The prototype uses synthetic security data to demonstrate anomaly detection, risk scoring, incident correlation, access control, audit logging, and simulated response workflows.

## Important Disclaimer

AEGIS AI is an educational cybersecurity prototype.

It uses synthetic data and local simulation. It is not connected to live enterprise networks and does not perform real-world account suspension, network isolation, or automated threat containment.

It has not been validated for production security operations.

## Future Enhancements

- Improved machine learning evaluation using independent test datasets
- Real-time security log ingestion in an authorized environment
- Integration with SIEM platforms
- Enhanced threat intelligence feeds
- Advanced incident investigation and reporting
- Stronger authentication and security controls

---

**Developed as a cybersecurity learning and portfolio project.**
---

## 📸 Project Screenshots

### 1. Security Operations Dashboard
![Dashboard](screenshots/Screenshot%202026-12-21%20103850.png)

### 2. Security Analytics
![Security Analytics](screenshots/Screenshot%202026-12-21%20103905.png)

### 3. Incident Investigation
![Incident Investigation](screenshots/Screenshot%202026-12-21%20103918.png)

### 4. Incident Timeline
![Incident Timeline](screenshots/Screenshot%202026-12-21%20103928.png)

### 5. Threat Intelligence
![Threat Intelligence](screenshots/Screenshot%202026-12-21%20103939.png)

### 6. Incident Response
![Incident Response](screenshots/Screenshot%202026-12-21%20103950.png)