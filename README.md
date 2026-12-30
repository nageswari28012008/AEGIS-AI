
# 🛡️ AEGIS.AI
### Intelligent Enterprise Security Agent

**Detect. Correlate. Prioritize. Investigate.**

AEGIS.AI is an AI-assisted cybersecurity monitoring and incident investigation prototype built using Python and Streamlit.

It combines machine learning anomaly detection, rule-based risk assessment, event correlation, incident management, and a centralized Security Operations Center (SOC) dashboard.

![Python](https://img.shields.io/badge/Python-3.12-blue)
![Streamlit](https://img.shields.io/badge/Framework-Streamlit-red)
![Machine Learning](https://img.shields.io/badge/ML-Isolation%20Forest-purple)
![Status](https://img.shields.io/badge/Project-Prototype-success)

---

## 📌 Project Overview

AEGIS.AI is designed to demonstrate how security events can be analysed, prioritised, and investigated through a centralized dashboard.

The prototype processes locally generated synthetic security logs and identifies unusual activity using machine learning and rule-based detection.

It also provides incident tracking, investigation history, role-based access, and simulated incident response.

**Project scope:** Educational cybersecurity prototype using local synthetic data. It is not connected to live enterprise networks.

---

## 🎯 Project Objectives

- Identify suspicious security activities.
- Detect unusual behaviour using machine learning.
- Calculate risk scores based on security indicators.
- Correlate related security events.
- Generate and manage security incidents.
- Maintain investigation and audit records.
- Provide a centralized SOC dashboard.
- Demonstrate controlled incident response workflows.

---

## 🚀 Key Features

### 1. AI-Based Anomaly Detection
- Isolation Forest machine learning model.
- Detects unusual patterns in security log features.
- Classifies analysed events as normal or suspicious.

### 2. Seven-Factor Risk Assessment
Uses seven security indicators:

1. Failed login attempts.
2. Network connections.
3. Unique destinations.
4. Outbound data transfer.
5. New device activity.
6. Unusual access time.
7. Machine learning anomaly result.

Risk levels:
- LOW
- MEDIUM
- HIGH
- CRITICAL

### 3. Event Correlation
- Analyses related security events.
- Uses entity-based event grouping.
- Checks related activity within a 30-minute window.
- Identifies possible correlated security incidents.

### 4. Incident Management
- Incident generation and logging.
- Incident search and investigation.
- Incident status tracking.
- Incident history and audit records.

### 5. Security Dashboard
- Security overview.
- Threat severity monitoring.
- AI security analysis.
- Incident risk monitoring.
- ML threat detection.
- Event correlation monitoring.
- Live SOC monitoring interface.

### 6. Threat Intelligence and IOC Management
- Threat intelligence interface.
- Indicator of Compromise management.
- Security indicator monitoring.

### 7. Role-Based Access Control
- Administrator access.
- Analyst access.
- Role-restricted dashboard functionality.
- Protected user management.

### 8. Simulated Incident Response
- Incident response workflow.
- Administrator approval for response actions.
- Simulated response execution and recording.

---

## 🏗️ System Architecture

```mermaid
flowchart TD
    A["Synthetic Security Logs"] --> B["AI Detection Engine"]
    A --> C["Security Event Data"]

    B --> D["Isolation Forest Model"]
    D --> E["Anomaly Detection"]
    E --> F["Risk Assessment Engine"]

    C --> G["Event Correlation Engine"]
    G --> H["Incident Logger"]

    F --> I["Security Management"]
    H --> I

    I --> J["Incident Investigation"]
    I --> K["Threat Intelligence"]
    I --> L["IOC Management"]
    I --> M["Incident Response Simulation"]
    I --> N["Audit History"]

    J --> O["Streamlit SOC Dashboard"]
    K --> O
    L --> O
    M --> O
    N --> O
    F --> O
    H --> O
```

*Note: Risk assessment and event correlation are separate analysis paths in the current implementation.*

---

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Python 3.12 | Core programming language |
| Streamlit | Interactive dashboard |
| Pandas | Security data processing |
| Scikit-learn | Machine learning |
| Isolation Forest | Anomaly detection |
| Joblib | Model storage and loading |
| Plotly | Interactive visualizations |
| CSV | Local security data storage |

---

## 📂 Project Structure

```text
AEGIS.AI/
│
├── backend/
│   ├── api/
│   ├── detection/
│   ├── monitoring/
│   ├── response/
│   └── risk/
│
├── config/
│   └── access_control.py
│
├── dashboard/
│   ├── app.py
│   └── incident_response.py
│
├── data/
│   ├── incident_audit.py
│   ├── incident_manager.py
│   └── security_logs.csv
│
├── models/
│   └── aegis_anomaly_model.pkl
│
├── assets/
│
├── aegis_main.py
├── generate_logs.py
├── detect_event.py
├── event_correlation.py
├── incident_logger.py
├── risk_engine.py
├── train_model.py
├── live_log_generator.py
├── live_log_monitor.py
├── live_monitor.py
│
├── requirements.txt
├── .gitignore
└── README.md
```

---

## ⚙️ Installation and Setup

### Prerequisites

- Python 3.12
- Git
- Visual Studio Code (recommended)

### Step 1: Clone the Repository

```bash
git clone https://github.com/nageswari28012008/AEGIS-AI.git
```

### Step 2: Navigate to the Project

```bash
cd AEGIS-AI
```

### Step 3: Install Dependencies

```bash
py -3.12 -m pip install -r requirements.txt
```

### Step 4: Launch the Dashboard

```bash
py -3.12 -m streamlit run .\dashboard\app.py
```

### Step 5: Open in Browser

```text
http://localhost:8501
```

Streamlit may select another available port if the default port is already occupied.

---

## 🧪 Testing and Validation

The prototype has been tested for:

- Synthetic security log processing.
- Isolation Forest model integration.
- Anomaly detection.
- Risk score calculation.
- Event correlation.
- Incident creation and duplicate prevention.
- Incident status updates.
- Investigation audit history.
- Administrator and analyst access.
- Simulated incident response.
- Dashboard module navigation.

---

## 🔐 Security and Scope Limitations

AEGIS.AI is an educational prototype and not a production-ready enterprise security product.

Current limitations:

- Uses synthetic and local security data.
- Does not monitor a real enterprise network.
- Does not automatically block network traffic.
- Risk scores are rule-based indicators, not probabilities.
- Machine learning results require further independent evaluation.
- Authentication and response controls are prototype implementations.

---

## 🔮 Future Enhancements

- Real-time authorized log-source integration.
- Improved anomaly detection evaluation.
- Precision, recall, and false-positive analysis.
- Advanced threat intelligence integration.
- Stronger authentication and security controls.
- Automated testing.
- Improved incident response workflows.
- Production-grade database integration.

---

## 👩‍💻 Project Information

**Project Name:** AEGIS.AI

**Full Name:** Intelligent Enterprise Security Agent

**Domain:** Cybersecurity and Artificial Intelligence

**Category:** Security Monitoring and Incident Investigation

**Development Environment:** Python 3.12, VS Code

**Dashboard:** Streamlit

**Repository:** https://github.com/nageswari28012008/AEGIS-AI

---

## ⭐ Conclusion

AEGIS.AI demonstrates how machine learning, risk assessment, event correlation, and incident management can be combined into a centralized cybersecurity monitoring prototype.

The project provides practical exposure to cybersecurity automation, machine learning integration, security event analysis, and SOC dashboard development.

**AEGIS.AI — Detect. Correlate. Prioritize. Investigate.**

## Machine Learning Model Evaluation

AEGIS.AI uses the Isolation Forest algorithm to identify anomalous security activities.

### Dataset Information

| Metric | Value |
|---|---:|
| Total records | 1,000 |
| Training records | 800 |
| Testing records | 200 |
| Normal training records | 720 |
| Suspicious testing records | 20 |

### Model Performance

| Metric | Normal | Suspicious |
|---|---:|---:|
| Precision | 1.00 | 0.45 |
| Recall | 0.87 | 1.00 |
| F1-Score | 0.93 | 0.62 |

**Overall Accuracy: 88%**

### Confusion Matrix

| Actual / Predicted | Normal | Suspicious |
|---|---:|---:|
| Normal | 156 | 24 |
| Suspicious | 0 | 20 |

### Evaluation Observations

- The model correctly identified all 20 suspicious test records.
- 24 normal records were incorrectly classified as suspicious.
- Suspicious activity recall reached 100%.
- Suspicious activity precision was 45%.

### Limitations

The model was evaluated using a synthetic security dataset. These results demonstrate prototype performance and do not guarantee detection accuracy in real-world enterprise networks.

Further evaluation using independent real-world datasets is required.

## Dashboard Screenshots

### 1. Security Overview
![Security Overview](portfolio_screenshots/01_security_overview.png)

### 2. Incident Management
![Incident Management](portfolio_screenshots/02_incident_management.png)

### 3. AI Security Analysis
![AI Security Analysis](portfolio_screenshots/03_ai_security_analysis.png)

### 4. Live SOC Monitoring
![Live SOC Monitoring](portfolio_screenshots/04_live_soc_monitoring.png)

### 5. Advanced Security Analytics
![Advanced Security Analytics](portfolio_screenshots/05_advanced_security_analytics.png)
