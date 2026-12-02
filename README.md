# Micro-SOC
### Agentic AI-Powered Security Operations Center

Micro-SOC is an AI-powered Security Operations Center designed to detect, investigate, assess, and manage potential cybersecurity threats using rule-based detection, machine learning, and Generative AI.

The project provides a centralized dashboard where security alerts can be monitored, investigated, and managed through a simulated incident response workflow.

## Features

- **Log Ingestion:** Loads and processes security logs from sample datasets.
- **Rule-Based Detection:** Identifies suspicious activities using predefined detection rules.
- **ML-Based Anomaly Detection:** Detects unusual patterns in security logs using machine learning.
- **Alert Management:** Stores and manages generated security alerts using SQLite.
- **AI Investigation:** Uses Google Gemini to investigate alerts and generate explanations, severity assessments, and recommended actions.
- **SOC Dashboard:** Provides an interactive Streamlit dashboard for monitoring alerts and threat analytics.
- **Simulated Incident Response:** Supports recommended response actions and alert status management.
- **Duplicate Prevention:** Avoids storing duplicate alerts during repeated ingestion.

## System Architecture

```text
        Security Log Dataset
                 |
                 v
          Log Ingestion
                 |
          +------+------+
          |             |
          v             v
    Rule Detection   ML Detection
          |             |
          +------+------+
                 |
                 v
        Alert Generation
                 |
                 v
        Duplicate Checking
                 |
                 v
           SQLite Database
                 |
                 v
          Streamlit Dashboard
                 |
                 v
        Gemini AI Investigation
                 |
                 v
       Recommended Response
                 |
                 v
        Alert Status Management
```

## Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core development |
| Streamlit | Interactive dashboard |
| SQLite | Alert storage and persistence |
| Pandas | Log processing |
| Scikit-learn | ML-based anomaly detection |
| Google Gemini | AI-powered alert investigation |
| Pytest | Automated testing |
| Git & GitHub | Version control and collaboration |

## Project Structure

```text
Micro-SOC/
│
├── soc_dashboard.py
├── ingestion.py
├── agents.py
├── alert_schema.py
├── database.py
├── data_loader.py
├── detector.py
├── ml_detector.py
├── response.py
├── email_alert.py
├── main.py
│
├── data/
│   └── sample_logs.csv
│
├── tests/
│
├── docs/
│
├── requirements.txt
├── .gitignore
└── README.md
```

## Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/akankshakrishna2407/Micro-SOC.git
cd Micro-SOC
```

### 2. Create a virtual environment

```bash
python -m venv venv
```

Activate it on Windows:

```bash
venv\Scripts\activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure Gemini API

Create a `.env` file in the project root and add the Gemini API key using the environment variable name expected by `agents.py` or `config.py`.

Never commit your API key or `.env` file to GitHub.

### 5. Run the application

```bash
streamlit run soc_dashboard.py
```

Open the local URL displayed in your terminal to access the dashboard.

## Testing

Run the automated test suite using:

```bash
python -m pytest -q
```

The project currently has **27 passing automated tests**.

## Current Scope and Limitations

- The project currently uses sample security logs.
- ML anomaly detection depends on the patterns present in the available dataset.
- Gemini investigation requires a valid API key and internet access.
- Incident response actions are simulated/recommended; the system does not automatically execute real actions on production infrastructure.

## Future Enhancements

- Real-time log ingestion.
- Integration with additional security data sources.
- More advanced anomaly detection models.
- Expanded incident response automation with approval controls.
- Deployment for continuous SOC monitoring.

## Team

**Team Name:** Robo Nexus

**Project:** Micro-SOC — Agentic AI-Powered Security Operations Center

---

*Developed as a cybersecurity project exploring the integration of machine learning, Generative AI, and security operations workflows.*