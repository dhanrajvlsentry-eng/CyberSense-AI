# CyberSense AI – Cyber Threat Investigation Assistant
## Complete Software Requirements Specification & Design Document

---

## SECTION 1: PRODUCT REQUIREMENTS DOCUMENT

### Executive Summary
CyberSense AI is an intelligent, offline-capable cybersecurity chatbot designed to assist in cyber threat investigation. It leverages local Machine Learning (ML) models and Natural Language Processing (NLP) to analyze incident descriptions, classify attack types, determine severity levels, and retrieve mitigation techniques from a local knowledge base. This system operates entirely without external AI APIs, ensuring maximum data privacy and security.

### Problem Statement
Security Operations Center (SOC) analysts and IT administrators often face a high volume of security alerts and incidents. Triaging these incidents, identifying the attack type, and finding the appropriate mitigation strategies can be time-consuming. Additionally, relying on cloud-based AI services for incident analysis poses severe data privacy and compliance risks.

### Objectives
- Automate the initial triage of cybersecurity incidents using NLP and ML.
- Accurately classify cyber attacks based on user-provided text descriptions.
- Operate 100% locally and offline without external API dependencies.
- Provide immediate, actionable mitigation recommendations.
- Serve as a comprehensive educational and operational tool for computer science and data science.

### Scope
The system will encompass a web-based frontend dashboard, a Python/Flask backend, a local SQLite database, and an ML/NLP pipeline for text classification and entity extraction. It will only handle cybersecurity-related queries.

### Users
- **Security Analysts:** To quickly triage and investigate incidents.
- **IT Administrators:** To get immediate mitigation steps for unusual network behavior.
- **Students/Researchers:** To learn about attack vectors and ML application in cybersecurity.

### Functional Requirements
- **FR1:** The system must accept text input describing a cybersecurity incident.
- **FR2:** The NLP module must preprocess the text (tokenization, stop-word removal, stemming/lemmatization).
- **FR3:** The ML model must predict the attack category based on the preprocessed text.
- **FR4:** The system must retrieve attack details, severity, and mitigation steps from the local SQLite database based on the ML prediction.
- **FR5:** The system must reject non-cybersecurity queries gracefully.
- **FR6:** Users must be able to view their past threat analysis history.

### Non-Functional Requirements
- **NFR1 (Privacy):** No data shall leave the local environment; 100% offline capability.
- **NFR2 (Performance):** The prediction and retrieval response time should be under 2 seconds.
- **NFR3 (Security):** The application must be secure against basic web vulnerabilities (SQLi, XSS).
- **NFR4 (Usability):** The UI must be professional, intuitive, and responsive.

### Use Cases
- **Use Case 1:** User reports an incident -> Chatbot classifies it -> Retrieves mitigation.
- **Use Case 2:** User views threat history -> Dashboard displays past analyses in a table/chart.
- **Use Case 3:** Admin updates knowledge base -> Database reflects new attack signatures.

### User Stories
- As a Security Analyst, I want to paste a log snippet or description so that I can quickly identify the type of attack.
- As an IT Admin, I want to see mitigation steps for a "DDoS" prediction so I can secure the server immediately.

### Success Criteria
- ML Model accuracy > 85% on the test dataset.
- System functions seamlessly without internet connectivity.
- Successful deployment on a local machine with all components running.

### Assumptions
- Users have a basic understanding of cybersecurity terms.
- The host machine has sufficient resources (CPU/RAM) to run local ML models.

### Constraints
- Strictly NO use of OpenAI, Gemini, Claude, or any paid/cloud AI services.
- Must run on localhost using open-source technologies.

---

## SECTION 2: COMPLETE SYSTEM ARCHITECTURE

### High Level Architecture
The system follows a classic 3-tier architecture integrated with an ML pipeline:
1. **Presentation Layer (Frontend):** HTML/CSS/JS with Chart.js for analytics.
2. **Application Layer (Backend):** Flask handling routing, business logic, NLP processing, and ML model inference.
3. **Data Layer (Database):** SQLite storing user data, threat history, and the attack knowledge base.

### Component Diagram

```mermaid
graph TD
    UI[Frontend Dashboard UI] --> API[Flask API]
    API --> NLP[NLP Preprocessing Engine]
    API --> DB[(SQLite Database)]
    NLP --> ML[Machine Learning Model]
    ML --> API
    API --> RE[Recommendation Engine]
    RE --> DB
    RE --> API
```

### Data Flow Diagram

```mermaid
flowchart TD
    A[User] -->|Input text incident| B[Chat Interface]
    B -->|POST /chat| C[Flask Backend]
    C --> D[NLP Processing: SpaCy/NLTK]
    D --> E[Feature Extraction: TF-IDF]
    E --> F[ML Prediction]
    F -->|Attack Category| G[Threat Database Search]
    G --> H[Recommendation Engine]
    H -->|Format Response| I[Response Generator]
    I -->|JSON Response| B
```

### System Workflow
1. **User** enters a query into the **Chat Interface**.
2. **NLP Processing** cleans the text, removes stop words, and standardizes vocabulary.
3. **Feature Extraction** converts the text into numerical vectors using TF-IDF.
4. **ML Prediction** feeds the vector into the trained classifier (e.g., Random Forest) to predict the attack class (e.g., "Brute Force").
5. The **Backend** queries the **Threat Database** for the predicted class to retrieve severity, indicators, and mitigations.
6. The **Recommendation Engine** structures the data.
7. The **Response Generator** sends the formatted mitigation plan back to the **User**.

---

## SECTION 3: TECH STACK

### Frontend
- **HTML5:** Semantic structure for the web app.
- **CSS3:** Custom styling, variables for dark theme, flexbox/grid for responsive layout.
- **JavaScript (Vanilla):** DOM manipulation, asynchronous API calls (Fetch API), handling UI state without heavy framework overhead.
- **Chart.js:** For visualizing threat history and analytics (e.g., pie charts of attack types) due to its simplicity and open-source nature.

### Backend
- **Python 3.x:** Primary language due to its unparalleled ecosystem for ML and NLP.
- **Flask:** Lightweight, micro web framework perfect for serving APIs and integrating seamlessly with Python ML libraries.

### Database
- **SQLite:** Serverless, file-based relational database. Perfect for localhost deployment, zero-configuration setup, and completely offline operation.

### Machine Learning
- **Scikit-Learn:** Industry standard for classical ML algorithms (Logistic Regression, Random Forest, XGBoost).
- **Pandas:** Data manipulation and analysis for preprocessing datasets.
- **NumPy:** High-performance mathematical operations on arrays and matrices.

### NLP
- **NLTK:** Comprehensive library for text processing (tokenization, stemming).
- **SpaCy:** Industrial-strength NLP for advanced tokenization, lemmatization, and entity recognition.

*Reasoning: All selected technologies are 100% open-source, run entirely locally, and perfectly align with the constraints of a standalone CS/DS Mini Project without relying on external cloud APIs.*

---

## SECTION 4: COMPLETE DATABASE DESIGN

### Entity-Relationship Diagram

```mermaid
erDiagram
    Users ||--o{ Threat_History : "has"
    Attack_Knowledge_Base ||--o{ Recommendations : "has"
    Attack_Knowledge_Base ||--o{ Threat_History : "predicted as"
```

### Table 1: Users
- **Purpose:** Stores user authentication and profile data.
- **Fields:**
  - `User_ID` (Integer, Primary Key, Auto Increment)
  - `Username` (Varchar, Unique, Not Null)
  - `Email` (Varchar, Unique, Not Null)
  - `Password` (Varchar, Hashed, Not Null)
  - `Role` (Varchar, Default 'Analyst')
  - `Created_Date` (DateTime, Default Current_Timestamp)

### Table 2: Threat_History
- **Purpose:** Logs every query made by the user and the system's prediction.
- **Fields:**
  - `Threat_ID` (Integer, Primary Key)
  - `User_ID` (Integer, Foreign Key references Users.User_ID)
  - `Attack_Type` (Varchar)
  - `Severity` (Varchar)
  - `User_Input` (Text)
  - `Prediction_Result` (Text)
  - `Timestamp` (DateTime)

### Table 3: Attack_Knowledge_Base
- **Purpose:** The core intelligence repository containing details of cyber attacks.
- **Fields:**
  - `Attack_ID` (Integer, Primary Key)
  - `Attack_Name` (Varchar, Unique)
  - `Description` (Text)
  - `Indicators` (Text)
  - `Severity_Level` (Varchar)
  - `Mitigation` (Text)
  - `Prevention` (Text)

### Table 4: Recommendations
- **Purpose:** Stores specific, actionable steps linked to attacks.
- **Fields:**
  - `Recommendation_ID` (Integer, Primary Key)
  - `Attack_ID` (Integer, Foreign Key references Attack_Knowledge_Base.Attack_ID)
  - `Action` (Text)
  - `Priority` (Integer)

### Table 5: System_Logs
- **Purpose:** Tracks application events for debugging and security auditing.
- **Fields:**
  - `Log_ID` (Integer, Primary Key)
  - `Event_Type` (Varchar)
  - `Event_Details` (Text)
  - `Timestamp` (DateTime)

---

## SECTION 5: CHATBOT KNOWLEDGE BASE DESIGN

### Knowledge Base Structure
The chatbot operates on an offline Knowledge Base (KB) populated via the `Attack_Knowledge_Base` table.

**Attack Categories Tracked:**
1. Phishing
2. Malware
3. Ransomware
4. SQL Injection
5. DDoS
6. Brute Force
7. Botnet
8. Insider Threat
9. Credential Theft
10. Normal Traffic (Safe)

**Data Structure per Category (Example: Brute Force):**
- **Description:** Repeated, rapid attempts to guess credentials.
- **Symptoms:** High volume of failed login logs from a single IP.
- **Indicators:** Event ID 4625 (Windows), multiple 401 HTTP errors.
- **Severity:** High
- **Prevention:** Implement account lockout policies, strong password requirements.
- **Mitigation:** Enable MFA, block source IP, reset targeted accounts.

### Retrieval Mechanism Workflow
```mermaid
flowchart TD
    A[User Query] --> B[ML Prediction Output e.g., 'Brute Force']
    B --> C[Keyword Matching & DB Search]
    C --> D[SELECT * FROM Attack_Knowledge_Base WHERE Attack_Name = 'Brute Force']
    D --> E[Retrieve Description, Severity, Mitigation]
    E --> F[Response Builder constructs chat bubble]
    F --> G[Final Answer sent to User]
```
If the ML model predicts "Safe/Normal", the DB retrieves the "Normal Traffic" record, advising that no immediate threat is detected.

---

## SECTION 6: MACHINE LEARNING MODULE

### ML Pipeline
1. **Dataset Sources:**
   - Datasets like CICIDS2017, UNSW-NB15, or KDD Cup 99 will be used. Textual descriptions of logs and alerts will be synthesized or extracted from these datasets to train the NLP model.
2. **Data Cleaning:** Lowercasing, removing punctuation, handling missing values.
3. **Feature Engineering:**
   - **NLP Preprocessing:** Tokenization via SpaCy, stop-word removal via NLTK, Lemmatization.
   - **TF-IDF Vectorization:** Converting text descriptions into numerical arrays representing term frequency-inverse document frequency.
4. **Training & Testing:** 80/20 train-test split.
5. **Prediction & Evaluation:** 
   - Metrics: Accuracy, Precision, Recall, F1 Score.

### Model Selection
Three models will be trained:
- **Logistic Regression:** Good baseline, fast.
- **Random Forest:** Handles non-linear data well, robust against overfitting.
- **XGBoost:** High performance, gradient-boosted trees.

**Best Model Recommendation:** **Random Forest** or **XGBoost**. They typically yield the highest F1 scores for multiclass text classification in security contexts.

### ML Workflow Diagram
```mermaid
flowchart LR
    A[Raw Dataset] --> B[Text Preprocessing]
    B --> C[TF-IDF Vectorizer]
    C --> D[Model Training]
    D --> E[Model Evaluation]
    E --> F[Save Model .pkl]
    F --> G[Flask Backend Integration]
```

---

## SECTION 7: BACKEND ARCHITECTURE

### Folder Structure
```text
backend/
├── app.py                 # Main Flask application entry point
├── routes/                # API route definitions (user, chat, analytics)
├── controllers/           # Request handling and business logic
├── services/              # Core logic (DB interaction, ML inference calling)
├── database/              # SQLite DB file and initialization scripts
├── models/                # SQLAlchemy/DB models or raw SQL query builders
├── machine_learning/      # .pkl files (saved models, vectorizers), training scripts
├── knowledge_base/        # Seed data for the SQLite database
├── utils/                 # Helper functions (NLP text cleaners, auth tokens)
└── config/                # Environment variables, DB paths
```

### API Specifications

**1. POST `/chat`**
- **Purpose:** Analyze user input and return mitigation.
- **Request Body:** `{ "query": "Multiple failed logins from IP 192.168.1.5" }`
- **Response Body:** 
  ```json
  {
    "attack_type": "Brute Force",
    "severity": "High",
    "mitigation": ["Enable MFA", "Block IP"],
    "description": "Repeated login attempts detected."
  }
  ```
- **Status Codes:** 200 OK, 400 Bad Request.

**2. GET `/history`**
- **Purpose:** Fetch past threat predictions for the dashboard.
- **Request:** Header: `Authorization: Bearer <token>`
- **Response:** Array of Threat_History objects.
- **Status Codes:** 200 OK, 401 Unauthorized.

*(Similar endpoints implemented for `/login`, `/register`, and `/knowledge`)*

---

## SECTION 8: FRONTEND SPECIFICATION

### Professional Cybersecurity Dashboard Design
- **Color Palette:**
  - Background: Deep Dark Blue/Black (`#0B0C10`, `#1F2833`)
  - Accent/Primary: Cyber Green (`#66FCF1`, `#45A29E`), Alert Red (`#FF3B30`), Warning Yellow (`#FFCC00`)
  - Text: Light Gray (`#C5C6C7`), White (`#FFFFFF`)
- **Typography:** `Inter` or `Roboto Mono` for a technical, modern feel.
- **Spacing:** 8px baseline grid (8px, 16px, 24px, 32px).

### Components
1. **Sidebar:** Navigation links (Dashboard, Chatbot, History, Knowledge Base, Settings).
2. **Dashboard Overview:** Key metrics (Total Threats Analyzed, High Severity Count) using Chart.js.
3. **Chat Interface:**
   - Message list (User bubbles right, Bot bubbles left).
   - Input area with a "Scan" or "Analyze" button.
4. **Prediction Panel:** A card appearing after analysis showing Attack Type, Severity badge (color-coded), and bulleted mitigation steps.

---

## SECTION 9: UI SCREEN DESIGNS

- **Screen 1: Login Page:** Centered card, minimalist dark theme. Fields for username/password, CyberSense AI logo, "Login" button with hover glow effect.
- **Screen 2: Dashboard:** Sidebar on the left. Top header with user profile. Main area contains a Chart.js line chart showing "Threats Detected Over Time" and a doughnut chart for "Attack Types Distribution".
- **Screen 3: Chatbot Interface:** Split screen. Left 60%: Chat window similar to modern messaging apps. Right 40%: Real-time "Threat Analysis Panel" that populates with DB data once the chatbot replies.
- **Screen 4: Threat History:** A data table displaying past queries, predicted attacks, timestamps, and severity levels. Includes search and filter functionalities.
- **Screen 5: Knowledge Base Explorer:** A dictionary-style page where users can manually browse attack types, symptoms, and mitigations directly from the local DB.

---

## SECTION 10: SECURITY DOCUMENT

- **Authentication:** JWT (JSON Web Tokens) or secure Flask-Session cookies for user state.
- **Password Hashing:** `bcrypt` or `Argon2` for storing passwords in SQLite.
- **Input Validation:** Strict sanitization of chat input to prevent prompt injection or SQLi.
- **SQL Injection Protection:** Use parameterized queries or ORM (SQLAlchemy) for all database interactions.
- **XSS Protection:** Escape all user input before rendering in the HTML frontend.
- **Rate Limiting:** Protect the `/chat` and `/login` endpoints from brute-force using Flask-Limiter.
- **Offline First:** By nature of the local deployment, the system is immune to external network-based API hijacking.
- **Error Handling:** Generic error messages sent to the frontend; detailed stack traces logged locally in `System_Logs`.

---

## SECTION 11: DEPLOYMENT DOCUMENT

### Environment Requirements
- **OS:** Windows / Linux / macOS
- **Python Version:** 3.9+
- **Database:** SQLite (built-in with Python)

### Local Deployment Steps
1. **Clone Repository:** `git clone <repo_url>`
2. **Virtual Environment Setup:**
   ```bash
   python -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```
3. **Install Dependencies:**
   ```bash
   pip install -r requirements.txt
   # Requirements: flask, scikit-learn, pandas, numpy, nltk, spacy, flask-cors
   python -m spacy download en_core_web_sm
   ```
4. **Database Setup:**
   ```bash
   python backend/database/init_db.py # Creates tables and seeds Knowledge Base
   ```
5. **Model Setup:**
   ```bash
   python backend/machine_learning/train_model.py # Trains and saves model.pkl
   ```
6. **Server Startup:**
   ```bash
   cd backend
   flask run --host=127.0.0.1 --port=5000
   ```
7. **Frontend Startup:** Open `frontend/index.html` in a web browser, or serve via a simple local HTTP server (e.g., `python -m http.server 8000`).

---

## SECTION 12: FEATURE IMPLEMENTATION ROADMAP

- **Phase 1: Database (Week 1)**
  - Tasks: Design ER diagram, create SQLite tables, seed Attack_Knowledge_Base.
- **Phase 2: Backend (Week 1-2)**
  - Tasks: Setup Flask, create API routes, implement authentication, connect to SQLite.
- **Phase 3: Machine Learning (Week 2-3)**
  - Tasks: Gather dataset, preprocess text, train Random Forest/XGBoost, save `.pkl` files.
- **Phase 4: Integration (Week 3)**
  - Tasks: Load ML model in Flask, link ML output to Database Knowledge retrieval.
- **Phase 5: Frontend (Week 4)**
  - Tasks: Build HTML/CSS layouts, create JS logic to communicate with Flask APIs, implement Chart.js.
- **Phase 6: Testing (Week 5)**
  - Tasks: Unit test ML model, integration test APIs, UI testing.
- **Phase 7: Deployment (Week 5)**
  - Tasks: Finalize `requirements.txt`, write setup scripts, documentation.

---

## SECTION 13: TESTING STRATEGY

- **Unit Testing:** 
  - Test ML NLP functions (ensure text cleans correctly).
  - Test DB connection and query functions.
- **Integration Testing:**
  - Test the `/chat` endpoint: Provide a mock query, ensure it passes through NLP -> ML -> DB -> API Response correctly.
- **Security Testing:**
  - Attempt SQL injection in the chat input.
  - Test JWT token expiration.
- **Performance Testing:**
  - Ensure local model inference takes < 500ms.
- **Success Metrics:** ML Accuracy > 85%, API Response < 2 seconds, 0 external network calls.

---

## SECTION 14: FUTURE ENHANCEMENTS

While the current system meets all offline and local constraints, future iterations could include:
- **Real-Time Log Monitoring:** Reading actual `.log` files from the host OS automatically instead of manual chat input.
- **Local LLM Integration:** Replacing Scikit-Learn with a small, locally hosted quantized LLM (e.g., Llama-3 8B via Ollama) for more conversational intelligence, keeping the 100% offline requirement intact.
- **Network Traffic Analysis:** Integrating with Wireshark/tshark to analyze PCAP files locally.
- **PDF Report Generation:** Exporting threat analysis results to professional PDF documents.
- **SIEM Integration:** APIs to push alerts to a local ELK stack or Splunk instance.

---
*End of Document. Prepared for immediate handover to the development team.*
