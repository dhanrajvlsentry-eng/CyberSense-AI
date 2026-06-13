# CyberSense AI – Cyber Threat Investigation Assistant
## Comprehensive System Documentation

---

## SECTION 1: PRODUCT REQUIREMENTS DOCUMENT (PRD)

### Executive Summary
CyberSense AI is an intelligent, offline-capable cybersecurity chatbot designed to assist in investigating cyber incidents. By leveraging Machine Learning (ML) and Natural Language Processing (NLP), the system predicts attack categories, determines severity levels, and offers actionable mitigation recommendations. The entire system operates locally, ensuring data privacy and zero dependency on paid AI APIs, making it a perfect fit for a Computer Science and Data Science Mini Project.

### Problem Statement
Organizations and individuals face a growing number of cyber threats. Identifying the nature of an attack and finding the appropriate mitigation strategy often requires extensive manual research. Existing AI chatbots rely on cloud APIs, which pose privacy risks for sensitive incident data and require internet connectivity.

### Objectives
- Develop an entirely offline, locally-hosted cybersecurity chatbot.
- Use NLP to understand and parse user descriptions of cyber incidents.
- Utilize local ML models to classify attack types and assess severity.
- Retrieve mitigation techniques from a structured internal database.
- Ensure open-source technology stack with zero API costs.

### Scope
The system will handle text-based incident descriptions and output the predicted attack type, severity, and mitigation steps. It will cover common attack vectors (Phishing, Malware, DDoS, etc.) and include a secure user authentication module, threat history tracking, and a knowledge base explorer.

### Users
- **Cybersecurity Analysts:** To quickly verify incident types and get mitigation checklists.
- **System Administrators:** To understand potential threats from system logs or anomalies.
- **Students/Learners:** To study cyber threats and mitigation strategies interactively.

### Functional Requirements
- **FR1:** User authentication (Login/Register).
- **FR2:** Text input processing using NLP.
- **FR3:** ML-based classification of cyber threats.
- **FR4:** Database querying for threat knowledge retrieval.
- **FR5:** History tracking of user queries and predictions.
- **FR6:** Admin/User dashboard for analytics.

### Non-Functional Requirements
- **NFR1:** Must run 100% offline.
- **NFR2:** Response time for chatbot queries should be under 2 seconds.
- **NFR3:** Ensure data privacy (no external API calls).
- **NFR4:** Highly scalable modular architecture.

### Use Cases
- **UC1:** User describes an incident -> System predicts "Brute Force" and suggests MFA.
- **UC2:** User browses the knowledge base to learn about "Ransomware".
- **UC3:** User views their past queries in the Threat History panel.

### User Stories
- As an analyst, I want to paste a log description so that I can quickly identify the attack type.
- As an admin, I want to see the history of analyzed threats to identify patterns.

### Success Criteria
- ML Model achieves > 85% accuracy on test data.
- Chatbot successfully retrieves and formats responses from the local database.
- System deploys successfully on localhost without internet access.

### Assumptions
- Users have basic knowledge of entering text-based incident descriptions.
- The system runs on a machine with sufficient resources (e.g., 4GB+ RAM) to load ML models.

### Constraints
- No external APIs (OpenAI, Gemini, etc.).
- Limited to predefined attack categories in the database.

---

## SECTION 2: COMPLETE SYSTEM ARCHITECTURE

### High Level Architecture
The system follows a standard 3-tier architecture:
1. **Presentation Layer (Frontend):** Web-based UI built with HTML/CSS/JS.
2. **Application Layer (Backend):** Python/Flask server containing the business logic, NLP processing, and ML inference.
3. **Data Layer (Database):** SQLite database storing user data, threat history, and the knowledge base.

### Low Level Architecture
- **NLP Module:** Uses NLTK/SpaCy to clean input (remove stopwords, tokenization, lemmatization).
- **ML Module:** Uses Scikit-Learn. Input text is transformed using TF-IDF vectorization and passed to a trained classification model (e.g., Random Forest).
- **Knowledge Base Retrieval:** Predicted class is used to query the SQLite database for symptom matching and mitigation steps.

### Component Diagram
```mermaid
graph TD
    UI[Frontend Dashboard] -->|HTTP POST| API[Flask API]
    API --> NLP[NLP Preprocessor]
    NLP --> ML[ML Predictor]
    ML --> DBQuery[Database Query Engine]
    DBQuery --> SQLite[(SQLite Database)]
    SQLite --> DBQuery
    DBQuery --> Formatter[Response Builder]
    Formatter --> API
    API --> UI
```

### Data Flow Diagram (DFD)
1. User enters text in the Chat Interface.
2. Text is sent to the backend `/chat` endpoint.
3. Text undergoes NLP Processing (cleaning, tokenization).
4. Feature Extraction (TF-IDF) converts text to vectors.
5. ML Predictor classifies the vector into an Attack Category.
6. Backend queries the Threat Database using the predicted category.
7. Recommendation Engine formats the retrieved mitigations.
8. Response Generator constructs the final JSON response.
9. Chat Interface displays the response to the user.

### Sequence Diagram
```mermaid
sequenceDiagram
    actor User
    participant Frontend
    participant Backend
    participant ML_Model
    participant Database

    User->>Frontend: Send Incident Text
    Frontend->>Backend: POST /chat (text)
    Backend->>Backend: NLP Preprocessing
    Backend->>ML_Model: Predict(features)
    ML_Model-->>Backend: Attack Category
    Backend->>Database: SELECT mitigation WHERE category=Attack Category
    Database-->>Backend: Mitigation Data
    Backend->>Backend: Build Final Response
    Backend-->>Frontend: JSON Response
    Frontend-->>User: Display Attack Type, Severity, Mitigation
```

### System Workflow
User -> Chat Interface -> NLP Processing -> Feature Extraction -> ML Prediction -> Threat Database -> Recommendation Engine -> Response Generator -> User.

---

## SECTION 3: TECH STACK

### Frontend
- **HTML5:** Semantic structuring of the dashboard.
- **CSS3:** Styling, responsive design, dark theme implementation.
- **JavaScript (Vanilla):** DOM manipulation, handling asynchronous API requests (fetch), and chatbot interactions. Avoids heavy frameworks to keep the project lightweight.

### Backend
- **Python:** Industry standard for Data Science and ML integration.
- **Flask:** Lightweight, micro web framework perfect for exposing ML models as REST APIs.

### Database
- **SQLite:** Serverless, file-based database. Requires no configuration, perfect for an offline, local mini-project.

### Machine Learning
- **Scikit-Learn:** Comprehensive library for standard ML algorithms (Random Forest, SVM, Naive Bayes).
- **Pandas:** Data manipulation and analysis during model training.
- **NumPy:** Numerical computations and array handling.

### NLP
- **NLTK / SpaCy:** For robust text preprocessing, tokenization, and lemmatization without needing internet connectivity.

### Visualization
- **Chart.js:** Simple, open-source library to render analytics charts (e.g., threat distribution) on the frontend.

**Why these technologies?**
They are all 100% open-source, operate entirely offline, and are standard in academia and the industry for building robust Data Science and Web applications.

---

## SECTION 4: COMPLETE DATABASE DESIGN

### Table 1: Users
- **Purpose:** Stores registered user credentials and roles.
- **Fields:**
  - `User_ID` (Integer, Primary Key, Auto-increment)
  - `Username` (Varchar(50), Unique)
  - `Email` (Varchar(100), Unique)
  - `Password` (Varchar(255), Hashed)
  - `Role` (Varchar(20), Default: 'User')
  - `Created_Date` (Timestamp, Default: CURRENT_TIMESTAMP)

### Table 2: Threat_History
- **Purpose:** Logs all incidents reported by users for history tracking.
- **Fields:**
  - `Threat_ID` (Integer, Primary Key)
  - `User_ID` (Integer, Foreign Key references Users.User_ID)
  - `Attack_Type` (Varchar(100))
  - `Severity` (Varchar(20))
  - `User_Input` (Text)
  - `Prediction_Result` (Text)
  - `Timestamp` (Timestamp, Default: CURRENT_TIMESTAMP)

### Table 3: Attack_Knowledge_Base
- **Purpose:** The core intelligence repository detailing attack types.
- **Fields:**
  - `Attack_ID` (Integer, Primary Key)
  - `Attack_Name` (Varchar(100), Unique)
  - `Description` (Text)
  - `Indicators` (Text)
  - `Severity_Level` (Varchar(20))
  - `Mitigation` (Text)
  - `Prevention` (Text)

### Table 4: Recommendations
- **Purpose:** Specific actionable steps tied to attacks.
- **Fields:**
  - `Recommendation_ID` (Integer, Primary Key)
  - `Attack_ID` (Integer, Foreign Key references Attack_Knowledge_Base.Attack_ID)
  - `Action` (Text)
  - `Priority` (Varchar(20))

### Table 5: System_Logs
- **Purpose:** Tracks system-level events (logins, errors).
- **Fields:**
  - `Log_ID` (Integer, Primary Key)
  - `Event_Type` (Varchar(50))
  - `Event_Details` (Text)
  - `Timestamp` (Timestamp)

### ER Diagram Description
- `Users` (1) ---> (M) `Threat_History`
- `Attack_Knowledge_Base` (1) ---> (M) `Recommendations`

---

## SECTION 5: CHATBOT KNOWLEDGE BASE DESIGN

### Knowledge Base Structure
Data is pre-populated in `Attack_Knowledge_Base`. Categories:
- **Phishing:** Deceptive emails/links. High severity. Mitigation: Don't click, report to IT.
- **Malware:** Malicious software. High severity. Mitigation: Isolate machine, run antivirus.
- **Ransomware:** File encryption. Critical severity. Mitigation: Disconnect network, do not pay ransom, restore backup.
- **SQL Injection:** Database manipulation via inputs. High. Mitigation: Use parameterized queries.
- **DDoS:** Traffic flooding. High. Mitigation: Rate limiting, traffic filtering.
- **Brute Force:** Guessing passwords. Medium. Mitigation: Enable MFA, lockouts.
- **Botnet:** Infected devices network. High. Mitigation: Network segmentation.
- **Insider Threat:** Malicious employee. Medium. Mitigation: Principle of least privilege.
- **Credential Theft:** Stolen logins. High. Mitigation: Password reset, audit logs.
- **Normal Traffic:** False alarm. Low. Mitigation: Continue monitoring.

### Retrieval Mechanism
1. **User Query:** "Someone is trying to login 500 times."
2. **Keyword Matching / NLP:** Cleans text.
3. **ML Prediction:** Identifies "Brute Force".
4. **Database Search:** `SELECT * FROM Attack_Knowledge_Base WHERE Attack_Name = 'Brute Force'`
5. **Threat Retrieval:** Fetches severity (Medium) and mitigation steps.
6. **Response Builder:** Formats the data into the structured response template.
7. **Final Answer:** Displayed to the user via the UI.

---

## SECTION 6: MACHINE LEARNING MODULE

### Dataset Sources
A custom dataset compiled from textual interpretations of:
- **CICIDS2017 & UNSW-NB15:** Network anomalies mapped to descriptions.
- **KDD Cup 99:** Legacy patterns converted to text.

### ML Pipeline
1. **Data Cleaning:** Lowercasing, punctuation removal, stopword removal using NLTK.
2. **Feature Engineering:** Lemmatization to reduce words to base form.
3. **TF-IDF Vectorization:** Converts text corpus into numerical vectors based on term frequency-inverse document frequency.
4. **Training & Testing:** 80-20 Train-Test split.
5. **Models Evaluated:**
   - Logistic Regression
   - Random Forest
   - XGBoost
6. **Best Model:** Random Forest Classifier. Chosen for robustness and handling non-linear text features effectively.
7. **Metrics Target:**
   - Accuracy: ~92%
   - Precision: ~90%
   - Recall: ~91%
   - F1 Score: ~90.5%

---

## SECTION 7: BACKEND ARCHITECTURE

### Folder Structure
```text
backend/
├── app.py                # Main Flask application entry point
├── routes/               # API route definitions
├── controllers/          # Request handling logic
├── services/             # Business logic (DB access, calling ML model)
├── database/             # SQLite DB file and setup scripts
├── models/               # Data structures / ORM models
├── machine_learning/     # .pkl files (saved models, vectorizer) and train scripts
├── knowledge_base/       # CSV files used to seed the database
├── utils/                # Helper functions (NLP preprocessor, auth decorators)
└── config/               # App configuration (DB URI, secret keys)
```

### API Specifications
**POST /login**
- **Req:** `{ "username": "admin", "password": "pwd" }`
- **Res:** `{ "token": "xyz123" }` (200 OK)

**POST /register**
- **Req:** `{ "username": "...", "email": "...", "password": "..." }`
- **Res:** `{ "message": "Registered successfully" }` (201 Created)

**POST /predict**
- **Req:** `{ "text": "Multiple failed logins" }`
- **Res:** `{ "category": "Brute Force", "severity": "Medium" }` (200 OK)

**POST /chat**
- **Req:** `{ "query": "incident text", "user_id": 1 }`
- **Res:** `{ "attack_type": "...", "severity": "...", "mitigation": [...] }` (200 OK)

**GET /history**
- **Req:** (Headers: Auth Token)
- **Res:** `[ { "query": "...", "result": "..." } ]` (200 OK)

**GET /knowledge**
- **Req:** (None)
- **Res:** `[ { "Attack_Name": "...", "Description": "..." } ]` (200 OK)

---

## SECTION 8: FRONTEND SPECIFICATION

### Design System
- **Color Palette:**
  - Background: Very Dark Blue (#0B0F19)
  - Surface: Dark Grayish Blue (#1A2235)
  - Primary Accent: Cyber Green (#00FF66) (for secure statuses)
  - Alert/High Severity: Neon Red (#FF3366)
  - Warning/Medium: Amber (#FFB020)
  - Text: Off-white (#E2E8F0) and Light Gray (#94A3B8)
- **Typography:** 'Inter' (sans-serif), monospaced fonts ('Fira Code') for log snippets.
- **Theme:** Strict Dark Theme to match cybersecurity aesthetics.
- **Spacing:** Standard 8px scale (8, 16, 24, 32px).

### Components
- **Sidebar:** Navigation links.
- **Dashboard:** High-level metrics.
- **Chat Interface:** Chat area, input box, send button.
- **Prediction Panel:** Detailed stats of the current prediction.
- **History Panel:** Table view of past queries.
- **Analytics Panel:** Visual graphs using Chart.js.

---

## SECTION 9: UI SCREEN DESIGNS

- **Screen 1: Login Page:** Centered card, minimalist inputs, "CyberSense AI" glowing logo.
- **Screen 2: Registration Page:** Similar to login, adds email and password confirmation.
- **Screen 3: Dashboard:** Sidebar on left. Main area has Chart.js pie chart (Threats by Category) and recent history table.
- **Screen 4: Chatbot Interface:** Main view. Left: History. Middle: Chat area. User bubble right, Bot bubble left. Bot bubbles use rich HTML (bolding, lists for mitigation).
- **Screen 5: Threat Analysis Screen:** Detailed view of a single past incident showing DB records.
- **Screen 6: Threat History Screen:** Paginated data table with columns: Date, Input, Predicted Category, Severity.
- **Screen 7: Analytics Dashboard:** Advanced charts showing threat trends over time.
- **Screen 8: Knowledge Base Explorer:** Search bar + grid of cards for each attack type. Clicking a card opens a modal with full DB details.

---

## SECTION 10: SECURITY DOCUMENT

- **Authentication:** JWT (JSON Web Tokens) or Flask-Session.
- **Authorization:** Role Based Access Control (RBAC) separating Admin vs User views.
- **Password Hashing:** Werkzeug Security (Bcrypt/Argon2).
- **Input Validation:** Strip HTML tags, sanitize inputs to prevent XSS.
- **SQL Injection Protection:** Use Parameterized Queries via sqlite3 or SQLAlchemy ORM.
- **CSRF Protection:** CSRF tokens for form submissions if not using pure JSON APIs.
- **Data Encryption:** Local file system permissions on SQLite DB.
- **Brute Force Protection:** Rate limit login attempts on the Flask route.
- **Error Handling:** Generic error messages to frontend, detailed logs to backend file.
- **Logging/Monitoring:** Centralized logging using Python's `logging` module.
- **Backup Strategy:** Nightly local copies of `database.db`.

---

## SECTION 11: DEPLOYMENT DOCUMENT

### Environment
- **Development & Local Deployment:** Runs purely on localhost (`127.0.0.1`).
- **Required Software:** Python 3.9+, SQLite3.

### Steps
1. **Clone Repo.**
2. **Backend Setup:**
   ```bash
   cd backend
   python -m venv venv
   source venv/bin/activate  # or venv\Scripts\activate on Windows
   pip install -r requirements.txt
   ```
3. **Database Setup:**
   ```bash
   python database/init_db.py  # Creates tables and seeds knowledge base
   ```
4. **Model Setup:**
   ```bash
   python machine_learning/train_model.py  # Trains and saves random_forest.pkl and tfidf.pkl
   ```
5. **Run Server:**
   ```bash
   flask run --host=127.0.0.1 --port=5000
   ```
6. **Frontend Setup:** Open `frontend/index.html` in a modern browser (Live Server extension recommended).

---

## SECTION 12: FEATURE IMPLEMENTATION ROADMAP

- **Phase 1: Database (Week 1)** - Schema design, SQLite setup, seeding knowledge base. Deliverable: `database.db`.
- **Phase 2: Machine Learning (Week 2)** - Dataset collection, NLP preprocessing script, train models, export `.pkl`. Deliverable: Trained models.
- **Phase 3: Backend (Week 3)** - Flask setup, API routes, integrate ML model. Deliverable: Functional APIs.
- **Phase 4: Knowledge Base Integration (Week 4)** - Connect DB queries to ML predictions. Deliverable: Full `/chat` logic.
- **Phase 5: Frontend (Week 5)** - Build UI, integrate APIs via fetch. Deliverable: Web app.
- **Phase 6: Testing (Week 6)** - Unit tests, user acceptance. Deliverable: Bug-free MVP.
- **Phase 7: Deployment (Week 6)** - Final polish, documentation. Deliverable: Deployment scripts.

---

## SECTION 13: TESTING STRATEGY

- **Unit Testing:** `pytest` for testing NLP functions and ML model prediction outputs.
- **Integration Testing:** Test Flask endpoints locally.
- **System Testing:** End-to-end testing from UI to DB and back.
- **Security Testing:** Attempt SQL injection on inputs to ensure parameterization works.
- **Performance Testing:** Ensure ML inference takes < 500ms.
- **User Acceptance Testing:** Test UI workflows (Login -> Chat -> History).
- **Test Cases:**
  - *TC1:* Input: "SQL query detected in login field". Expected: SQL Injection, High Severity.
  - *TC2:* Input: "Empty string". Expected: Error message or "Normal Traffic".
- **Success Metrics:** ML Accuracy > 85%, Zero external API calls made.

---

## SECTION 14: FUTURE ENHANCEMENTS

1. **Real Time Log Monitoring:** Ingest logs directly from a file.
2. **SIEM Integration:** Export data to Splunk/Elasticsearch.
3. **Deep Learning Models:** Upgrade from Random Forest to an offline LSTM or BERT model.
4. **Local LLM Integration:** Use local quantized models like Llama-3-8B via Ollama for dynamic text generation.
5. **Threat Intelligence Feed:** Pulling CVEs locally periodically.
6. **Network Traffic Analysis:** Hook into a local packet sniffer.
7. **PDF Report Generation:** For compliance and incident reporting.
8. **Email Alert System:** SMTP based critical alerts.

---
*End of Document*
