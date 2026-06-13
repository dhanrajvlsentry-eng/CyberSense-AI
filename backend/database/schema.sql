DROP TABLE IF EXISTS Threat_History;
DROP TABLE IF EXISTS Attack_Knowledge_Base;
DROP TABLE IF EXISTS Users;

CREATE TABLE Users (
    User_ID INTEGER PRIMARY KEY AUTOINCREMENT,
    Username VARCHAR(100) UNIQUE NOT NULL,
    Password_Hash TEXT NOT NULL,
    Created_At DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE Attack_Knowledge_Base (
    Attack_ID INTEGER PRIMARY KEY AUTOINCREMENT,
    Attack_Name VARCHAR(255) UNIQUE NOT NULL,
    Description TEXT,
    Symptoms TEXT,
    Indicators TEXT,
    Severity_Level VARCHAR(50),
    Prevention TEXT,
    Mitigation TEXT
);

CREATE TABLE Threat_History (
    Threat_ID INTEGER PRIMARY KEY AUTOINCREMENT,
    User_ID INTEGER,
    User_Input TEXT,
    Attack_Type VARCHAR(255),
    Severity VARCHAR(50),
    Confidence REAL DEFAULT 0.0,
    Timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (Attack_Type) REFERENCES Attack_Knowledge_Base(Attack_Name),
    FOREIGN KEY (User_ID) REFERENCES Users(User_ID)
);
