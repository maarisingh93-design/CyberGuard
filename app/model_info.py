"""Results of the offline experiments (src/04 to src/16), shown on the Models page and in the PDF.

All figures come from one stratified 80/20 split of CICIDS2017 (test set: 446,362 flows).
"""

TEST_SET = "446,362 flows (379,064 Benign, 67,298 Attack)"

MODEL_METRICS = [
    {
        "name": "Decision Tree (depth 20)",
        "role": "Primary model",
        "accuracy": "0.9991",
        "precision": "0.9974",
        "recall": "0.9968",
        "f1": "0.9971",
        "fp": "178",
        "fn": "215",
        "train_time": "75.5 s",
    },
    {
        "name": "Random Forest (100 trees)",
        "role": "Second opinion for risk level",
        "accuracy": "0.9988",
        "precision": "0.9983",
        "recall": "0.9935",
        "f1": "0.9959",
        "fp": "114",
        "fn": "439",
        "train_time": "188.5 s",
    },
    {
        "name": "Isolation Forest",
        "role": "Compared only, not used",
        "accuracy": "0.8548",
        "precision": "0.6180",
        "recall": "0.0968",
        "f1": "0.1674",
        "fp": "4,027",
        "fn": "60,784",
        "train_time": "5.9 s",
    },
]

# label, flows in the test set, recall % of Decision Tree, Random Forest, Isolation Forest
PER_ATTACK = [
    {"label": "DoS Hulk", "flows": 34569, "dt": 99.9, "rf": 99.5, "iso": 14.7},
    {"label": "DDoS", "flows": 25603, "dt": 100.0, "rf": 99.9, "iso": 5.4},
    {"label": "DoS GoldenEye", "flows": 2057, "dt": 99.8, "rf": 99.8, "iso": 0.0},
    {"label": "FTP-Patator", "flows": 1186, "dt": 99.6, "rf": 99.5, "iso": 0.0},
    {"label": "DoS slowloris", "flows": 1077, "dt": 100.0, "rf": 100.0, "iso": 2.9},
    {"label": "DoS Slowhttptest", "flows": 1046, "dt": 97.8, "rf": 99.7, "iso": 0.0},
    {"label": "SSH-Patator", "flows": 644, "dt": 98.3, "rf": 93.0, "iso": 0.0},
    {"label": "PortScan", "flows": 391, "dt": 94.9, "rf": 93.4, "iso": 0.0},
    {"label": "Web Attack - Brute Force", "flows": 294, "dt": 95.9, "rf": 91.8, "iso": 0.0},
    {"label": "Bot", "flows": 288, "dt": 68.4, "rf": 56.2, "iso": 0.7},
    {"label": "Web Attack - XSS", "flows": 130, "dt": 96.9, "rf": 94.6, "iso": 0.0},
    {"label": "Infiltration", "flows": 7, "dt": 57.1, "rf": 85.7, "iso": 28.6},
    {"label": "Web Attack - Sql Injection", "flows": 4, "dt": 0.0, "rf": 0.0, "iso": 0.0},
    {"label": "Heartbleed", "flows": 2, "dt": 100.0, "rf": 100.0, "iso": 100.0},
]

DEPTH = [
    {"depth": "3", "train_f1": "0.9266", "test_f1": "0.9272", "test_recall": "0.8974"},
    {"depth": "10", "train_f1": "0.9898", "test_f1": "0.9894", "test_recall": "0.9831"},
    {"depth": "20", "train_f1": "0.9987", "test_f1": "0.9971", "test_recall": "0.9968"},
    {"depth": "No limit", "train_f1": "0.9996", "test_f1": "0.9967", "test_recall": "0.9965"},
]

# How often an alert was a real attack, by the way the models agreed (test set).
RISK_TIERS = [
    {
        "level": "High",
        "rule": "Decision Tree and Random Forest both say Attack",
        "flows": "66,864",
        "attacks": "66,802",
        "precision": "99.9%",
    },
    {
        "level": "Medium",
        "rule": "Only the Decision Tree says Attack",
        "flows": "397",
        "attacks": "281",
        "precision": "70.8%",
    },
]

LIMITATIONS = [
    "Scores come from one random split of CICIDS2017 (laboratory data). They do not guarantee real-network performance.",
    "Bot attacks are missed in about a third of cases and SQL Injection is not detected.",
    "Dashboard figures come from simulated traffic with about 53% attacks, not from live capture.",
    "The system does not detect all cyberattacks.",
]
