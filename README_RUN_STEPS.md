# URL Threat Detection and Cybersecurity Analysis System

BSCS Final Year Project — complete working package.

## Files

- `url_checker.py` — URL validation, rule-based checks, risk score, ML integration, SQLite history
- `train_model.py` — TF-IDF + Logistic Regression training and evaluation
- `url_dataset.csv` — labelled demonstration dataset (`0 = Normal`, `1 = Suspicious`)
- `gui_app.py` — Tkinter graphical interface
- `requirements.txt` — required Python libraries
- `url_model.pkl` — created automatically after training
- `analysis_history.db` — created automatically after first analysis

## How to Run on Windows

1. Extract the ZIP file. Keep all project files in the same folder.
2. Open that folder, click the address bar, type `cmd`, and press Enter.
3. Install libraries:

```cmd
pip install -r requirements.txt
```

4. Train and evaluate the model:

```cmd
python train_model.py
```

Expected: total/normal/suspicious counts, training/testing counts, accuracy,
classification report, confusion matrix, then `Model saved as: url_model.pkl`.
Press Enter at the test prompt to finish, or paste a URL as text for testing.

5. Start the graphical interface:

```cmd
python gui_app.py
```

6. Paste a URL, click **Analyse URL**, read the report, and use
   **Export Report** if needed. Previous analyses appear in History.

## Safe Test Examples

Paste these as text only. Do not open suspicious examples in a browser.

```text
google.com
https://www.wikipedia.org
http://paypal-secure-login-verify.xyz/login/update
http://192.168.10.5/login/verify/account
```

## How the System Works

1. **Validation** checks empty input, spaces, scheme and domain format.
2. **Rule-based analysis** checks HTTPS, IP address, punycode, `@`, URL length,
   hyphens, subdomains, digits, shorteners, risky extensions, suspicious
   keywords and brand names in non-official domains.
3. **Machine Learning** uses TF-IDF character n-grams with Logistic Regression
   to classify the URL as Normal or Suspicious.
4. **Combined risk score** = 55% rule-based score + 45% ML suspicious probability.
5. **History** is stored locally in SQLite (`analysis_history.db`).

## Important Limitations (for report and viva)

- The included dataset is a demonstration dataset, not a production dataset.
- Accuracy on this dataset does not prove real-world detection performance.
- A Normal result does not guarantee that a website is safe.
- A Suspicious result does not prove that a website is malicious.
- The system analyses URL text offline; it does not visit the website.
- Future work: larger licensed datasets, WHOIS/domain-age checks, SSL checks,
  blacklist APIs, browser extension and scheduled monitoring.

## Viva Points

- Why TF-IDF? It converts URL character patterns into numeric features.
- Why Logistic Regression? It is simple, fast, explainable and suitable for
  binary classification (Normal/Suspicious).
- Why combine rules + ML? Rules explain clear warning signs; ML learns patterns
  from labelled examples. Together they are stronger than either alone.
- What do precision/recall/F1 show? Precision measures false alarms among
  suspicious predictions; recall measures how many suspicious URLs were caught;
  F1 balances both.
- What is a confusion matrix? It compares actual labels with predicted labels:
  true positives, true negatives, false positives and false negatives.
