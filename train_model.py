"""
Train and evaluate the Machine Learning URL classifier.

Method:
- TF-IDF character n-grams (features from URL text patterns)
- Logistic Regression (Normal = 0, Suspicious = 1)
- Train-test split for evaluation, then final training on all data
- Saved pipeline: url_model.pkl (vectorizer + classifier together)

Note: results on a small demonstration dataset do not prove
real-world detection performance.
"""

import csv
import os
from collections import Counter

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATASET_PATH = os.path.join(BASE_DIR, "url_dataset.csv")
MODEL_PATH = os.path.join(BASE_DIR, "url_model.pkl")


def load_dataset() -> tuple[list[str], list[int]]:
    urls: list[str] = []
    labels: list[int] = []
    seen: set[str] = set()

    with open(DATASET_PATH, newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        if reader.fieldnames is None or "url" not in reader.fieldnames or "label" not in reader.fieldnames:
            raise ValueError("url_dataset.csv must contain columns: url,label")
        for row in reader:
            url = (row.get("url") or "").strip()
            label_text = (row.get("label") or "").strip()
            if not url or label_text not in ("0", "1"):
                continue
            if url.lower() in seen:  # remove duplicates
                continue
            seen.add(url.lower())
            urls.append(url)
            labels.append(int(label_text))

    if len(urls) < 10:
        raise ValueError("Dataset is too small. Add more labelled URL examples.")
    if set(labels) != {0, 1}:
        raise ValueError("Dataset must contain both labels: 0 (Normal) and 1 (Suspicious).")
    return urls, labels


def build_model() -> Pipeline:
    return Pipeline([
        ("tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True)),
        ("classifier", LogisticRegression(max_iter=1000, class_weight="balanced")),
    ])


def main() -> None:
    urls, labels = load_dataset()
    counts = Counter(labels)
    print(f"Total URLs: {len(urls)}")
    print(f"Normal URLs: {counts[0]}")
    print(f"Suspicious URLs: {counts[1]}")

    x_train, x_test, y_train, y_test = train_test_split(
        urls, labels, test_size=0.25, random_state=42, stratify=labels
    )
    print(f"Training URLs: {len(x_train)}")
    print(f"Testing URLs: {len(x_test)}")

    evaluation_model = build_model()
    evaluation_model.fit(x_train, y_train)
    predictions = evaluation_model.predict(x_test)

    print(f"\nAccuracy: {accuracy_score(y_test, predictions) * 100:.2f}%")
    print("\nClassification Report:")
    print(classification_report(y_test, predictions, target_names=["Normal", "Suspicious"], zero_division=0))
    print("Confusion Matrix [[TN, FP], [FN, TP]]:")
    print(confusion_matrix(y_test, predictions))

    # Final model: train on the complete dataset and save it.
    final_model = build_model()
    final_model.fit(urls, labels)
    joblib.dump(final_model, MODEL_PATH)
    print("\nModel training completed!")
    print("Model saved as: url_model.pkl")

    print("\nTest the model (press Enter with empty input to finish).")
    print("Do not open suspicious URLs in a browser; only paste text here.")
    while True:
        try:
            test_url = input("Enter a URL to test: ").strip()
        except EOFError:
            break
        if not test_url:
            break
        probability = float(final_model.predict_proba([test_url])[0][list(final_model.classes_).index(1)])
        label = "Suspicious URL" if probability >= 0.5 else "Normal URL"
        print(f"Result: {label} ({probability * 100:.1f}% suspicious probability)")


if __name__ == "__main__":
    main()
