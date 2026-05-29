import pandas as pd
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report

# ----------- LOAD DATA -----------
X_train = pd.read_csv("X_train.csv")
X_test = pd.read_csv("X_test.csv")
y_train = pd.read_csv("y_train.csv").values.ravel()
y_test = pd.read_csv("y_test.csv").values.ravel()

# ----------- MODEL (IMPROVED) -----------
model = RandomForestClassifier(
    n_estimators=200,
    max_depth=20,
    class_weight="balanced",
    random_state=42,
    n_jobs=-1
)

# ----------- TRAIN -----------
print("Training model...")
model.fit(X_train, y_train)

# ----------- PREDICT -----------
y_pred = model.predict(X_test)

# ----------- EVALUATION -----------
accuracy = accuracy_score(y_test, y_pred)

print("\nModel Performance:")
print("Accuracy:", accuracy)
print("\nClassification Report:")
print(classification_report(y_test, y_pred))

# ----------- SAVE MODEL -----------
joblib.dump(model, "model.pkl")

print("\nModel saved as model.pkl")