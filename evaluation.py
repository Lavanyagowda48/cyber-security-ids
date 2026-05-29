# STEP 1: Import Libraries
import pandas as pd
import matplotlib.pyplot as plt
from sklearn.metrics import confusion_matrix, ConfusionMatrixDisplay, accuracy_score, classification_report

# STEP 2: Load Data
X_train = pd.read_csv("X_train.csv")
y_train = pd.read_csv("y_train.csv").values.ravel()

X_test = pd.read_csv("X_test.csv")
y_test = pd.read_csv("y_test.csv").values.ravel()

# STEP 3: Train Model again
from sklearn.ensemble import RandomForestClassifier

model = RandomForestClassifier(n_estimators=100, random_state=42)
model.fit(X_train, y_train)

# STEP 4: Predict
y_pred = model.predict(X_test)

# STEP 5: Accuracy
accuracy = accuracy_score(y_test, y_pred)
print("🎯 Accuracy:", accuracy)

# STEP 6: Classification Report
print("\n📊 Classification Report:")
print(classification_report(y_test, y_pred))

# STEP 7: Confusion Matrix
cm = confusion_matrix(y_test, y_pred)

disp = ConfusionMatrixDisplay(confusion_matrix=cm)
disp.plot()

plt.title("Confusion Matrix")
plt.show()