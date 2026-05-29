import pandas as pd
import joblib
from sklearn.preprocessing import LabelEncoder
from sklearn.model_selection import train_test_split

# ----------- LOAD DATA -----------

df_train = pd.read_csv("data sets/KDDTrain+.txt", header=None)
df_test = pd.read_csv("data sets/KDDTest+.txt", header=None)

# ----------- MULTI-CLASS LABEL MAPPING -----------

def map_attack(label):
    if label == "normal":
        return "Normal"
    elif label in ["neptune", "smurf", "pod", "teardrop", "land", "back"]:
        return "DoS"
    elif label in ["satan", "ipsweep", "nmap", "portsweep"]:
        return "Probe"
    elif label in ["guess_passwd", "ftp_write", "imap", "phf", "multihop"]:
        return "R2L"
    else:
        return "U2R"

df_train[41] = df_train[41].apply(map_attack)
df_test[41] = df_test[41].apply(map_attack)

# ----------- ENCODE CATEGORICAL COLUMNS -----------

cat_cols = [1, 2, 3]  # protocol_type, service, flag

for col in cat_cols:
    le = LabelEncoder()
    df_train[col] = le.fit_transform(df_train[col])
    df_test[col] = le.transform(df_test[col])

# ----------- SPLIT FEATURES & LABELS -----------

X = df_train.drop(columns=[41])
y = df_train[41]

# Encode labels
label_encoder = LabelEncoder()
y = label_encoder.fit_transform(y)

# Save label encoder
joblib.dump(label_encoder, "label_encoder.pkl")

# ----------- TRAIN TEST SPLIT -----------

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)

# ----------- SAVE FILES -----------

pd.DataFrame(X_train).to_csv("X_train.csv", index=False)
pd.DataFrame(X_test).to_csv("X_test.csv", index=False)
pd.DataFrame(y_train).to_csv("y_train.csv", index=False)
pd.DataFrame(y_test).to_csv("y_test.csv", index=False)

print("✅ MULTI-CLASS + ENCODING DONE")