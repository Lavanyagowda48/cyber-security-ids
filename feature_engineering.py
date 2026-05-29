# STEP 1: Import Libraries
import pandas as pd

# STEP 2: Load Preprocessed Data
df_train = pd.read_csv(r"C:\Users\Lavanya G\OneDrive\Desktop\Intrusion_System\data sets\KDDTrain+.txt", header=None)
df_test = pd.read_csv(r"C:\Users\Lavanya G\OneDrive\Desktop\Intrusion_System\data sets\KDDTest+.txt", header=None)

# STEP 3: Add Column Names
columns = [
    "duration","protocol_type","service","flag","src_bytes","dst_bytes","land",
    "wrong_fragment","urgent","hot","num_failed_logins","logged_in","num_compromised",
    "root_shell","su_attempted","num_root","num_file_creations","num_shells",
    "num_access_files","num_outbound_cmds","is_host_login","is_guest_login",
    "count","srv_count","serror_rate","srv_serror_rate","rerror_rate",
    "srv_rerror_rate","same_srv_rate","diff_srv_rate","srv_diff_host_rate",
    "dst_host_count","dst_host_srv_count","dst_host_same_srv_rate",
    "dst_host_diff_srv_rate","dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate","dst_host_serror_rate",
    "dst_host_srv_serror_rate","dst_host_rerror_rate",
    "dst_host_srv_rerror_rate","label","difficulty"
]

df_train.columns = columns
df_test.columns = columns

from sklearn.preprocessing import LabelEncoder

encoder = LabelEncoder()

for col in ["protocol_type", "service", "flag"]:
    df_train[col] = encoder.fit_transform(df_train[col])
    df_test[col] = encoder.fit_transform(df_test[col])

print("Categorical columns encoded!")

# STEP 4: Drop unnecessary column
df_train = df_train.drop(['difficulty'], axis=1)
df_test = df_test.drop(['difficulty'], axis=1)

# STEP 5: Convert label
df_train['label'] = df_train['label'].apply(lambda x: 0 if x == "normal" else 1)
df_test['label'] = df_test['label'].apply(lambda x: 0 if x == "normal" else 1)

# STEP 6: Split Features & Labels
X_train = df_train.drop('label', axis=1)
y_train = df_train['label']

X_test = df_test.drop('label', axis=1)
y_test = df_test['label']

# STEP 7: Save processed data
X_train.to_csv("X_train.csv", index=False)
y_train.to_csv("y_train.csv", index=False)

X_test.to_csv("X_test.csv", index=False)
y_test.to_csv("y_test.csv", index=False)

print("Feature Engineering Completed Successfully!")