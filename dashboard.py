import streamlit as st
import pandas as pd
import numpy as np
import plotly.express as px
import joblib
import time
import re
import folium
from streamlit_folium import st_folium
from streamlit_option_menu import option_menu
from database import conn, cursor

st.set_page_config(page_title="Cyber IDS", layout="wide")

# ---------------- BACKGROUND ----------------
st.markdown("""
<style>
[data-testid="stAppViewContainer"] {
    background: linear-gradient(rgba(20,10,40,0.85), rgba(10,5,25,0.95)),
                url("https://images.unsplash.com/photo-1550751827-4bd374c3f58b");
    background-size: cover;
    background-position: center;
    background-attachment: fixed;
}

.title {
    text-align: center;
    font-size: 38px;
    font-weight: bold;
    color: #c084fc;
    margin-bottom: 20px;
    text-shadow: 0 0 20px #9333ea;
}

.card {
    background: rgba(20,10,40,0.75);
    padding: 20px;
    border-radius: 15px;
    border: 1px solid rgba(192,132,252,0.3);
    box-shadow: 0 0 20px rgba(147,51,234,0.2);
}

.stButton>button {
    background: linear-gradient(45deg,#9333ea,#c084fc);
    color: white;
    border-radius: 10px;
    border: none;
    font-weight: bold;
    padding: 10px 20px;
}

.stMetric {
    background-color: rgba(20,10,40,0.6);
    padding: 10px;
    border-radius: 12px;
}
</style>
""", unsafe_allow_html=True)

# ---------------- PASSWORD ----------------
def is_valid_password(password):
    return len(password) >= 6 and re.search("[A-Za-z]", password) and re.search("[@#$%^&+=!]", password)

# ---------------- LOAD MODEL ----------------
model = joblib.load("model.pkl")
scaler = joblib.load("scaler.pkl")
label_encoder = joblib.load("label_encoder.pkl")

X_test = pd.read_csv("X_test.csv")
y_test = pd.read_csv("y_test.csv").values.ravel()

ALL_ATTACKS = list(label_encoder.classes_)

# ---------------- SESSION ----------------
if "login" not in st.session_state:
    st.session_state.login = False

if "mode" not in st.session_state:
    st.session_state.mode = "Login"

# ---------------- LOGIN ----------------
if not st.session_state.login:

    st.markdown('<div class="title">Cyber Security IDS</div>', unsafe_allow_html=True)

    col1, col2 = st.columns(2)

    if col1.button("Login"):
        st.session_state.mode = "Login"

    if col2.button("Register"):
        st.session_state.mode = "Register"

    st.markdown("---")

    colA, colB, colC = st.columns([1,2,1])

    with colB:

        st.markdown('<div class="card">', unsafe_allow_html=True)

        username = st.text_input("Username")
        password = st.text_input("Password", type="password")

        if st.session_state.mode == "Register":
            confirm = st.text_input("Confirm Password", type="password")

        if st.session_state.mode == "Login":

            if st.button("Enter System"):

                cursor.execute(
                    "SELECT * FROM users WHERE username=? AND password=?",
                    (username, password)
                )

                if cursor.fetchone():
                    st.session_state.login = True
                    st.rerun()
                else:
                    st.error("Invalid credentials")

        else:

            if st.button("Create Account"):

                if not is_valid_password(password):
                    st.error("Weak password")

                elif password != confirm:
                    st.error("Passwords do not match")

                else:
                    cursor.execute(
                        "INSERT INTO users VALUES (?,?)",
                        (username, password)
                    )

                    conn.commit()
                    st.session_state.login = True
                    st.rerun()

        st.markdown('</div>', unsafe_allow_html=True)

# ---------------- MAIN ----------------
else:

    st.markdown(
        '<div class="title">Intrusion Detection System</div>',
        unsafe_allow_html=True
    )

    if st.button("Logout"):
        st.session_state.login = False
        st.rerun()

    selected = option_menu(
        None,
        ["Home","Dashboard","Prediction","Live","Map"],
        orientation="horizontal"
    )

    # ---------------- HOME ----------------
    if selected == "Home":

        col1, col2 = st.columns([2,1])

        with col1:
            st.markdown(
                '''
                <div class="card">
                <h2>AI-Based Intrusion Detection</h2>
                <p>
                This system monitors malicious network traffic,
                detects cyber attacks using machine learning,
                and visualizes threats in real-time across India and globally.
                </p>
                </div>
                ''',
                unsafe_allow_html=True
            )

        with col2:
            st.markdown(
                '''
                <div class="card">
                <h3>System Status</h3>
                <h1 style="color:#c084fc;">ACTIVE</h1>
                </div>
                ''',
                unsafe_allow_html=True
            )

    # ---------------- DASHBOARD ----------------
    elif selected == "Dashboard":

        y_pred = model.predict(scaler.transform(X_test))

        acc = (y_pred == y_test).mean()

        st.metric("Model Accuracy", f"{acc:.2f}")

        attack_counts = pd.Series(y_pred).value_counts().reindex(
            ALL_ATTACKS,
            fill_value=0
        )

        df_chart = pd.DataFrame({
            "Attack": attack_counts.index,
            "Count": attack_counts.values
        })

        fig = px.bar(
            df_chart,
            x="Attack",
            y="Count",
            color="Attack",
            title="Attack Detection Overview"
        )

        st.plotly_chart(fig, use_container_width=True)

        logs = pd.read_sql(
            "SELECT * FROM logs ORDER BY rowid DESC LIMIT 10",
            conn
        )

        st.subheader("Recent Logs")

        st.dataframe(logs, use_container_width=True)

    # ---------------- PREDICTION ----------------
    elif selected == "Prediction":

        st.subheader("Manual Threat Prediction")

        X_train = pd.read_csv("X_train.csv")

        data = [
            st.number_input(col, value=0.0)
            for col in X_train.columns
        ]

        if st.button("Analyze"):

            result = model.predict(
                scaler.transform([data])
            )

            attack = label_encoder.inverse_transform(result)[0]

            cursor.execute(
                "INSERT INTO logs (attack) VALUES (?)",
                (attack,)
            )

            conn.commit()

            if attack == "Normal":
                st.success("Normal Traffic Detected")
            else:
                st.error(f"{attack} Attack Detected")

        st.markdown("---")

        uploaded_file = st.file_uploader(
            "Upload CSV file",
            type=["csv"],
            key="prediction_upload"
        )

        if uploaded_file:

            df = pd.read_csv(uploaded_file)

            st.dataframe(df.head())

            scaled = scaler.transform(df)

            preds = model.predict(scaled)

            df["Prediction"] = label_encoder.inverse_transform(preds)

            st.subheader("Prediction Results")

            st.dataframe(df, use_container_width=True)

    # ---------------- LIVE ----------------
    elif selected == "Live":

        st.subheader("Real-Time Monitoring")

        placeholder = st.empty()

        chart_data = []

        attack_count = 0

        for i in range(15):

            sample = X_test.sample(1)

            attack = label_encoder.inverse_transform(
                model.predict(
                    scaler.transform(sample)
                )
            )[0]

            if attack != "Normal":
                attack_count += 1

            chart_data.append({
                "Time": i,
                "Attacks": attack_count
            })

            df_live = pd.DataFrame(chart_data)

            with placeholder.container():

                st.line_chart(df_live.set_index("Time"))

                if attack == "Normal":
                    st.success(f"Packet {i+1}: Normal")
                else:
                    st.error(f"Packet {i+1}: {attack} Attack")

            time.sleep(1)

    # ---------------- MAP ----------------
    elif selected == "Map":

        st.subheader("🌍 Global Cyber Attack Monitoring System")

        attack_data = pd.DataFrame({

            "City": [
                "Bangalore", "Mumbai", "Delhi", "Hyderabad",
                "Chennai", "Kolkata", "Pune", "Ahmedabad",
                "New York", "London", "Tokyo", "Dubai",
                "Singapore", "Sydney", "Berlin", "Moscow",
                "Paris", "Toronto", "Beijing", "Seoul",
                "San Francisco", "Los Angeles", "Cape Town",
                "Rio de Janeiro", "Mexico City", "Bangkok",
                "Jakarta", "Istanbul", "Rome", "Madrid"
            ],

            "State": [
                "Karnataka", "Maharashtra", "Delhi", "Telangana",
                "Tamil Nadu", "West Bengal", "Maharashtra", "Gujarat",
                "New York", "England", "Tokyo Prefecture", "Dubai",
                "Singapore", "New South Wales", "Berlin", "Moscow",
                "Île-de-France", "Ontario", "Beijing", "Seoul",
                "California", "California", "Western Cape",
                "Rio", "Mexico", "Bangkok", "Jakarta",
                "Istanbul", "Rome", "Madrid"
            ],

            "Latitude": [
                12.9716, 19.0760, 28.7041, 17.3850,
                13.0827, 22.5726, 18.5204, 23.0225,
                40.7128, 51.5074, 35.6762, 25.2048,
                1.3521, -33.8688, 52.5200, 55.7558,
                48.8566, 43.6510, 39.9042, 37.5665,
                37.7749, 34.0522, -33.9249,
                -22.9068, 19.4326, 13.7563,
                -6.2088, 41.0082, 41.9028, 40.4168
            ],

            "Longitude": [
                77.5946, 72.8777, 77.1025, 78.4867,
                80.2707, 88.3639, 73.8567, 72.5714,
                -74.0060, -0.1278, 139.6503, 55.2708,
                103.8198, 151.2093, 13.4050, 37.6173,
                2.3522, -79.3832, 116.4074, 126.9780,
                -122.4194, -118.2437, 18.4241,
                -43.1729, -99.1332, 100.5018,
                106.8456, 28.9784, 12.4964, -3.7038
            ],

            "IP_Address": [
                "192.168.1.10", "172.16.0.5", "10.0.0.8",
                "185.23.45.12", "210.45.67.89", "145.98.23.1",
                "88.45.21.7", "201.76.23.90",
                "34.23.11.9", "120.45.67.88", "99.23.44.11",
                "176.89.23.56", "87.12.44.90", "65.78.90.12",
                "222.34.11.7", "11.90.45.67",
                "67.88.22.11", "90.23.77.10", "123.45.88.90",
                "210.78.55.12", "188.90.23.1", "76.89.45.22",
                "145.77.88.11", "34.77.90.2", "77.12.90.1",
                "90.11.22.33", "67.90.88.12", "45.22.90.88",
                "91.22.67.45", "123.77.90.45"
            ],

            "Attack_Type": [
                "DDoS", "SQL Injection", "Brute Force", "Malware",
                "Phishing", "Ransomware", "Botnet", "XSS Attack",
                "Zero-Day Exploit", "Trojan", "MITM Attack",
                "Credential Stuffing", "Spyware", "Rootkit",
                "DNS Spoofing", "Packet Sniffing",
                "Session Hijacking", "Insider Threat",
                "Keylogger", "Data Breach",
                "Advanced Persistent Threat", "Worm Attack",
                "IoT Attack", "Cloud Exploit",
                "Cross-Site Request Forgery", "Password Attack",
                "Cryptojacking", "Supply Chain Attack",
                "Backdoor Attack", "Remote Code Execution"
            ],

            "Threat_Level": [
                "High", "Medium", "High", "Critical",
                "Medium", "Critical", "Low", "High",
                "Critical", "Medium", "High", "Critical",
                "Medium", "Low", "High", "Critical",
                "Medium", "High", "Critical", "Medium",
                "Critical", "High", "Medium", "High",
                "Critical", "Medium", "Low", "High",
                "Critical", "High"
            ]
        })

        cyber_map = folium.Map(
            location=[20, 0],
            zoom_start=2,
            tiles="OpenStreetMap"
        )

        def get_color(level):

            if level == "Critical":
                return "darkred"

            elif level == "High":
                return "red"

            elif level == "Medium":
                return "orange"

            else:
                return "green"

        for i, row in attack_data.iterrows():

            popup_content = f"""
            <div style='width:250px;
                        background-color:white;
                        color:black;
                        padding:10px;
                        border-radius:10px;'>

            <h3 style='color:red;'>⚠ Cyber Threat</h3>

            <b>🌍 City:</b> {row['City']}<br>
            <b>🗺 State:</b> {row['State']}<br>
            <b>🌐 IP Address:</b> {row['IP_Address']}<br>
            <b>🔥 Attack Type:</b> {row['Attack_Type']}<br>
            <b>🚨 Threat Level:</b> {row['Threat_Level']}
            </div>
            """

            folium.CircleMarker(
                location=[row["Latitude"], row["Longitude"]],
                radius=10,
                popup=folium.Popup(
                    popup_content,
                    max_width=300
                ),
                color=get_color(row["Threat_Level"]),
                fill=True,
                fill_color=get_color(row["Threat_Level"]),
                fill_opacity=0.9
            ).add_to(cyber_map)

        st_folium(
            cyber_map,
            width=1400,
            height=650
        )

        st.markdown("---")

        col1, col2, col3, col4 = st.columns(4)

        with col1:
            st.metric(
                "Total Attacks",
                len(attack_data)
            )

        with col2:
            st.metric(
                "Critical Threats",
                len(
                    attack_data[
                        attack_data["Threat_Level"] == "Critical"
                    ]
                )
            )

        with col3:
            st.metric(
                "Attack Types",
                attack_data["Attack_Type"].nunique()
            )

        with col4:
            st.metric(
                "Cities Monitored",
                attack_data["City"].nunique()
            )

        st.markdown("---")

        st.subheader("⚠ Global Threat Intelligence")

        st.dataframe(
            attack_data,
            use_container_width=True
        )

        st.markdown("---")

        fig1 = px.pie(
            attack_data,
            names="Attack_Type",
            title="Global Attack Distribution",
            hole=0.5
        )

        st.plotly_chart(
            fig1,
            use_container_width=True
        )

        fig2 = px.bar(
            attack_data,
            x="City",
            color="Threat_Level",
            title="Threat Levels Across Global Cities"
        )

        st.plotly_chart(
            fig2,
            use_container_width=True
        )

        fig3 = px.scatter_geo(
            attack_data,
            lat="Latitude",
            lon="Longitude",
            hover_name="City",
            hover_data=[
                "Attack_Type",
                "Threat_Level",
                "IP_Address"
            ],
            color="Threat_Level",
            title="Global Cyber Threat Locations"
        )

        st.plotly_chart(
            fig3,
            use_container_width=True
        )