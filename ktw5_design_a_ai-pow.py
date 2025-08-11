import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

class SecurityToolMonitor:
    def __init__(self):
        self.data = pd.DataFrame(columns=['timestamp', 'source_ip', 'destination_ip', 'packet_size', 'protocol', 'label'])
        self.classifier = RandomForestClassifier()

    def collect_data(self, data_path):
        self.data = pd.read_csv(data_path)

    def preprocess_data(self):
        self.data['timestamp'] = pd.to_datetime(self.data['timestamp'])
        self.data['packet_size'] = self.data['packet_size'].astype(int)

    def split_data(self):
        X = self.data.drop('label', axis=1)
        y = self.data['label']
        self.X_train, self.X_test, self.y_train, self.y_test = train_test_split(X, y, test_size=0.2, random_state=42)

    def train_model(self):
        self.classifier.fit(self.X_train, self.y_train)

    def evaluate_model(self):
        y_pred = self.classifier.predict(self.X_test)
        print("Accuracy: ", accuracy_score(self.y_test, y_pred))
        print("Classification Report: \n", classification_report(self.y_test, y_pred))
        print("Confusion Matrix: \n", confusion_matrix(self.y_test, y_pred))

    def monitor_security(self, new_data_path):
        new_data = pd.read_csv(new_data_path)
        new_data['timestamp'] = pd.to_datetime(new_data['timestamp'])
        new_data['packet_size'] = new_data['packet_size'].astype(int)
        predictions = self.classifier.predict(new_data.drop('label', axis=1))
        return predictions