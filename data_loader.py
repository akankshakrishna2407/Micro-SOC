import pandas as pd
from pathlib import Path

#requied colums in our security dataset
REQUIRED_COLUMNS = [
    "timestamp",
    "source_ip",
    "event_type",
    "message",
    "failed_attempts"
]

def load_logs(file_path):
    """
    Load security logs from a CSV file.
    """

    path = Path(file_path)

    #check whether file exists
    if not path.exists():
        raise FileNotFoundError(
            f"Dataset not found: {file_path}"
        )

    #read csv file
    df= pd.read_csv(path)

    #check required columns
    missing_columns = [
        col for col in REQUIRED_COLUMNS
        if col not in df.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Missing columns: {missing_columns}"
        )

    #keep only the required columns
    df = df[REQUIRED_COLUMNS].copy()

    #convert timestamp
    df["timestamp"] = pd.to_datetime(
        df["timestamp"], errors="coerce"
    )

     # Clean text columns
    for column in ["source_ip", "event_type", "message"]:
        df[column] = (
            df[column]
            .fillna("")
            .astype(str)
            .str.strip()
        )

    # Convert failed attempts to numeric
    df["failed_attempts"] = pd.to_numeric(
        df["failed_attempts"], errors="coerce"
    )

    # Remove invalid timestamps and empty IPs
    df = df.dropna(subset=["timestamp"])
    df = df[df["source_ip"] != ""]

    # Handle missing attempt counts
    df["failed_attempts"] = (
        df["failed_attempts"].fillna(0)
    )

    # Return cleaned dataset
    return df


if __name__ == "__main__":

    file_path = "data/sample_logs.csv"

    logs = load_logs(file_path)

    print("\nMICROSOC - DATA LOADER")
    print("----------------------")

    print("\nDataset loaded successfully!")

    print("\nTotal records:", len(logs))

    print("\nDataset preview:")
    print(logs.head())

    print("\nColumn information:")
    print(logs.info())