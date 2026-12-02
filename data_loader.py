
import pandas as pd
from pathlib import Path


REQUIRED_COLUMNS = [
    "timestamp",
    "source_ip",
    "destination_ip",
    "source_port",
    "destination_port",
    "protocol",
    "connection_count",
    "failed_attempts"
]


def load_logs(file_path="data/sample_logs.csv"):
    """
    Load and validate MicroSOC network security logs.

    Returns:
        pandas DataFrame containing valid log records.
    """

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(
            f"Log file not found: {path}"
        )

    if path.stat().st_size == 0:
        raise ValueError("Log file is empty.")

    df = pd.read_csv(path)

    if df.empty:
        raise ValueError("No log records found.")

    df.columns = df.columns.str.strip()

    missing_columns = [
        col for col in REQUIRED_COLUMNS
        if col not in df.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Missing required columns: {missing_columns}"
        )

    df = df.dropna(
        subset=[
            "timestamp",
            "source_ip",
            "destination_ip",
            "destination_port",
            "connection_count",
            "failed_attempts"
        ]
    ).copy()

    numeric_columns = [
        "source_port",
        "destination_port",
        "connection_count",
        "failed_attempts"
    ]

    for column in numeric_columns:
        df[column] = pd.to_numeric(
            df[column],
            errors="coerce"
        )

    df = df.dropna(subset=numeric_columns)

    if df.empty:
        raise ValueError(
            "No valid records remaining after validation."
        )

    if (df["connection_count"] < 0).any():
        raise ValueError("Connection count cannot be negative.")

    if (df["failed_attempts"] < 0).any():
        raise ValueError("Failed attempts cannot be negative.")

    if not df["destination_port"].between(1, 65535).all():
        raise ValueError("Invalid destination port.")

    return df.reset_index(drop=True)


if __name__ == "__main__":

    logs = load_logs()

    print("\n===== MICROSOC DATA LOADER =====")
    print("Total records:", len(logs))
    print("\nLoaded security logs:")
    print(logs.to_string(index=False))
